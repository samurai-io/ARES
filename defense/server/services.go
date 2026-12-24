package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"
)

type serviceStatus struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// The workspace verifies the caller against PostgreSQL. Ollama is probed
// separately because the dashboard and evidence reviews work without a model.
func serviceOverview(workspace *url.URL, modelServer string) http.HandlerFunc {
	client := &http.Client{
		Timeout:       4 * time.Second,
		Transport:     &http.Transport{IdleConnTimeout: time.Minute},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequestWithContext(r.Context(), "GET", workspace.JoinPath("api/session").String(), nil)
		if err != nil {
			http.Error(w, "Workspace configuration unavailable", http.StatusInternalServerError)
			return
		}
		req.Host = r.Host
		req.Header.Set("Authorization", r.Header.Get("Authorization"))
		res, err := client.Do(req)
		if err != nil {
			http.Error(w, "Workspace unavailable", http.StatusServiceUnavailable)
			return
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			if res.StatusCode == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate", "Bearer")
			}
			http.Error(w, http.StatusText(res.StatusCode), res.StatusCode)
			return
		}
		var session struct {
			Model string `json:"model"`
		}
		if json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&session) != nil || session.Model == "" {
			http.Error(w, "Invalid workspace response", http.StatusBadGateway)
			return
		}
		services := []serviceStatus{
			{"Go console", "Ready", "Serving dashboard requests"},
			{"Evidence workspace", "Ready", "Authenticated API responded"},
			{"PostgreSQL", "Ready", "Account lookup succeeded"},
			modelStatus(r, client, modelServer, session.Model),
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(services)
	}
}

func modelStatus(r *http.Request, client *http.Client, modelServer, required string) serviceStatus {
	unavailable := serviceStatus{"Ollama", "Unavailable", "Model inventory could not be read"}
	req, err := http.NewRequestWithContext(r.Context(), "GET", modelServer+"/api/tags", nil)
	if err != nil {
		return unavailable
	}
	res, err := client.Do(req)
	if err != nil {
		return unavailable
	}
	defer res.Body.Close()
	var tags struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&tags) != nil || tags.Models == nil {
		return unavailable
	}
	for _, model := range tags.Models {
		if model.Name == required {
			return serviceStatus{"Ollama", "Ready", required}
		}
	}
	return serviceStatus{"Ollama", "Model needed", required + " is not installed"}
}
