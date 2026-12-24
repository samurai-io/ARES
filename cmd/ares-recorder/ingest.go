package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/samurai-io/ares/traffic"
)

// ingestClient posts captured receipts to the ARES API using a short-lived JWT
// obtained through /api/auth/login (or a supplied token). It re-authenticates
// once on HTTP 401 and never logs credentials or tokens.
type ingestClient struct {
	baseURL  string
	username string
	password string
	http     *http.Client

	mu    sync.Mutex
	token string
}

func newIngestClient(baseURL, username, password, token string, client *http.Client) (*ingestClient, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, errors.New("ARES_URL is required")
	}
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		return nil, errors.New("ARES_URL must be an http(s) URL")
	}
	if strings.TrimSpace(token) == "" && (strings.TrimSpace(username) == "" || password == "") {
		return nil, errors.New("set ARES_RECORDER_TOKEN or ARES_USERNAME and ARES_PASSWORD for traffic ingest")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &ingestClient{baseURL: baseURL, username: strings.TrimSpace(username), password: password, token: strings.TrimSpace(token), http: client}, nil
}

func (c *ingestClient) getToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" {
		return c.token, nil
	}
	if c.username == "" || c.password == "" {
		return "", errors.New("ingest token rejected and no credentials configured for re-login")
	}
	body, _ := json.Marshal(map[string]string{"username": c.username, "password": c.password})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/auth/login", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("ARES login failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("ARES login returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&out); err != nil {
		return "", fmt.Errorf("parse login response: %w", err)
	}
	if strings.TrimSpace(out.Token) == "" {
		return "", errors.New("ARES login returned an empty token")
	}
	c.token = out.Token
	return c.token, nil
}

func (c *ingestClient) clearToken() {
	c.mu.Lock()
	c.token = ""
	c.mu.Unlock()
}

func (c *ingestClient) postTraffic(ctx context.Context, receipt traffic.Receipt) error {
	payload, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 2; attempt++ {
		token, err := c.getToken(ctx)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/traffic", bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := c.http.Do(req)
		if err != nil {
			return fmt.Errorf("post traffic receipt: %w", err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			c.clearToken()
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("ARES traffic ingest returned HTTP %d", resp.StatusCode)
		}
		return nil
	}
	return errors.New("ARES traffic ingest unauthorized after re-login")
}
