// Command console serves the ARES dashboard and its same-origin API.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"time"
)

func console(assets string, workspace *url.URL, modelServer string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(assets, "index.html"))
	})
	for _, file := range []string{"app.js", "app.css", "example.json", "third-party.txt"} {
		mux.HandleFunc("GET /static/"+file, func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, filepath.Join(assets, file))
		})
	}

	proxy := &httputil.ReverseProxy{
		Rewrite: func(req *httputil.ProxyRequest) {
			req.SetURL(workspace)
			req.Out.Host = req.In.Host
		},
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			IdleConnTimeout:       60 * time.Second,
			ResponseHeaderTimeout: 120 * time.Second,
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Workspace unavailable", http.StatusBadGateway)
		},
	}
	mux.HandleFunc("GET /api/services", serviceOverview(workspace, modelServer))
	for _, path := range []string{"/api/", "/mcp", "/metrics", "/health"} {
		mux.Handle(path, proxy)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "localhost" && host != "127.0.0.1" {
			http.Error(w, "Invalid host", http.StatusBadRequest)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host && origin != "https://"+r.Host {
			http.Error(w, "Invalid origin", http.StatusBadRequest)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8797", "dashboard listen address")
	assets := flag.String("assets", "../static", "directory containing the built dashboard")
	upstream := flag.String("workspace", "http://127.0.0.1:8798", "internal evidence service")
	modelServer := flag.String("model", "http://127.0.0.1:11449", "local Ollama service")
	check := flag.Bool("check", false, "check dashboard and database readiness")
	flag.Parse()
	if *check {
		client := http.Client{Timeout: 4 * time.Second}
		res, err := client.Get("http://127.0.0.1:8797/health")
		if err != nil {
			log.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			log.Fatal(res.Status)
		}
		return
	}
	target, err := url.Parse(*upstream)
	if err != nil || target.Scheme != "http" || target.Host == "" {
		log.Fatal("Invalid workspace URL")
	}
	server := http.Server{
		Addr: *listen, Handler: console(*assets, target, *modelServer),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 130 * time.Second, IdleTimeout: 60 * time.Second,
	}
	log.Printf("ARES console listening on %s", *listen)
	log.Fatal(server.ListenAndServe())
}
