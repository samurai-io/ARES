package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/samurai-io/ares/egress"
)

// Search providers supported by the web_search tool.
const (
	SearchProviderDuckDuckGo = "duckduckgo"
	SearchProviderSearXNG    = "searxng"
	SearchProviderTavily     = "tavily"
	SearchProviderBrave      = "brave"
)

type searchConfig struct {
	Provider string
	URL      string
	APIKey   string
	Max      int
}

func envFirst(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func searchMaxResults() int {
	n := 6
	if raw := strings.TrimSpace(os.Getenv("ARES_SEARCH_MAX_RESULTS")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			n = parsed
		}
	}
	if n > 10 {
		n = 10
	}
	return n
}

func withHTTPS(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		raw = "https://" + raw
	}
	return strings.TrimRight(raw, "/")
}

// resolveSearchConfig selects the configured search provider. Provider names
// and credentials come from environment configuration so operators can use a
// governed named provider instead of HTML scraping.
func resolveSearchConfig() (searchConfig, error) {
	provider := strings.ToLower(strings.TrimSpace(envFirst("ARES_SEARCH_PROVIDER")))
	base := withHTTPS(envFirst("ARES_SEARCH_URL"))
	switch provider {
	case "":
		if base != "" {
			provider = SearchProviderSearXNG
		} else {
			provider = SearchProviderDuckDuckGo
		}
	case SearchProviderDuckDuckGo, SearchProviderSearXNG, SearchProviderTavily, SearchProviderBrave:
	default:
		return searchConfig{}, fmt.Errorf("unsupported ARES_SEARCH_PROVIDER %q (allowed: duckduckgo, searxng, tavily, brave)", provider)
	}
	cfg := searchConfig{Provider: provider, Max: searchMaxResults()}
	switch provider {
	case SearchProviderDuckDuckGo:
		cfg.URL = "https://html.duckduckgo.com/html/"
		if base != "" {
			cfg.URL = base + "/search"
		}
	case SearchProviderSearXNG:
		cfg.URL = withHTTPS(envFirst("ARES_SEARXNG_URL"))
		if cfg.URL == "" {
			cfg.URL = base
		}
		if cfg.URL == "" {
			return searchConfig{}, errors.New("searxng provider requires ARES_SEARXNG_URL or ARES_SEARCH_URL")
		}
		cfg.URL += "/search"
	case SearchProviderTavily:
		cfg.APIKey = envFirst("ARES_TAVILY_API_KEY", "TAVILY_API_KEY")
		if cfg.APIKey == "" {
			return searchConfig{}, errors.New("tavily provider requires ARES_TAVILY_API_KEY or TAVILY_API_KEY")
		}
		cfg.URL = withHTTPS(envFirst("ARES_TAVILY_URL"))
		if cfg.URL == "" {
			cfg.URL = "https://api.tavily.com/search"
		}
	case SearchProviderBrave:
		cfg.APIKey = envFirst("ARES_BRAVE_SEARCH_API_KEY", "BRAVE_SEARCH_API_KEY")
		if cfg.APIKey == "" {
			return searchConfig{}, errors.New("brave provider requires ARES_BRAVE_SEARCH_API_KEY or BRAVE_SEARCH_API_KEY")
		}
		cfg.URL = withHTTPS(envFirst("ARES_BRAVE_URL"))
		if cfg.URL == "" {
			cfg.URL = "https://api.search.brave.com/res/v1/web/search"
		}
	}
	return cfg, nil
}

func buildSearchRequest(ctx context.Context, cfg searchConfig, query string) (*http.Request, error) {
	if strings.TrimSpace(query) == "" {
		return nil, errors.New("query is required")
	}
	var req *http.Request
	var err error
	switch cfg.Provider {
	case SearchProviderTavily:
		payload, _ := json.Marshal(map[string]any{
			"api_key": cfg.APIKey, "query": query, "max_results": cfg.Max,
			"search_depth": "basic",
		})
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
	case SearchProviderBrave:
		u, perr := url.Parse(cfg.URL)
		if perr != nil {
			return nil, perr
		}
		q := u.Query()
		q.Set("q", query)
		q.Set("count", strconv.Itoa(cfg.Max))
		u.RawQuery = q.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("X-Subscription-Token", cfg.APIKey)
	default:
		u, perr := url.Parse(cfg.URL)
		if perr != nil {
			return nil, perr
		}
		q := u.Query()
		q.Set("q", query)
		u.RawQuery = q.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
	}
	req.Header.Set("User-Agent", "ARES-X/1.0")
	return req, nil
}

var searxLinkRe = regexp.MustCompile(`(?is)<a[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>`)

func extractSearxResults(html string) string {
	matches := searxLinkRe.FindAllStringSubmatch(html, 24)
	seen := map[string]bool{}
	var out []string
	for _, m := range matches {
		link := strings.TrimSpace(m[1])
		title := strings.TrimSpace(tagRe.ReplaceAllString(m[2], ""))
		if link == "" || seen[link] || strings.Contains(link, "/preferences") {
			continue
		}
		seen[link] = true
		if title == "" {
			title = link
		}
		out = append(out, fmt.Sprintf("- %s — %s", title, link))
		if len(out) >= 10 {
			break
		}
	}
	return strings.Join(out, "\n")
}

func formatJSONSearch(provider, body string, max int) (string, error) {
	switch provider {
	case SearchProviderTavily:
		var out struct {
			Results []struct {
				Title   string `json:"title"`
				URL     string `json:"url"`
				Content string `json:"content"`
			} `json:"results"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			return "", fmt.Errorf("tavily response parse failed: %w", err)
		}
		var lines []string
		for i, r := range out.Results {
			if i >= max {
				break
			}
			lines = append(lines, fmt.Sprintf("- %s — %s\n  %s", r.Title, r.URL, truncateStr(strings.TrimSpace(r.Content), 240)))
		}
		return strings.Join(lines, "\n"), nil
	case SearchProviderBrave:
		var out struct {
			Web struct {
				Results []struct {
					Title       string `json:"title"`
					URL         string `json:"url"`
					Description string `json:"description"`
				} `json:"results"`
			} `json:"web"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			return "", fmt.Errorf("brave response parse failed: %w", err)
		}
		var lines []string
		for i, r := range out.Web.Results {
			if i >= max {
				break
			}
			lines = append(lines, fmt.Sprintf("- %s — %s\n  %s", r.Title, r.URL, truncateStr(strings.TrimSpace(r.Description), 240)))
		}
		return strings.Join(lines, "\n"), nil
	}
	return "", fmt.Errorf("provider %q does not return JSON", provider)
}

func runSearch(ctx context.Context, client *http.Client, cfg searchConfig, query string) (string, error) {
	req, err := buildSearchRequest(ctx, cfg, query)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("search provider %s returned HTTP %d", cfg.Provider, resp.StatusCode)
	}
	switch cfg.Provider {
	case SearchProviderTavily, SearchProviderBrave:
		return formatJSONSearch(cfg.Provider, string(body), cfg.Max)
	case SearchProviderSearXNG:
		if out := extractSearxResults(string(body)); out != "" {
			return out, nil
		}
		return extractSearchResults(string(body)), nil
	default:
		return extractSearchResults(string(body)), nil
	}
}

// performWebSearch runs a governed web search against the configured named
// provider. Every destination is validated by the egress governor before any
// request is sent.
func performWebSearch(ctx context.Context, gov *egress.Governor, query string) (string, string, error) {
	cfg, err := resolveSearchConfig()
	if err != nil {
		return "", "", err
	}
	if gov == nil {
		gov = egress.NewGovernor(egress.Config{})
	}
	probe, err := buildSearchRequest(ctx, cfg, query)
	if err != nil {
		return "", "", err
	}
	if _, err := gov.ValidateURL(ctx, probe.URL.String(), false); err != nil {
		return "", cfg.Provider, err
	}
	out, err := runSearch(ctx, gov.NewClient(false), cfg, query)
	if err != nil {
		return "", cfg.Provider, err
	}
	if strings.TrimSpace(out) == "" {
		out = "No search results returned."
	}
	return truncateStr(out, 4000), cfg.Provider, nil
}
