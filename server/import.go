package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/samurai-io/ares/db"
)

const (
	maxAssetImportBytes = 5 << 20
	maxAssetImportRows  = 5000
)

type assetImportEdge struct {
	FromKind string
	FromVal  string
	ToKind   string
	ToVal    string
	Relation string
}

type assetImportResult struct {
	Assets []db.Asset
	Edges  []assetImportEdge
}

var assetKindRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

func cleanImportAsset(a db.Asset) (db.Asset, error) {
	a.Kind = strings.ToLower(strings.TrimSpace(a.Kind))
	if a.Kind == "" {
		a.Kind = "service"
	}
	if !assetKindRe.MatchString(a.Kind) {
		return db.Asset{}, fmt.Errorf("invalid asset kind %q", a.Kind)
	}
	a.Value = strings.TrimSpace(a.Value)
	if a.Value == "" {
		return db.Asset{}, errors.New("asset value is required")
	}
	if len(a.Value) > 512 {
		return db.Asset{}, errors.New("asset value exceeds 512 characters")
	}
	for _, r := range a.Value {
		if r == 0 || r == '\n' || r == '\r' || r == '\t' {
			return db.Asset{}, fmt.Errorf("asset value %q contains control characters", a.Value)
		}
	}
	a.Owner = strings.TrimSpace(a.Owner)
	a.CompanyID = strings.TrimSpace(a.CompanyID)
	if a.Labels == nil {
		a.Labels = []string{}
	}
	seenLabels := map[string]bool{}
	labels := a.Labels[:0]
	for _, l := range a.Labels {
		l = strings.TrimSpace(l)
		if l == "" || seenLabels[strings.ToLower(l)] {
			continue
		}
		seenLabels[strings.ToLower(l)] = true
		labels = append(labels, l)
		if len(labels) >= 64 {
			break
		}
	}
	a.Labels = append([]string{}, labels...)
	if len(a.Labels) == 0 {
		a.Labels = []string{"imported"}
	} else if !seenLabels["imported"] {
		a.Labels = append(a.Labels, "imported")
	}
	if a.Metadata == nil {
		a.Metadata = map[string]string{}
	}
	cleanMeta := map[string]string{}
	for k, v := range a.Metadata {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if len(k) > 128 {
			return db.Asset{}, fmt.Errorf("metadata key %q exceeds 128 characters", k)
		}
		cleanMeta[k] = strings.TrimSpace(v)
		if len(cleanMeta) >= 64 {
			break
		}
	}
	a.Metadata = cleanMeta
	a.ID = ""
	return a, nil
}

func dedupeAssets(in []db.Asset) ([]db.Asset, error) {
	out := make([]db.Asset, 0, len(in))
	seen := map[string]bool{}
	for _, a := range in {
		clean, err := cleanImportAsset(a)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(clean.Kind) + "\x00" + strings.ToLower(clean.Value)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, clean)
		if len(out) > maxAssetImportRows {
			return nil, fmt.Errorf("import exceeds max %d assets", maxAssetImportRows)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no assets found in import payload")
	}
	return out, nil
}

func parseCSVAssets(body []byte) ([]db.Asset, error) {
	body = bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF})
	r := csv.NewReader(bytes.NewReader(body))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("CSV header required: %w", err)
	}
	cols := map[string]int{}
	for i, h := range header {
		cols[strings.ToLower(strings.TrimSpace(h))] = i
	}
	if _, ok := cols["kind"]; !ok {
		return nil, errors.New("CSV header must include kind and value columns")
	}
	if _, ok := cols["value"]; !ok {
		return nil, errors.New("CSV header must include kind and value columns")
	}
	cell := func(row []string, idx int) string {
		if idx < 0 || idx >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[idx])
	}
	var assets []db.Asset
	known := map[string]bool{"kind": true, "value": true, "owner": true, "company_id": true, "labels": true, "metadata": true}
	for rowNum := 0; ; rowNum++ {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("CSV row %d: %w", rowNum+2, err)
		}
		if len(row) == 1 && strings.TrimSpace(row[0]) == "" {
			continue
		}
		a := db.Asset{
			Kind:      cell(row, cols["kind"]),
			Value:     cell(row, cols["value"]),
			Owner:     cell(row, cols["owner"]),
			CompanyID: cell(row, cols["company_id"]),
			Metadata:  map[string]string{},
		}
		if idx, ok := cols["company_id"]; ok {
			a.CompanyID = cell(row, idx)
		}
		if raw := cell(row, cols["labels"]); raw != "" {
			for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ';' || r == '|' || r == ',' }) {
				if p := strings.TrimSpace(part); p != "" {
					a.Labels = append(a.Labels, p)
				}
			}
		}
		if raw := cell(row, cols["metadata"]); raw != "" {
			if strings.HasPrefix(strings.TrimSpace(raw), "{") {
				_ = json.Unmarshal([]byte(raw), &a.Metadata)
			} else {
				for _, part := range strings.Split(raw, ";") {
					k, v, ok := strings.Cut(part, "=")
					if ok && strings.TrimSpace(k) != "" {
						a.Metadata[strings.TrimSpace(k)] = strings.TrimSpace(v)
					}
				}
			}
		}
		for name, idx := range cols {
			if known[name] {
				continue
			}
			if v := cell(row, idx); v != "" {
				a.Metadata[name] = v
			}
		}
		if len(a.Metadata) == 0 {
			a.Metadata["source_format"] = "csv"
		}
		assets = append(assets, a)
		if len(assets) > maxAssetImportRows*2 {
			return nil, fmt.Errorf("CSV import exceeds max %d rows", maxAssetImportRows)
		}
	}
	return assets, nil
}

func parseJSONAssets(body []byte) ([]db.Asset, error) {
	trimmed := bytes.TrimSpace(body)
	var assets []db.Asset
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &assets); err != nil {
			return nil, fmt.Errorf("invalid asset JSON array: %w", err)
		}
		return assets, nil
	}
	var wrapper struct {
		Assets []db.Asset `json:"assets"`
	}
	if err := json.Unmarshal(trimmed, &wrapper); err != nil {
		return nil, fmt.Errorf("invalid asset JSON: %w", err)
	}
	if len(wrapper.Assets) > 0 {
		return wrapper.Assets, nil
	}
	var single db.Asset
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, fmt.Errorf("invalid asset JSON: %w", err)
	}
	if strings.TrimSpace(single.Value) == "" {
		return nil, errors.New("JSON payload must be an asset, asset array, or {\"assets\":[...]}")
	}
	return []db.Asset{single}, nil
}

type nmapRun struct {
	Hosts []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status    nmapStatus     `xml:"status"`
	Addresses []nmapAddress  `xml:"address"`
	Hostnames []nmapHostname `xml:"hostnames>hostname"`
	Ports     []nmapPort     `xml:"ports>port"`
}

type nmapStatus struct {
	State string `xml:"state,attr"`
}

type nmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type nmapPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   string      `xml:"portid,attr"`
	State    nmapStatus  `xml:"state"`
	Service  nmapService `xml:"service"`
}

type nmapService struct {
	Name      string `xml:"name,attr"`
	Product   string `xml:"product,attr"`
	Version   string `xml:"version,attr"`
	ExtraInfo string `xml:"extrainfo,attr"`
	Tunnel    string `xml:"tunnel,attr"`
}

func parseNmapAssets(body []byte) (assetImportResult, error) {
	var run nmapRun
	if err := xml.Unmarshal(body, &run); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "nmaprun") {
			return assetImportResult{}, errors.New("XML import must be an Nmap XML (<nmaprun>) report")
		}
		return assetImportResult{}, fmt.Errorf("invalid Nmap XML: %w", err)
	}
	if len(run.Hosts) == 0 {
		return assetImportResult{}, errors.New("Nmap XML contains no hosts")
	}
	var res assetImportResult
	for _, h := range run.Hosts {
		if strings.EqualFold(strings.TrimSpace(h.Status.State), "down") {
			continue
		}
		hostMeta := map[string]string{"source_format": "nmap"}
		var hostAddr, hostKind string
		for _, a := range h.Addresses {
			addr := strings.TrimSpace(a.Addr)
			if addr == "" {
				continue
			}
			kind := "ip"
			switch strings.ToLower(a.AddrType) {
			case "ipv4", "ipv6":
				kind = "ip"
			case "mac":
				kind = "host"
			}
			if hostAddr == "" {
				hostAddr, hostKind = addr, kind
			}
			hostMeta["addrtype"] = strings.ToLower(a.AddrType)
			res.Assets = append(res.Assets, db.Asset{Kind: kind, Value: addr, Metadata: copyMeta(hostMeta)})
		}
		if hostAddr == "" {
			continue
		}
		for _, hn := range h.Hostnames {
			name := strings.TrimSpace(hn.Name)
			if name == "" {
				continue
			}
			res.Assets = append(res.Assets, db.Asset{
				Kind: "domain", Value: name,
				Labels:   []string{"nmap"},
				Metadata: map[string]string{"source_format": "nmap", "hostname_type": strings.TrimSpace(hn.Type), "resolves_to": hostAddr},
			})
			res.Edges = append(res.Edges, assetImportEdge{
				FromKind: "domain", FromVal: name, ToKind: hostKind, ToVal: hostAddr, Relation: "resolves_to",
			})
		}
		for _, p := range h.Ports {
			if p.State.State != "" && !strings.EqualFold(p.State.State, "open") && !strings.EqualFold(p.State.State, "open|filtered") {
				continue
			}
			port := strings.TrimSpace(p.PortID)
			if port == "" {
				continue
			}
			meta := map[string]string{
				"source_format": "nmap", "host": hostAddr, "port": port, "protocol": strings.TrimSpace(p.Protocol),
				"state": strings.TrimSpace(p.State.State), "service": strings.TrimSpace(p.Service.Name),
				"product": strings.TrimSpace(p.Service.Product), "version": strings.TrimSpace(p.Service.Version),
				"extrainfo": strings.TrimSpace(p.Service.ExtraInfo), "tunnel": strings.TrimSpace(p.Service.Tunnel),
			}
			value := hostAddr + ":" + port
			if proto := strings.TrimSpace(p.Protocol); proto != "" {
				value += "/" + proto
			}
			res.Assets = append(res.Assets, db.Asset{
				Kind: "service", Value: value, Labels: []string{"nmap", "open"}, Metadata: meta,
			})
		}
	}
	return res, nil
}

func copyMeta(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// parseAssetImport recognizes JSON, CSV, and Nmap XML payloads.
func parseAssetImport(body []byte) (assetImportResult, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return assetImportResult{}, errors.New("empty import payload")
	}
	var res assetImportResult
	switch trimmed[0] {
	case '{', '[':
		assets, err := parseJSONAssets(trimmed)
		if err != nil {
			return assetImportResult{}, err
		}
		res.Assets = assets
	case '<':
		parsed, err := parseNmapAssets(trimmed)
		if err != nil {
			return assetImportResult{}, err
		}
		res = parsed
	default:
		assets, err := parseCSVAssets(trimmed)
		if err != nil {
			return assetImportResult{}, err
		}
		res.Assets = assets
	}
	clean, err := dedupeAssets(res.Assets)
	if err != nil {
		return assetImportResult{}, err
	}
	res.Assets = clean
	return res, nil
}

func (s *Server) handleImportAssets(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAssetImportBytes))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "import payload too large (max 5 MiB)")
		return
	}
	parsed, err := parseAssetImport(body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	idByKey := map[string]string{}
	savedAssets := make([]db.Asset, 0, len(parsed.Assets))
	for _, a := range parsed.Assets {
		saved, err := s.store.UpsertAsset(r.Context(), a)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		idByKey[strings.ToLower(saved.Kind)+"\x00"+strings.ToLower(saved.Value)] = saved.ID
		savedAssets = append(savedAssets, saved)
	}
	existingEdges, _ := s.store.ListAssetEdges(r.Context())
	seenEdges := map[string]bool{}
	for _, e := range existingEdges {
		seenEdges[e.FromAssetID+"\x00"+e.ToAssetID+"\x00"+e.Relation] = true
	}
	var savedEdges []db.AssetEdge
	for _, spec := range parsed.Edges {
		from := idByKey[strings.ToLower(spec.FromKind)+"\x00"+strings.ToLower(spec.FromVal)]
		to := idByKey[strings.ToLower(spec.ToKind)+"\x00"+strings.ToLower(spec.ToVal)]
		if from == "" || to == "" || from == to {
			continue
		}
		key := from + "\x00" + to + "\x00" + spec.Relation
		if seenEdges[key] {
			continue
		}
		seenEdges[key] = true
		edge, err := s.store.AddAssetEdge(r.Context(), db.AssetEdge{FromAssetID: from, ToAssetID: to, Relation: spec.Relation})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		savedEdges = append(savedEdges, edge)
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"imported": len(savedAssets), "assets": savedAssets, "edges": savedEdges,
	})
}
