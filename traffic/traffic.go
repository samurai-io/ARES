package traffic

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type Receipt struct {
	ID            string            `json:"id"`
	TaskID        string            `json:"task_id,omitempty"`
	Protocol      string            `json:"protocol"`
	Method        string            `json:"method,omitempty"`
	Target        string            `json:"target"`
	StatusCode    int               `json:"status_code,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	RequestBody   string            `json:"request_body,omitempty"`
	ResponseBody  string            `json:"response_body,omitempty"`
	ContentDigest string            `json:"content_digest"`
	PrevHash      string            `json:"prev_hash"`
	ChainHash     string            `json:"chain_hash"`
	Source        string            `json:"source"`
	CapturedAt    time.Time         `json:"captured_at"`
}

var redactedHeaders = map[string]struct{}{
	"authorization": {}, "proxy-authorization": {}, "cookie": {}, "set-cookie": {}, "x-api-key": {}, "x-auth-token": {},
}

func Seal(r Receipt, prevHash string) Receipt {
	if r.CapturedAt.IsZero() {
		r.CapturedAt = time.Now().UTC()
	}
	if r.Protocol == "" {
		r.Protocol = "http"
	}
	if r.Source == "" {
		r.Source = "imported"
	}
	clean := make(map[string]string, len(r.Headers))
	for k, v := range r.Headers {
		if _, secret := redactedHeaders[strings.ToLower(strings.TrimSpace(k))]; secret {
			clean[k] = "[REDACTED]"
		} else {
			clean[k] = v
		}
	}
	r.Headers = clean
	payload, _ := json.Marshal(struct {
		Protocol     string            `json:"protocol"`
		Method       string            `json:"method"`
		Target       string            `json:"target"`
		StatusCode   int               `json:"status_code"`
		Headers      map[string]string `json:"headers"`
		RequestBody  string            `json:"request_body"`
		ResponseBody string            `json:"response_body"`
		Source       string            `json:"source"`
		CapturedAt   string            `json:"captured_at"`
	}{r.Protocol, r.Method, r.Target, r.StatusCode, r.Headers, r.RequestBody, r.ResponseBody, r.Source, r.CapturedAt.UTC().Format(time.RFC3339Nano)})
	sum := sha256.Sum256(payload)
	r.ContentDigest = hex.EncodeToString(sum[:])
	r.PrevHash = prevHash
	chain := sha256.Sum256([]byte(prevHash + ":" + r.ContentDigest))
	r.ChainHash = hex.EncodeToString(chain[:])
	return r
}

func VerifyChain(receipts []Receipt) (bool, int, error) {
	prev := ""
	for i, r := range receipts {
		if r.PrevHash != prev {
			return false, i, fmt.Errorf("receipt %s: prev_hash mismatch", r.ID)
		}
		re := Seal(r, prev)
		if re.ContentDigest != r.ContentDigest || re.ChainHash != r.ChainHash {
			return false, i, fmt.Errorf("receipt %s: digest/chain mismatch", r.ID)
		}
		prev = r.ChainHash
	}
	return true, -1, nil
}
