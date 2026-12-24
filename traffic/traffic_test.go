package traffic

import (
	"testing"
	"time"
)

func TestSealRedactionAndChainVerification(t *testing.T) {
	base := Receipt{
		ID: "r1", TaskID: "t1", Method: "POST", Target: "https://app.example.org/login",
		StatusCode: 200, Headers: map[string]string{
			"Authorization": "Bearer secret", "Cookie": "sid=abc", "X-Trace": "ok",
		},
		RequestBody: `{"u":"a"}`, ResponseBody: `{"ok":true}`, Source: "proxy",
		CapturedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	r1 := Seal(base, "")
	if r1.Headers["Authorization"] != "[REDACTED]" || r1.Headers["Cookie"] != "[REDACTED]" || r1.Headers["X-Trace"] != "ok" {
		t.Fatalf("sensitive headers not redacted: %+v", r1.Headers)
	}
	if r1.Protocol != "http" || r1.ContentDigest == "" || r1.ChainHash == "" || r1.PrevHash != "" {
		t.Fatalf("seal fields missing: %+v", r1)
	}
	again := Seal(base, "")
	if again.ContentDigest != r1.ContentDigest || again.ChainHash != r1.ChainHash {
		t.Fatal("seal must be deterministic for same content")
	}
	r2 := Seal(Receipt{ID: "r2", Method: "GET", Target: "https://app.example.org/home", CapturedAt: time.Date(2026, 1, 2, 3, 4, 6, 0, time.UTC)}, r1.ChainHash)
	if r2.PrevHash != r1.ChainHash || r2.ChainHash == r1.ChainHash {
		t.Fatalf("chain linkage wrong: %+v", r2)
	}

	ok, idx, err := VerifyChain([]Receipt{r1, r2})
	if !ok || idx != -1 || err != nil {
		t.Fatalf("valid chain rejected: ok=%v idx=%d err=%v", ok, idx, err)
	}

	tampered := r2
	tampered.ResponseBody = "tampered"
	if ok, idx, _ := VerifyChain([]Receipt{r1, tampered}); ok || idx != 1 {
		t.Fatalf("tampered receipt accepted at %d", idx)
	}
	if ok, idx, _ := VerifyChain([]Receipt{r2}); ok || idx != 0 {
		t.Fatalf("orphan receipt accepted at %d", idx)
	}
	if ok, _, _ := VerifyChain([]Receipt{r2, r1}); ok {
		t.Fatal("reordered chain accepted")
	}
}
