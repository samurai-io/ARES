package intercept

import "testing"

func TestValidateScopeMarkdown(t *testing.T) {
	incomplete := "Owner: Alice\nProduction testing allowed: no\n"
	doc := ValidateScopeMarkdown(incomplete)
	if doc.Valid || len(doc.MissingFields) == 0 {
		t.Fatalf("expected incomplete SCOPE.md rejected, got %+v", doc)
	}
	complete := `Owner: Alice
Authorization: Signed ticket SEC-101 2026-12-24
In-scope targets: staging.example.org
Out of scope: prod.example.org
Test window: 2026-12-24 09:00-17:00 UTC
Test accounts: viewer-test, analyst-test
Production testing allowed: no
Emergency contact: sec@example.org`
	doc2 := ValidateScopeMarkdown(complete)
	if !doc2.Valid {
		t.Fatalf("expected complete SCOPE.md valid, missing=%v", doc2.MissingFields)
	}
}
