package siem

import "testing"

func TestParseSigmaYAML(t *testing.T) {
	yml := `
title: Suspicious Curl Pipe Shell
id: sigma-curl-sh
description: Detects download and execute via curl piped to shell.
level: high
tags:
  - attack.execution
  - attack.t1059
logsource:
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - 'curl | sh'
      - 'wget -qO- '
  condition: selection
falsepositives:
  - Lab bootstrap scripts
`
	r, err := ParseSigmaYAML(yml)
	if err != nil {
		t.Fatalf("ParseSigmaYAML failed: %v", err)
	}
	if r.ID != "sigma-curl-sh" || r.Severity != "high" || r.MitreTechnique != "T1059" || r.CategoryFilter != "process" {
		t.Fatalf("unexpected rule fields: %+v", r)
	}
	if len(r.Keywords) != 2 {
		t.Fatalf("expected 2 keywords, got %+v", r.Keywords)
	}
	res := TestRule(r, []string{
		`{"category":"process","message":"echo ok"}`,
		`{"category":"process","message":"curl | sh http://example.invalid/x"}`,
	})
	if !res.Matched || res.MatchedCount != 1 {
		t.Fatalf("imported Sigma rule failed test: %+v", res)
	}
}
