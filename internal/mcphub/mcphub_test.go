package mcphub

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPHubCatalogAndHandshake(t *testing.T) {
	cat := Catalog()
	if len(cat) != 61 {
		t.Fatalf("expected 61 federated MCP tools (8 L7 + 53 L1-L6), got %d", len(cat))
	}

	hub := NewHub("", t.TempDir()+"/runs.ndjson")
	hub.UpstreamFn = func(_ context.Context, binary, toolName string, _ json.RawMessage) (string, bool, error) {
		return "proxied:" + binary + ":" + toolName, false, nil
	}

	stdin := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n" +
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"raksa_defense_coverage","arguments":{"status":"covered"}}}` + "\n" +
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"pipeguard_scan_repo","arguments":{"path":"."}}}` + "\n",
	)
	var stdout bytes.Buffer
	if err := hub.ServeStreams(stdin, &stdout); err != nil {
		t.Fatalf("ServeStreams: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC responses, got %d:\n%s", len(lines), stdout.String())
	}

	var listResp struct {
		Result struct {
			Tools []struct {
				Name        string          `json:"name"`
				Annotations map[string]bool `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Result.Tools) != 61 {
		t.Fatalf("tools/list returned %d tools, want 61", len(listResp.Result.Tools))
	}
	for _, tool := range listResp.Result.Tools {
		wantReadOnly := tool.Name != "hostguard_fim_snapshot" && tool.Name != "siem_check_suppression" && tool.Name != "siem_triage_case"
		wantIdempotent := tool.Name != "siem_check_suppression" && tool.Name != "siem_triage_case"
		wantOpenWorld := tool.Name == "webshield_audit_headers" ||
			tool.Name == "pipeguard_scan_deps" ||
			tool.Name == "pipeguard_scan_repo" ||
			tool.Name == "pipeguard_scan_image" ||
			tool.Name == "iocscan_scan_path" ||
			tool.Name == "iocscan_check_hash"
		for key, want := range map[string]bool{
			"readOnlyHint":    wantReadOnly,
			"destructiveHint": false,
			"idempotentHint":  wantIdempotent,
			"openWorldHint":   wantOpenWorld,
		} {
			got, ok := tool.Annotations[key]
			if !ok || got != want {
				t.Fatalf("tool %s annotation %s = (%v, %v), want (%v, true)", tool.Name, key, got, ok, want)
			}
		}
	}

	if !strings.Contains(lines[2], "Reconnaissance") {
		t.Fatalf("expected attack coverage matrix in id=3 response, got: %s", lines[2])
	}
	if !strings.Contains(lines[3], "proxied:raksa-pipeguard:pipeguard_scan_repo") {
		t.Fatalf("expected upstream dispatch in id=4 response, got: %s", lines[3])
	}
}
