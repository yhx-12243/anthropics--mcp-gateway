package logging

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
)

func TestRedactPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"/", "/"},
		{"///", "/"},
		{"/mcp", "/mcp"},
		{"/MCP/secret/123", "/MCP/…(2 more)"},
		{"/healthz", "/healthz"},
		{"/secret", "/…(1 segment)"},
		{"/secret/token/abc", "/…(3 segments)"},
	}
	for _, tc := range cases {
		if got := RedactPath(tc.in); got != tc.want {
			t.Errorf("RedactPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSetupAndContext(t *testing.T) {
	var buf bytes.Buffer
	if err := SetupWithWriter(&buf, ""); err != nil {
		t.Fatalf("SetupWithWriter default: %v", err)
	}
	if err := SetupWithWriter(&buf, "bogus"); err == nil {
		t.Fatalf("expected error for invalid log level")
	}

	logger := slog.New(slog.NewJSONHandler(&buf, nil)).With("k", "v")
	ctx := WithLogger(context.Background(), logger)
	if FromContext(ctx) != logger {
		t.Fatalf("FromContext did not return attached logger")
	}
	if id := GenerateID(); len(id) != 32 {
		t.Fatalf("GenerateID len = %d, want 32", len(id))
	}
}
