package gateway

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStripHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/mcp", nil)
	req.Header.Set("Connection", "keep-alive, X-Custom-Hop")
	req.Header.Set("X-Custom-Hop", "drop-me")
	req.Header.Set("Keep-Alive", "timeout=5")
	req.Header.Set("Cf-Connecting-Ip", "1.2.3.4")
	req.Header.Set("Cf-Ray", "abc")
	req.Header.Set("Cdn-Loop", "cloudflare")
	req.Header.Set("Cookie", "sid=secret")
	req.Header.Set("Authorization", "Bearer keep-me")

	stripHeaders(req)

	for _, dropped := range []string{"Connection", "X-Custom-Hop", "Keep-Alive", "Cf-Connecting-Ip", "Cf-Ray", "Cdn-Loop", "Cookie"} {
		if req.Header.Get(dropped) != "" {
			t.Errorf("expected header %s to be stripped", dropped)
		}
	}
	if req.Header.Get("Authorization") != "Bearer keep-me" {
		t.Errorf("expected Authorization header preserved")
	}
}

func TestHeadLimitReader(t *testing.T) {
	lr := &headLimitReader{r: bytes.NewBufferString("0123456789")}
	lr.limit(4)

	buf := make([]byte, 8)
	n, err := lr.Read(buf)
	if err != nil || n != 4 || string(buf[:n]) != "0123" {
		t.Fatalf("first read = (%d, %q, %v)", n, string(buf[:n]), err)
	}

	_, err = lr.Read(buf)
	if !errors.Is(err, errRequestHeadTooLarge) {
		t.Fatalf("expected errRequestHeadTooLarge, got %v", err)
	}

	lr.unlimit()
	rest, err := io.ReadAll(lr)
	if err != nil || string(rest) != "456789" {
		t.Fatalf("after unlimit = (%q, %v)", string(rest), err)
	}
}

func TestIsLoopbackPeer(t *testing.T) {
	if !isLoopbackPeer("127.0.0.1:54321") {
		t.Errorf("expected 127.0.0.1 loopback")
	}
	if !isLoopbackPeer("[::1]:54321") {
		t.Errorf("expected ::1 loopback")
	}
	if isLoopbackPeer("10.0.0.2:54321") {
		t.Errorf("expected 10.0.0.2 non-loopback")
	}
	if isLoopbackPeer("not-an-addr") {
		t.Errorf("expected invalid addr false")
	}
}
