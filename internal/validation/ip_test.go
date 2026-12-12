package validation

import (
	"errors"
	"net"
	"testing"
)

func TestIPValidator(t *testing.T) {
	v, err := NewIPValidator(nil, false)
	if err != nil {
		t.Fatalf("NewIPValidator: %v", err)
	}

	for _, ipStr := range []string{"10.1.2.3", "172.16.0.1", "192.168.1.1"} {
		if err := v.ValidateIP(net.ParseIP(ipStr)); err != nil {
			t.Errorf("expected private IP %s allowed, got %v", ipStr, err)
		}
	}
	for _, ipStr := range []string{"127.0.0.1", "8.8.8.8", "::1", "2001:db8::1"} {
		err := v.ValidateIP(net.ParseIP(ipStr))
		if !errors.Is(err, ErrIPValidationFailed) {
			t.Errorf("expected %s rejected with ErrIPValidationFailed, got %v", ipStr, err)
		}
	}

	vAllow, err := NewIPValidator([]string{"127.0.0.1", "203.0.113.0/24"}, false)
	if err != nil {
		t.Fatalf("NewIPValidator allowed list: %v", err)
	}
	if err := vAllow.ValidateIP(net.ParseIP("127.0.0.1")); err != nil {
		t.Errorf("expected 127.0.0.1 allowed: %v", err)
	}
	if err := vAllow.ValidateIP(net.ParseIP("10.0.0.1")); !errors.Is(err, ErrIPValidationFailed) {
		t.Errorf("expected 10.0.0.1 rejected when explicit allowed_ips is set, got %v", err)
	}

	vDisabled, _ := NewIPValidator(nil, true)
	if err := vDisabled.ValidateIP(net.ParseIP("8.8.8.8")); err != nil {
		t.Errorf("expected public IP allowed when disabled: %v", err)
	}
	if err := vDisabled.ValidateIP(nil); !errors.Is(err, ErrIPValidationFailed) {
		t.Errorf("expected nil IP still rejected even when disabled: %v", err)
	}
}
