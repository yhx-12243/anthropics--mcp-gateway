package validation

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// ErrIPValidationFailed is matched by gateway.(*Gateway).proxyRequest via errors.Is.
var ErrIPValidationFailed = errors.New("IP validation failed")

var privateIPv4Nets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

type IPValidator struct {
	allowedNets         []netip.Prefix
	disableIPValidation bool
}

func NewIPValidator(allowedIPs []string, disableIPValidation bool) (*IPValidator, error) {
	v := &IPValidator{
		disableIPValidation: disableIPValidation,
	}

	for _, entry := range allowedIPs {
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			v.allowedNets = append(v.allowedNets, prefix)
			continue
		}
		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid IP or CIDR %q: %w", entry, err)
		}
		v.allowedNets = append(v.allowedNets, netip.PrefixFrom(addr, addr.BitLen()))
	}

	return v, nil
}

func (v *IPValidator) ValidateIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("%w: invalid IP address", ErrIPValidationFailed)
	}
	addr = addr.Unmap()

	if v.disableIPValidation {
		return nil
	}

	if addr.Is6() {
		return fmt.Errorf("%w: IPv6 not supported", ErrIPValidationFailed)
	}

	if len(v.allowedNets) > 0 {
		for _, prefix := range v.allowedNets {
			if prefix.Contains(addr) {
				return nil
			}
		}
		return fmt.Errorf("%w: %s not in allowed list", ErrIPValidationFailed, addr)
	}

	if !isPrivateIP(addr) {
		return fmt.Errorf("%w: %s is not a private address", ErrIPValidationFailed, addr)
	}
	return nil
}

func isPrivateIP(addr netip.Addr) bool {
	for _, prefix := range privateIPv4Nets {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (v *IPValidator) ResolveAndValidate(host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if err := v.ValidateIP(ip); err != nil {
			return nil, err
		}
		return ip, nil
	}

	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, fmt.Errorf("DNS lookup failed: %w", err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses found for %s", host)
	}

	var lastErr error
	for _, ip := range ips {
		if err := v.ValidateIP(ip); err == nil {
			return ip, nil
		} else {
			lastErr = err
		}
	}
	return nil, lastErr
}
