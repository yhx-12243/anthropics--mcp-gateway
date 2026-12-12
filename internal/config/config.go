package config

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

type Config struct {
	ListenAddr        string         `yaml:"listen_addr"`
	LogLevel          string         `yaml:"log_level"`
	ShutdownTimeout   Duration       `yaml:"shutdown_timeout"`
	TLS               TLSConfig      `yaml:"tls"`
	Routes            RouteMap       `yaml:"routes"`
	TunnelDomain      string         `yaml:"tunnel_domain"`
	LocalTunnelClient bool           `yaml:"local_tunnel_client"`
	Upstream          UpstreamConfig `yaml:"upstream"`
	UnknownKeys       []string       `yaml:"-"`
	PathProblems      []string       `yaml:"-"`
}

type TLSConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type UpstreamConfig struct {
	AllowedIPs          []string          `yaml:"allowed_ips"`
	DisableIPValidation bool              `yaml:"disable_ip_validation"`
	TLS                 UpstreamTLSConfig `yaml:"tls"`
}

type UpstreamTLSConfig struct {
	CAFile           string `yaml:"ca_file"`
	IncludeSystemCAs bool   `yaml:"include_system_cas"`
}

type Route struct {
	Host   string
	Port   string
	UseTLS bool
}

type RouteMap map[string]*Route

func (r *RouteMap) UnmarshalYAML(value *yaml.Node) error {
	var raw map[string]string
	if err := value.Decode(&raw); err != nil {
		return err
	}

	*r = make(RouteMap, len(raw))
	for k, v := range raw {
		lower := strings.ToLower(k)
		if _, exists := (*r)[lower]; exists {
			return fmt.Errorf("route %q is listed more than once (route keys are case-insensitive)", lower)
		}
		route, err := parseRoute(v)
		if err != nil {
			(*r)[lower] = nil
			continue
		}
		(*r)[lower] = route
	}
	return nil
}

func parseRoute(raw string) (*Route, error) {
	if raw == "" {
		return nil, errors.New("empty upstream")
	}

	var addr string
	useTLS := strings.HasPrefix(raw, "https://")
	if useTLS {
		addr = strings.TrimPrefix(raw, "https://")
	} else if after, ok := strings.CutPrefix(raw, "http://"); ok {
		addr = after
	} else {
		return nil, errors.New("missing scheme")
	}

	if strings.Contains(addr, "/") {
		return nil, errors.New("path not allowed in upstream")
	}
	if strings.ContainsAny(addr, "@?#") {
		return nil, errors.New("user info, query and fragment are not allowed in upstream (host:port only)")
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("port %q is not a number between 1 and 65535", port)
	}

	return &Route{
		Host:   host,
		Port:   port,
		UseTLS: useTLS,
	}, nil
}

var unknownFieldPattern = regexp.MustCompile(`(?s)^line (\d+): field (.*) not found in type \S+$`)

func Load(path string) (*Config, error) {
	if problem := filePathProblem(path); problem != "" {
		return nil, fmt.Errorf("reading config file: %s", problem)
	}

	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("reading config file: %w", err)
	}

	cfg := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config file: %w", err)
	}

	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("parsing config file: the file must contain exactly one YAML document (found a second document after ---)")
	}

	if unknown := unknownKeys(data); len(unknown) > 0 {
		if cfg.LocalTunnelClient {
			return nil, fmt.Errorf("config file %s: unknown key %s", path, strings.Join(unknown, ", "))
		}
		cfg.UnknownKeys = unknown
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating config: %w", err)
	}

	if problems := cfg.pathProblems(); len(problems) > 0 {
		if cfg.LocalTunnelClient {
			return nil, fmt.Errorf("validating config: %s", strings.Join(problems, "; "))
		}
		cfg.PathProblems = problems
	}

	if cfg.ShutdownTimeout == 0 {
		cfg.ShutdownTimeout = Duration(30 * time.Second)
	}
	cfg.TunnelDomain = strings.ToLower(cfg.TunnelDomain)

	return cfg, nil
}

func unknownKeys(data []byte) []string {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var probe Config
	err := dec.Decode(&probe)
	if err == nil || errors.Is(err, io.EOF) {
		return nil
	}

	var typeErr *yaml.TypeError
	var msgs []string
	if errors.As(err, &typeErr) {
		msgs = typeErr.Errors
	}

	var found []string
	for _, msg := range msgs {
		m := unknownFieldPattern.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		found = append(found, strconv.Quote(m[2])+" (line "+m[1]+")")
	}

	if len(found) == 0 || len(found) < len(msgs) {
		found = append(found, "a key that the parser did not name")
	}

	return found
}

func (c *Config) Validate() error {
	var errs []error

	if c.ListenAddr == "" {
		errs = append(errs, errors.New("listen_addr is required"))
	}

	switch strings.ToLower(c.LogLevel) {
	case "", "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log_level %q is invalid: must be debug, info, warn, or error", c.LogLevel))
	}

	if c.ShutdownTimeout < 0 {
		errs = append(errs, errors.New("shutdown_timeout must be positive"))
	}

	if c.TLS.CertFile == "" {
		errs = append(errs, errors.New("tls.cert_file is required"))
	}

	if c.TLS.KeyFile == "" {
		errs = append(errs, errors.New("tls.key_file is required"))
	}

	if len(c.Routes) == 0 {
		errs = append(errs, errors.New("at least one route is required"))
	}

	hasTLS := false
	for host, route := range c.Routes {
		if route == nil {
			errs = append(errs, fmt.Errorf("route for %q: invalid upstream (must be scheme://host:port)", host))
			continue
		}
		if route.UseTLS {
			hasTLS = true
		}
	}

	if hasTLS && c.Upstream.TLS.CAFile == "" && !c.Upstream.TLS.IncludeSystemCAs {
		errs = append(errs, errors.New("upstream.tls: ca_file or include_system_cas must be set when using https:// routes"))
	}

	if len(c.Upstream.AllowedIPs) > 0 && c.Upstream.DisableIPValidation {
		errs = append(errs, errors.New("upstream: cannot set both allowed_ips and disable_ip_validation"))
	}

	for _, entry := range c.Upstream.AllowedIPs {
		prefix, prefixErr := netip.ParsePrefix(entry)
		addr, addrErr := netip.ParseAddr(entry)
		if prefixErr != nil && addrErr != nil {
			errs = append(errs, fmt.Errorf("upstream.allowed_ips: %q is not a valid IP address or CIDR range", entry))
			continue
		}
		if (prefixErr == nil && prefix.Addr().Is6()) || (addrErr == nil && addr.Is6()) {
			errs = append(errs, fmt.Errorf("upstream.allowed_ips: %q: IPv6 is not supported", entry))
		}
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func (c *Config) LookupRoute(host string) *Route {
	lower := strings.ToLower(host)
	if route := c.Routes[lower]; route != nil {
		return route
	}
	if c.TunnelDomain == "" {
		return nil
	}
	if prefix, ok := strings.CutSuffix(lower, "."+c.TunnelDomain); ok {
		return c.Routes[prefix]
	}
	return nil
}

func (c *Config) SNIAllowed(sni string) bool {
	if c.TunnelDomain == "" {
		return true
	}
	name, ok := hostNameLower(sni)
	if !ok {
		return false
	}
	if strings.HasSuffix(name, "."+c.TunnelDomain) {
		return true
	}
	if !strings.Contains(name, ".") {
		return false
	}
	return c.Routes[name] != nil
}

func hostNameLower(s string) (string, bool) {
	if len(s) == 0 || s[0] == '.' || s[len(s)-1] == '.' {
		return "", false
	}
	if strings.Contains(s, "..") {
		return "", false
	}
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '.', c == '_':
		case 'A' <= c && c <= 'Z':
			b[i] = c + ('a' - 'A')
		default:
			return "", false
		}
	}
	return string(b), true
}

func (c *Config) LoadUpstreamCAs() (*x509.CertPool, error) {
	if c.Upstream.TLS.CAFile == "" && !c.Upstream.TLS.IncludeSystemCAs {
		return nil, nil
	}

	var pool *x509.CertPool
	if c.Upstream.TLS.IncludeSystemCAs {
		var err error
		pool, err = x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("loading system CA pool: %w", err)
		}
	}

	if c.Upstream.TLS.CAFile != "" {
		caPEM, err := os.ReadFile(c.Upstream.TLS.CAFile)
		if err != nil {
			return nil, fmt.Errorf("reading CA file: %w", err)
		}
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("failed to parse CA certificates from %s", c.Upstream.TLS.CAFile)
		}
	}

	return pool, nil
}
