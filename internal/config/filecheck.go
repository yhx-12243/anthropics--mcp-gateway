package config

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func filePathProblem(path string) string {
	if slices.Contains(strings.Split(path, "/"), "..") {
		return fmt.Sprintf("path %q goes up a directory with \"..\": write the path without it", path)
	}
	info, err := os.Stat(filepath.Clean(path))
	if err != nil {
		return ""
	}
	if !info.Mode().IsRegular() {
		return fmt.Sprintf("path %q is not a regular file: use a regular file, not a pipe, a device or a directory", path)
	}
	return ""
}

func (c *Config) pathProblems() []string {
	fields := [3]struct {
		name string
		path string
	}{
		{"tls.cert_file", c.TLS.CertFile},
		{"tls.key_file", c.TLS.KeyFile},
		{"upstream.tls.ca_file", c.Upstream.TLS.CAFile},
	}

	var problems []string
	for _, f := range fields {
		if f.path == "" {
			continue
		}
		if p := filePathProblem(f.path); p != "" {
			problems = append(problems, f.name+": "+p)
		}
	}
	return problems
}
