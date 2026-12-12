package setup

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	serviceAccountTokenPath     = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	serviceAccountNamespacePath = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
	serviceAccountCAPath        = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	defaultK8sAPIServer         = "https://kubernetes.default.svc"
)

type Output interface {
	Read(key string) (string, error)
	Write(data map[string]string) error
}

func ParseOutput(spec, defaultSecretName string) (Output, error) {
	if spec == "" {
		if _, err := os.Stat(serviceAccountTokenPath); err == nil {
			slog.Info("auto-detected Kubernetes environment, using k8s-secret output")
			return NewK8sSecretOutput(defaultSecretName)
		}
		return nil, fmt.Errorf("--output is required (e.g., --output=dir:/data or --output=k8s-secret:my-secret)")
	}

	if strings.HasPrefix(spec, "dir:") {
		dir := strings.TrimPrefix(spec, "dir:")
		if dir == "" {
			return nil, fmt.Errorf("dir output path cannot be empty")
		}
		return &DirOutput{Dir: dir}, nil
	}

	if strings.HasPrefix(spec, "k8s-secret:") {
		name := strings.TrimPrefix(spec, "k8s-secret:")
		if name == "" {
			return nil, fmt.Errorf("k8s-secret name cannot be empty")
		}
		return NewK8sSecretOutput(name)
	}

	return nil, fmt.Errorf("unknown output format %q (expected dir:/path or k8s-secret:NAME)", spec)
}

type DirOutput struct {
	Dir string
}

func (d *DirOutput) Read(key string) (string, error) {
	root, err := os.OpenRoot(d.Dir)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading %s in %s: %w", key, d.Dir, err)
	}
	defer func() { _ = root.Close() }()

	b, err := root.ReadFile(key)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading %s in %s: %w", key, d.Dir, err)
	}
	return string(b), nil
}

func (d *DirOutput) Write(data map[string]string) error {
	if err := os.MkdirAll(d.Dir, 0o700); err != nil {
		return fmt.Errorf("creating output directory: %w", err)
	}
	root, err := os.OpenRoot(d.Dir)
	if err != nil {
		return fmt.Errorf("opening output directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	for name, value := range data {
		if err := root.WriteFile(name, []byte(value), 0o600); err != nil {
			return fmt.Errorf("writing %s in %s: %w", name, d.Dir, err)
		}
		slog.Info("wrote output file", "path", filepath.Join(d.Dir, name))
	}
	return nil
}

type K8sSecretOutput struct {
	SecretName string
	Namespace  string
	APIServer  string
	Token      string
	HTTPClient *http.Client
}

type k8sSecret struct {
	Data map[string]string `json:"data"`
}

func NewK8sSecretOutput(secretName string) (*K8sSecretOutput, error) {
	tokenBytes, err := os.ReadFile(serviceAccountTokenPath)
	if err != nil {
		return nil, fmt.Errorf("reading service account token: %w", err)
	}
	nsBytes, err := os.ReadFile(serviceAccountNamespacePath)
	if err != nil {
		return nil, fmt.Errorf("reading namespace: %w", err)
	}
	caBytes, err := os.ReadFile(serviceAccountCAPath)
	if err != nil {
		return nil, fmt.Errorf("reading service account CA cert: %w", err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caBytes) {
		return nil, fmt.Errorf("failed to parse service account CA cert")
	}

	tlsConfig := &tls.Config{
		RootCAs:    caPool,
		MinVersion: tls.VersionTLS12,
	}

	return &K8sSecretOutput{
		SecretName: secretName,
		Namespace:  strings.TrimSpace(string(nsBytes)),
		APIServer:  defaultK8sAPIServer,
		Token:      strings.TrimSpace(string(tokenBytes)),
		HTTPClient: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: tlsConfig,
			},
			Timeout: 30 * time.Second,
		},
	}, nil
}

func (k *K8sSecretOutput) Read(key string) (string, error) {
	secret, err := k.getSecret()
	if err != nil {
		return "", err
	}
	if secret == nil {
		return "", nil
	}
	encoded, ok := secret.Data[key]
	if !ok {
		return "", nil
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decoding secret data for key %s: %w", key, err)
	}
	return string(decoded), nil
}

func (k *K8sSecretOutput) Write(data map[string]string) error {
	encoded := make(map[string]string, len(data))
	for key, value := range data {
		encoded[key] = base64.StdEncoding.EncodeToString([]byte(value))
	}

	existing, err := k.getSecret()
	if err != nil {
		return err
	}
	if existing == nil {
		return k.createSecret(encoded)
	}

	for key, value := range encoded {
		existing.Data[key] = value
	}
	return k.patchSecret(existing.Data)
}

func (k *K8sSecretOutput) getSecret() (*k8sSecret, error) {
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", k.APIServer, k.Namespace, k.SecretName)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating get request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+k.Token)

	resp, err := k.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("getting secret: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("getting secret: HTTP %d: %s", resp.StatusCode, body)
	}

	var secret k8sSecret
	if err := json.NewDecoder(resp.Body).Decode(&secret); err != nil {
		return nil, fmt.Errorf("decoding secret: %w", err)
	}
	if secret.Data == nil {
		secret.Data = make(map[string]string)
	}
	return &secret, nil
}

func (k *K8sSecretOutput) createSecret(encodedData map[string]string) error {
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets", k.APIServer, k.Namespace)
	payload := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]string{
			"name":      k.SecretName,
			"namespace": k.Namespace,
		},
		"type": "Opaque",
		"data": encodedData,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling secret: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("creating post request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+k.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := k.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("creating secret: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("creating secret: HTTP %d: %s", resp.StatusCode, body)
	}

	slog.Info("created Kubernetes secret", "name", k.SecretName, "namespace", k.Namespace)
	return nil
}

func (k *K8sSecretOutput) patchSecret(encodedData map[string]string) error {
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", k.APIServer, k.Namespace, k.SecretName)
	payload := map[string]any{
		"data": encodedData,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling secret patch: %w", err)
	}

	req, err := http.NewRequest(http.MethodPatch, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("creating patch request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+k.Token)
	req.Header.Set("Content-Type", "application/strategic-merge-patch+json")

	resp, err := k.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("patching secret: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("patching secret: HTTP %d: %s", resp.StatusCode, body)
	}

	slog.Info("updated Kubernetes secret", "name", k.SecretName, "namespace", k.Namespace)
	return nil
}
