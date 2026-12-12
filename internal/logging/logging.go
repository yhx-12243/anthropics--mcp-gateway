package logging

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
)

type contextKey struct{}

func Setup(level string) error {
	return SetupWithWriter(os.Stdout, level)
}

func SetupWithWriter(w io.Writer, level string) error {
	lvl, err := parseLevel(level)
	if err != nil {
		return err
	}
	opts := &slog.HandlerOptions{
		Level: lvl,
	}
	handler := slog.NewJSONHandler(w, opts)
	slog.SetDefault(slog.New(handler))
	return nil
}

func parseLevel(level string) (slog.Level, error) {
	switch strings.ToLower(level) {
	case "", "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "debug":
		return slog.LevelDebug, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid log level %q: must be debug, info, warn, or error", level)
	}
}

func WithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	return context.WithValue(ctx, contextKey{}, logger)
}

func FromContext(ctx context.Context) *slog.Logger {
	if logger, ok := ctx.Value(contextKey{}).(*slog.Logger); ok {
		return logger
	}
	return slog.Default()
}

func GenerateID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		slog.Error("crypto/rand failed, using zero ID", "error", err)
	}
	return hex.EncodeToString(b[:])
}

var safePathSegments = map[string]bool{
	"mcp":         true,
	"sse":         true,
	"message":     true,
	"messages":    true,
	".well-known": true,
	"api":         true,
	"v1":          true,
	"v2":          true,
	"health":      true,
	"healthz":     true,
}

func RedactPath(path string) string {
	if path == "" || path == "/" {
		return path
	}

	segments := strings.FieldsFunc(path, func(r rune) bool {
		return r == '/'
	})
	if len(segments) == 0 {
		return "/"
	}

	if safePathSegments[strings.ToLower(segments[0])] && len(segments) == 1 {
		return "/" + segments[0]
	}
	if safePathSegments[strings.ToLower(segments[0])] {
		return "/" + segments[0] + "/…(" + strconv.Itoa(len(segments)-1) + " more)"
	}
	if len(segments) == 1 {
		return "/…(1 segment)"
	}
	return "/…(" + strconv.Itoa(len(segments)) + " segments)"
}
