package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/quay/clair/config"
	"github.com/quay/zlog/v2"
)

func TestLogLints(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	slog.SetDefault(slog.New(zlog.NewHandler(&buf, &zlog.Options{OmitTime: true})))

	var c config.Config
	c.Auth.PSK = &config.AuthPSK{}
	c.Matcher.MaxConnPool = 50
	ws, err := config.Lint(&c)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) == 0 {
		t.Fatal("expected some lints from an empty config")
	}

	logLints(context.Background(), ws)

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if got, want := len(lines), len(ws); got != want {
		t.Fatalf("got %d log lines, want one per lint (%d):\n%s", got, want, buf.String())
	}
	if !strings.Contains(buf.String(), "(at $.matcher.max_conn_pool)") {
		t.Errorf("max_conn_pool lint missing from output:\n%s", buf.String())
	}
	for i, line := range lines {
		t.Log(line)
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if got, want := rec["level"], "WARN"; got != want {
			t.Errorf("line %d: level %v, want %v", i, got, want)
		}
		if got, want := rec["lint"], ws[i].Error(); got != want {
			t.Errorf("line %d: lint %v, want %q", i, got, want)
		}
	}
}
