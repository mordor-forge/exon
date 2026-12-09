package router

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestSecretBearingStructsRedactWhenFormatted(t *testing.T) {
	ah := AuthHeader{Name: "Authorization", Value: "Bearer s3cr3t"}
	tc := TelemetryConfig{Mode: TelemetryMetricsAPI, Query: "up", AuthHeader: "Bearer s3cr3t"}
	pool := &BackendPool{ID: "p", AuthHeaders: []AuthHeader{ah}}
	var buf bytes.Buffer
	l := slog.New(slog.NewJSONHandler(&buf, nil))
	l.Info("x", "auth", ah, "telemetry", tc)
	outs := []string{
		fmt.Sprint(ah), fmt.Sprintf("%+v", ah), fmt.Sprintf("%#v", ah),
		fmt.Sprint(tc), fmt.Sprintf("%+v", tc), fmt.Sprintf("%#v", tc),
		fmt.Sprintf("%+v", pool.AuthHeaders), buf.String(),
	}
	for _, s := range outs {
		if strings.Contains(s, "s3cr3t") {
			t.Fatalf("secret leaked: %s", s)
		}
	}
	if !strings.Contains(fmt.Sprint(ah), "Authorization") {
		t.Fatalf("header name should stay visible: %s", fmt.Sprint(ah))
	}
}
