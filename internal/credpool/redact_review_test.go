package credpool

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// Internal credential holders redact under fmt and slog, as values and as
// pointers.
func TestInternalRedaction(t *testing.T) {
	secrets := []string{"client-secret-SECRET2", "refresh-SECRET3", "qsecretSECRET4", "access-SECRET6", "acct-SECRET7", "rotated-SECRET8"} //gitleaks:allow
	cfg := mustBuild(t, PoolSpec{Slots: []SlotSpec{
		{Name: "refresh", Type: TypeOAuth2Refresh, OAuth2Refresh: &OAuth2RefreshSpec{
			TokenURL: "https://idp.example.internal/oauth/token?sig=qsecretSECRET4", ClientID: "cid",
			ClientSecretRef: &SecretRef{Value: "client-secret-SECRET2"}, RefreshTokenSecretKeyRef: SecretRef{Value: "refresh-SECRET3"}}},
		{Name: "st", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{AccessTokenSecretKeyRef: &SecretRef{Value: "access-SECRET6"}}},
	}}, BuildOptions{})
	st := &slotState{accessToken: "access-SECRET6", rotated: "rotated-SECRET8",
		file: fileCache{token: "access-SECRET6", headers: []Header{{Name: "X-Acct", Value: "acct-SECRET7"}}}}
	tr := tokenResult{access: "access-SECRET6", refresh: "rotated-SECRET8", lifetime: time.Minute}
	values := []any{
		*cfg, cfg, *cfg.Slots[0], cfg.Slots[0], *cfg.Slots[0].oauth, cfg.Slots[0].oauth,
		*cfg.Slots[1].token, cfg.Slots[1].token, st, st.file, &st.file, tr, &tr,
	}
	for i, v := range values {
		var b bytes.Buffer
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			fmt.Fprintf(&b, verb+"\n", v)
		}
		slog.New(slog.NewJSONHandler(&b, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&b, nil)).Info("x", "v", v)
		out := b.String()
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Fatalf("value %d (%T) leaks %q:\n%s", i, v, s, out)
			}
		}
	}
}

// Config.String tolerates nil slots, and SecretHeaderSpec logs its
// valueFile path (a path, not a secret) like String does.
func TestConfigStringNilSlotAndValueFileLog(t *testing.T) {
	if got := (Config{BackendID: "b", Slots: []*SlotConfig{nil}}).String(); !strings.Contains(got, "<nil>") {
		t.Fatalf("nil slot: %s", got)
	}
	var b bytes.Buffer
	slog.New(slog.NewTextHandler(&b, nil)).Info("x", "h", SecretHeaderSpec{Header: "x-api-key", ValueFile: "keys/api.key"})
	if !strings.Contains(b.String(), "keys/api.key") {
		t.Fatalf("valueFile missing from log: %s", b.String())
	}
}
