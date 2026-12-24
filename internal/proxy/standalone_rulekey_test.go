package proxy

import (
	"strings"
	"testing"

	"github.com/mordor-forge/exon/internal/router"
)

// An unnamed rule whose index is the name of another rule gets a key of its
// own. Two rules of the same explicit name are still a config error.
func TestStandaloneRuleNamedLikeAnIndex(t *testing.T) {
	apply := func(rules string) (*router.CompiledRouter, error) {
		c := standaloneFromJSON(t, `{"routes":[{"name":"r","rules":[`+rules+`]}],
			"backends":[{"name":"b","endpoints":[{"url":"http://example.internal:8080"}]}]}`)
		ir, err := c.ToIR(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return router.NewTable(nil).Apply(ir)
	}
	c, err := apply(`{"name":"1","backends":[{"name":"b"}]},{"backends":[{"name":"b"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"standalone/r/1", "standalone/r/#1"} {
		if c.RuleByKey(key) == nil {
			t.Errorf("rule %s is missing", key)
		}
	}
	_, err = apply(`{"name":"a","backends":[{"name":"b"}]},{"name":"a","backends":[{"name":"b"}]}`)
	if err == nil || !strings.Contains(err.Error(), "duplicate rule key") {
		t.Errorf("two rules named a: err = %v, want a duplicate rule key", err)
	}
}
