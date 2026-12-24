package router

import (
	"slices"
	"testing"
)

func TestRuleNames(t *testing.T) {
	for _, tc := range []struct{ names, want []string }{
		{nil, []string{}},
		{[]string{"", ""}, []string{"0", "1"}},
		{[]string{"chat", "", "models"}, []string{"chat", "1", "models"}},
		{[]string{"1", ""}, []string{"1", "#1"}},
		{[]string{"", "0"}, []string{"#0", "0"}},
		// A standalone config may use any name, "#1" too.
		{[]string{"1", "", "#1"}, []string{"1", "##1", "#1"}},
		// Only the rule that clashes is renamed.
		{[]string{"2", "", ""}, []string{"2", "1", "#2"}},
		// An explicit duplicate is left for Compile to refuse.
		{[]string{"a", "a"}, []string{"a", "a"}},
	} {
		if got := RuleNames(tc.names); !slices.Equal(got, tc.want) {
			t.Errorf("RuleNames(%q) = %q, want %q", tc.names, got, tc.want)
		}
	}
}
