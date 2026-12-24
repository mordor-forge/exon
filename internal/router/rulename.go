package router

import "strconv"

// RuleNames returns what each rule of one route is called in its key and in
// the `rule` metric label: its own name or, without one, its index. An
// unnamed rule whose index is also the name of another rule is "#<index>",
// which Kubernetes accepts as the name of no rule. Without that the two would
// share a key, and Compile would refuse the snapshot with every other route.
//
// Two rules of the same explicit name keep it. The API server and Compile
// both refuse them.
func RuleNames(names []string) []string {
	taken := make(map[string]bool, len(names))
	for _, n := range names {
		taken[n] = true
	}
	out := make([]string, len(names))
	for i, n := range names {
		if n == "" {
			n = strconv.Itoa(i)
			for taken[n] {
				n = "#" + n
			}
		}
		out[i] = n
	}
	return out
}
