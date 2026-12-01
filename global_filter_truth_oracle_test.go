package sigma

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A global filter's selectors and condition follow ordinary Sigma detection
// semantics. These truth tables evaluate the public filter expression itself;
// they do not prescribe how a consumer applies a filter to a rule.
// https://sigmahq.io/sigma-specification/specification/sigma-filters-specification.html#global-filter
// https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html#condition
func TestGlobalFilterConditionTruthTables(t *testing.T) {
	cases := []struct {
		condition string
		want      func(a, b, c bool) bool
	}{
		{"selection and not _guard", func(a, _, c bool) bool { return a && !c }},
		{"not (selection and _guard)", func(a, _, c bool) bool { return !a || !c }},
		{"selection or selection_extra and _guard", func(a, b, c bool) bool { return a || b && c }},
		{"(selection or selection_extra) and _guard", func(a, b, c bool) bool { return (a || b) && c }},
		{"1 of selection* and not _guard", func(a, b, c bool) bool { return (a || b) && !c }},
		{"all of them", func(a, b, _ bool) bool { return a && b }},
	}
	base := `title: Rule
logsource: {category: test}
detection:
  selection: {Outer: yes}
  condition: selection
`
	for _, tc := range cases {
		for _, placement := range []string{"only", "before", "after"} {
			t.Run(fmt.Sprintf("%s/%s", tc.condition, placement), func(t *testing.T) {
				filter := `title: Filter
logsource: {category: test}
filter:
  rules: ['11111111-1111-4111-8111-111111111111']
  selection: {A: yes}
  selection_extra: {B: yes}
  _guard: {C: yes}
  condition: ` + tc.condition + "\n"
				doc := filter
				switch placement {
				case "before":
					doc = filter + "---\n" + base
				case "after":
					doc = base + "---\n" + filter
				}
				for name, file := range map[string]*FileV2{
					"file":    ExtractFileV2(doc),
					"context": ExtractFileV2Context(context.Background(), doc),
				} {
					if len(file.Errors) != 0 || len(file.Filters) != 1 {
						t.Fatalf("%s: errors=%v filters=%d", name, file.Errors, len(file.Filters))
					}
					data, err := json.Marshal(file)
					if err != nil {
						t.Fatal(err)
					}
					var decoded FileV2
					if err := json.Unmarshal(data, &decoded); err != nil || len(decoded.Filters) != 1 {
						t.Fatalf("%s JSON: %v", name, err)
					}
					for path, expr := range map[string]*Expression{"direct": file.Filters[0].Expression, "JSON": decoded.Filters[0].Expression} {
						for bits := 0; bits < 8; bits++ {
							a, b, c := bits&1 != 0, bits&2 != 0, bits&4 != 0
							event := map[string]string{"A": "no", "B": "no", "C": "no"}
							for i, field := range []string{"A", "B", "C"} {
								if bits&(1<<i) != 0 {
									event[field] = strings.ToUpper("yes")
								}
							}
							if got, want := truthMatches(t, expr, event), tc.want(a, b, c); got != want {
								t.Fatalf("%s/%s event=%v: got %t, want %t", name, path, event, got, want)
							}
						}
					}
				}
			})
		}
	}
}
