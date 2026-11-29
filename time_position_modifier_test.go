package sigma

import (
	"fmt"
	"strings"
	"testing"
)

// Time modifiers extract a numeric value. Position modifiers cannot consume
// that result, and must never disappear during lowering to date-part equality.
// https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html#value-modifiers
// https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html#time-modifiers
func TestDatePartPositionModifiersReportErrors(t *testing.T) {
	for _, part := range []string{"minute", "hour", "day", "week", "month", "year"} {
		for _, position := range []string{"contains", "startswith", "endswith"} {
			for _, chain := range []string{part + "|" + position, part + "|all|" + position, position + "|" + part} {
				t.Run(chain, func(t *testing.T) {
					rule := modifierRule(fmt.Sprintf("  sel: {Timestamp|%s: [12]}\n", chain), "sel")
					parsed, semantic := ExtractConditions(rule), AnalyzeQuery(rule)
					if len(parsed.Errors) == 0 || len(semantic.Errors) == 0 {
						t.Fatalf("modifier chain silently accepted: parse errors=%v expression=%+v; semantic errors=%v expression=%+v", parsed.Errors, parsed.Expression, semantic.Errors, semantic.Expression)
					}
					if parsed.Expression != nil || semantic.Expression != nil || len(parsed.Conditions) != 0 || len(semantic.Conditions) != 0 {
						t.Fatal("invalid single-field chain produced predicates")
					}
					if !strings.Contains(strings.Join(parsed.Errors, " "), "modifier") {
						t.Fatalf("expected modifier diagnostic, got %v", parsed.Errors)
					}
				})
			}
		}
	}
}

func TestDatePartAndPlainPositionModifierControls(t *testing.T) {
	for _, tc := range []struct {
		chain, value, operator, part string
		negated                      bool
	}{
		{"hour", "12", "=", "hour", false},
		{"hour|gte", "12", ">=", "hour", false},
		{"hour|neq", "12", "=", "hour", true},
		{"hour|all", "[12]", "=", "hour", false},
		{"contains", "12", "contains", "", false},
		{"startswith", "12", "startswith", "", false},
		{"endswith", "12", "endswith", "", false},
	} {
		t.Run(tc.chain, func(t *testing.T) {
			rule := modifierRule(fmt.Sprintf("  sel: {Timestamp|%s: %s}\n", tc.chain, tc.value), "sel")
			parsed, semantic := ExtractConditions(rule), AnalyzeQuery(rule)
			if len(parsed.Errors)+len(semantic.Errors) != 0 {
				t.Fatalf("valid chain rejected: %v / %v", parsed.Errors, semantic.Errors)
			}
			for api, conditions := range map[string][]Condition{"extract": parsed.Conditions, "analyze": semantic.Conditions} {
				if len(conditions) != 1 {
					t.Fatalf("%s: expected one condition, got %+v", api, conditions)
				}
				c := conditions[0]
				if c.Operator != tc.operator || c.DatePart != tc.part || c.Value != "12" || c.Negated != tc.negated {
					t.Errorf("%s: unexpected condition %+v", api, c)
				}
			}
		})
	}
}
