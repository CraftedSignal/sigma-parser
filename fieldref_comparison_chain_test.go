package sigma

import (
	"context"
	"strings"
	"testing"
)

// Numeric modifiers consume a number and produce a comparison expression, not
// another number (Sigma modifier ordering; pySigma SigmaCompareModifier). A
// second comparison must not replace the first. Single field-reference
// comparisons are an existing parser extension and remain supported here.
// https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html#value-modifiers
// https://github.com/SigmaHQ/pySigma/blob/main/sigma/modifiers.py
func TestFieldReferenceRejectsMultipleComparisonModifiers(t *testing.T) {
	for _, first := range []string{"gt", "gte", "lt", "lte"} {
		for _, second := range []string{"gt", "gte", "lt", "lte"} {
			for _, chain := range []string{"fieldref|" + first + "|" + second, first + "|fieldref|" + second, "fieldref|" + first + "|neq|" + second} {
				rule := modifierRule("  sel:\n    Field|"+chain+": Other\n", "sel")
				for name, r := range map[string]*ParseResult{"extract": ExtractConditions(rule), "extract context": ExtractConditionsContext(context.Background(), rule)} {
					if !strings.Contains(strings.Join(r.Errors, "; "), "multiple comparison modifiers") || len(r.Conditions) != 0 || r.Expression != nil {
						t.Errorf("%s silently accepted %s: errors%v conditions%+v", name, chain, r.Errors, r.Conditions)
					}
				}
				for name, r := range map[string]*SemanticQuery{"analyze": AnalyzeQuery(rule), "analyze context": AnalyzeQueryContext(context.Background(), rule)} {
					if !strings.Contains(strings.Join(r.Errors, "; "), "multiple comparison modifiers") || len(r.Conditions) != 0 || r.Expression != nil {
						t.Errorf("%s silently accepted %s: errors%v conditions%+v", name, chain, r.Errors, r.Conditions)
					}
				}
			}
		}
	}
}

func TestSingleFieldReferenceComparisonRemainsSupported(t *testing.T) {
	for _, tc := range []struct{ modifier, operator string }{{"gt", ">"}, {"gte", ">="}, {"lt", "<"}, {"lte", "<="}} {
		for _, chain := range []string{"fieldref|" + tc.modifier, tc.modifier + "|fieldref"} {
			rule := modifierRule("  sel:\n    Field|"+chain+": Other\n", "sel")
			r, s := ExtractConditions(rule), AnalyzeQuery(rule)
			if len(r.Errors)+len(s.Errors) != 0 {
				t.Fatalf("%s errors %v/%v", chain, r.Errors, s.Errors)
			}
			for name, conditions := range map[string][]Condition{"extract": r.Conditions, "analyze": s.Conditions} {
				if len(conditions) != 1 || conditions[0].Operator != tc.operator || conditions[0].ValueReference != "Other" || conditions[0].Value != "Other" || conditions[0].NumberText != "" {
					t.Errorf("%s %s changed: %+v", name, chain, conditions)
				}
			}
		}
	}
}
