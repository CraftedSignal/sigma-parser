package sigma

import (
	"context"
	"strings"
	"testing"
)

// expand inserts placeholders into strings/regexes, not an already converted
// field reference. Modifier order matters: expand|fieldref remains valid.
// https://github.com/SigmaHQ/pySigma/blob/main/sigma/modifiers.py
func TestExpandRejectsConvertedFieldReferences(t *testing.T) {
	for _, chain := range []string{"fieldref|expand", "fieldref|contains|expand", "fieldref|startswith|expand", "fieldref|endswith|expand", "contains|fieldref|expand", "fieldref|neq|expand"} {
		rule := modifierRule("  sel:\n    Field|"+chain+": '%name%'\n", "sel")
		for name, r := range map[string]*ParseResult{"extract": ExtractConditions(rule), "extract context": ExtractConditionsContext(context.Background(), rule)} {
			if !strings.Contains(strings.Join(r.Errors, "; "), "expand requires a string or regular expression") || len(r.Conditions) != 0 || r.Expression != nil {
				t.Errorf("%s accepted %s: %+v", name, chain, r)
			}
		}
		for name, r := range map[string]*SemanticQuery{"analyze": AnalyzeQuery(rule), "analyze context": AnalyzeQueryContext(context.Background(), rule)} {
			if !strings.Contains(strings.Join(r.Errors, "; "), "expand requires a string or regular expression") || len(r.Conditions) != 0 || r.Expression != nil {
				t.Errorf("%s accepted %s: %+v", name, chain, r)
			}
		}
	}
}

func TestExpandPreservesSupportedOrderedTypes(t *testing.T) {
	for _, tc := range []struct{ chain, op, ref string }{{"expand", "=", ""}, {"contains|expand", "contains", ""}, {"re|expand", "matches", ""}, {"re|i|expand", "matches", ""}, {"expand|fieldref", "=", "%name%"}, {"expand|fieldref|contains", "contains", "%name%"}} {
		rule := modifierRule("  sel:\n    Field|"+tc.chain+": '%name%'\n", "sel")
		r, s := ExtractConditions(rule), AnalyzeQuery(rule)
		for name, conditions := range map[string][]Condition{"extract": r.Conditions, "analyze": s.Conditions} {
			if len(r.Errors)+len(s.Errors) != 0 || len(conditions) != 1 {
				t.Fatalf("%s %s: %v/%v %+v", name, tc.chain, r.Errors, s.Errors, conditions)
			}
			c := conditions[0]
			if c.Operator != tc.op || c.Value != "%name%" || c.ValueReference != tc.ref || !c.RequiresExpansion {
				t.Errorf("%s %s metadata: %+v", name, tc.chain, c)
			}
		}
	}
}
