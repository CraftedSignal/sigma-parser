package sigma

import (
	"strings"
	"testing"
)

func TestNumericModifierResultRejectsCaseConstraint(t *testing.T) {
	rule := modifierRule("  sel: {Timestamp|hour|cased: 12}\n", "sel")
	parsed, semantic := ExtractConditions(rule), AnalyzeQuery(rule)
	if len(parsed.Errors) == 0 || len(semantic.Errors) == 0 || parsed.Expression != nil || semantic.Expression != nil || len(parsed.Conditions) != 0 || len(semantic.Conditions) != 0 || !parsed.ExpressionIncomplete || !semantic.ExpressionIncomplete {
		t.Fatalf("numeric result published a case constraint: parsed=%+v semantic=%+v", parsed, semantic)
	}
}

// The finite standardized numeric families share one result-role boundary.
// all and neq affect list logic; neither changes the value's numeric role.
func TestNumericModifierCaseOrders(t *testing.T) {
	for _, numeric := range []string{"minute", "hour", "day", "week", "month", "year", "lt", "lte", "gt", "gte"} {
		for _, chain := range []string{numeric + "|cased", "cased|" + numeric, numeric + "|all|cased", "cased|all|" + numeric, numeric + "|neq|cased", "cased|neq|" + numeric, "all|" + numeric + "|neq|cased", "cased|neq|" + numeric + "|all"} {
			t.Run(chain, func(t *testing.T) {
				requireInvalidNumericCaseRule(t, modifierRule("  sel: {Field|"+chain+": [1,2]}\n", "sel"))
			})
		}
	}
}

func TestComparedFieldReferenceRejectsCaseConstraints(t *testing.T) {
	for _, comparison := range []string{"lt", "lte", "gt", "gte"} {
		for _, chain := range []string{"fieldref|" + comparison + "|cased", comparison + "|fieldref|cased", "fieldref|cased|" + comparison, "cased|" + comparison + "|fieldref", "fieldref|" + comparison + "|all|cased", "fieldref|cased|neq|" + comparison} {
			t.Run(chain, func(t *testing.T) {
				requireInvalidNumericCaseRule(t, modifierRule("  sel: {Field|"+chain+": [Other,Third]}\n", "sel"))
			})
		}
	}
}

func requireInvalidNumericCaseRule(t *testing.T, rule string) {
	t.Helper()
	r := ExtractConditions(rule)
	if len(r.Errors) == 0 || len(r.Conditions) != 0 || r.Expression != nil || !r.ExpressionIncomplete {
		t.Fatalf("invalid numeric/case chain has authoritative output: %+v", r)
	}
	if !strings.Contains(strings.Join(r.Errors, "; "), "case") {
		t.Fatalf("missing case compatibility diagnostic: %v", r.Errors)
	}
}

func TestNumericCaseCompatibilityControls(t *testing.T) {
	for _, tc := range []struct {
		chain, value, operator, number, boolean, reference, datePart string
		cased                                                        bool
	}{
		{"cased", "12", "=", "12", "", "", "", true},
		{"cased", "true", "=", "", "true", "", "", true},
		{"cased", "'abc'", "=", "", "", "", "", true},
		{"fieldref|cased", "Other", "=", "", "", "Other", "", true},
		{"cased|fieldref", "Other", "=", "", "", "Other", "", false},
		{"cased|fieldref|gt", "Other", ">", "", "", "Other", "", false},
		{"hour|gte", "12", ">=", "12", "", "", "hour", false},
		{"hour|all|gte|neq", "[1,2]", ">=", "1", "", "", "hour", false},
	} {
		t.Run(tc.chain+"/"+tc.value, func(t *testing.T) {
			r := ExtractConditions(modifierRule("  sel: {Field|"+tc.chain+": "+tc.value+"}\n", "sel"))
			if len(r.Errors) != 0 || r.Expression == nil || r.ExpressionIncomplete || len(r.Conditions) == 0 {
				t.Fatalf("valid control rejected: %+v", r)
			}
			c := r.Conditions[0]
			if c.Operator != tc.operator || c.NumberText != tc.number || c.BoolValue != tc.boolean || c.ValueReference != tc.reference || c.DatePart != tc.datePart || c.CaseSensitive != tc.cased {
				t.Fatalf("control metadata: %+v", c)
			}
		})
	}
}

func TestNumericCaseChecksPreserveCaseClearingTransforms(t *testing.T) {
	for _, transform := range []string{"base64", "base64offset", "utf16le", "utf16be", "utf16", "wide"} {
		for _, before := range []bool{false, true} {
			chain := transform + "|cased"
			if before {
				chain = "cased|" + transform
			}
			t.Run(chain, func(t *testing.T) {
				r := ExtractConditions(modifierRule("  sel: {Field|"+chain+": 'abc'}\n", "sel"))
				if len(r.Errors) != 0 || r.Expression == nil || r.ExpressionIncomplete {
					t.Fatalf("valid transformation rejected: %+v", r)
				}
				for _, c := range expressionLeaves(r.Expression) {
					if c.CaseSensitive == before {
						t.Fatalf("case clearing/restoration changed: %+v", c)
					}
				}
			})
		}
	}
}
