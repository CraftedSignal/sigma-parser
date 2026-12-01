package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestModifierCaseOrder(t *testing.T) {
	for _, transform := range []string{"base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "windash", "contains", "startswith", "endswith", "expand", "fieldref"} {
		for _, before := range []bool{false, true} {
			chain := transform + "|cased"
			if before {
				chain = "cased|" + transform
			}
			want := !before || transform == "windash" || transform == "contains" || transform == "startswith" || transform == "endswith" || transform == "expand"
			t.Run(chain, func(t *testing.T) {
				rule := modifierRule("  sel: {F|"+chain+": abc}\n", "sel")
				parsed := ExtractConditions(rule)
				semantic := AnalyzeQueryContext(context.Background(), rule)
				if len(parsed.Errors)+len(semantic.Errors) != 0 {
					t.Fatalf("%v / %v", parsed.Errors, semantic.Errors)
				}
				for api, conditions := range map[string][]Condition{"extract": parsed.Conditions, "semantic": semantic.Conditions, "expression": expressionLeaves(parsed.Expression)} {
					data, err := json.Marshal(conditions)
					if err != nil {
						t.Fatal(err)
					}
					var roundTrip []Condition
					if err = json.Unmarshal(data, &roundTrip); err != nil {
						t.Fatal(err)
					}
					for _, cs := range [][]Condition{conditions, roundTrip} {
						if len(cs) == 0 {
							t.Fatal("missing conditions")
						}
						for _, c := range cs {
							if transform == "expand" && (c.Expansion == nil || !reflect.DeepEqual(c.Expansion.Modifiers, strings.Split(chain, "|"))) {
								t.Errorf("%s: lost authored expansion modifiers: %+v", api, c.Expansion)
							}
							if c.CaseSensitive != want {
								t.Errorf("%s: case-sensitive %t, want %t", api, c.CaseSensitive, want)
							}
						}
					}
				}
			})
		}
	}
	for _, chain := range []string{"cased|base64|cased", "cased|wide|base64|cased", "wide|cased|contains"} {
		parsed := ExtractConditions(modifierRule("  sel: {F|"+chain+": abc}\n", "sel"))
		if len(parsed.Errors) != 0 || len(parsed.Conditions) == 0 || !parsed.Conditions[0].CaseSensitive {
			t.Errorf("%s: %+v", chain, parsed)
		}
	}
}

func TestWindashCaseOrderDependsOnExpansion(t *testing.T) {
	for _, tc := range []struct {
		chain, value string
		cased        bool
	}{
		{"cased|windash", "abc", true},
		{"cased|windash", "-abc", false},
		{"windash|cased", "-abc", true},
		{"cased|windash|cased", "-abc", true},
		{"cased|windash|contains", "-abc", false},
	} {
		t.Run(tc.chain+tc.value, func(t *testing.T) {
			p := ExtractConditions(modifierRule("  sel: {F|"+tc.chain+": '"+tc.value+"'}\n", "sel"))
			if len(p.Errors) != 0 || len(p.Conditions) == 0 {
				t.Fatalf("%+v", p)
			}
			for _, c := range expressionLeaves(p.Expression) {
				if c.CaseSensitive != tc.cased {
					t.Fatalf("%+v, want cased %t", c, tc.cased)
				}
			}
		})
	}
}
