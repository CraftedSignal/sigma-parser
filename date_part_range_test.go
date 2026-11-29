package sigma

import (
	"fmt"
	"strings"
	"testing"
)

// Sigma 2.1.0 specifies bounded, discrete values for these date parts:
// https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html#time-modifiers
func TestDatePartOperandRanges(t *testing.T) {
	for _, part := range []struct {
		name     string
		min, max int
	}{
		{"minute", 0, 59}, {"hour", 0, 23}, {"day", 1, 31}, {"week", 1, 52}, {"month", 1, 12},
	} {
		for _, value := range []string{fmt.Sprint(part.min), fmt.Sprint(part.max), fmt.Sprintf("'%d'", part.max), fmt.Sprintf("%de0", part.max)} {
			t.Run(part.name+"/valid/"+value, func(t *testing.T) {
				rule := modifierRule("  sel: {Timestamp|"+part.name+": "+value+"}\n", "sel")
				parsed, semantic := ExtractConditions(rule), AnalyzeQuery(rule)
				if len(parsed.Errors)+len(semantic.Errors) > 0 {
					t.Fatalf("valid boundary rejected: %v / %v", parsed.Errors, semantic.Errors)
				}
				if len(parsed.Conditions) != 1 || parsed.Conditions[0].DatePart != part.name {
					t.Fatalf("date part lost: %+v", parsed.Conditions)
				}
			})
		}
		for _, value := range []string{fmt.Sprint(part.min - 1), fmt.Sprint(part.max + 1), fmt.Sprintf("%d.5", part.min), "1e100", "1.000000000000000000001", "'1.000000000000000000001'", "'NaN'", "true"} {
			t.Run(part.name+"/invalid/"+value, func(t *testing.T) {
				rule := modifierRule("  sel: {Timestamp|"+part.name+": "+value+"}\n", "sel")
				parsed, semantic := ExtractConditions(rule), AnalyzeQuery(rule)
				if len(parsed.Errors) == 0 || len(semantic.Errors) == 0 {
					t.Fatalf("invalid operand accepted: %v / %v", parsed.Errors, semantic.Errors)
				}
				if parsed.Expression != nil || semantic.Expression != nil {
					t.Fatal("invalid operand generated an expression")
				}
				if !strings.Contains(strings.Join(parsed.Errors, " "), part.name) {
					t.Fatalf("missing date part diagnostic: %v", parsed.Errors)
				}
			})
		}
	}
}

func TestDatePartComparisonRanges(t *testing.T) {
	for _, chain := range []string{"hour|gte", "gte|hour"} {
		for _, value := range []string{"24", "1.5"} {
			rule := modifierRule("  sel: {Timestamp|"+chain+": "+value+"}\n", "sel")
			if got := ExtractConditions(rule); len(got.Errors) == 0 || got.Expression != nil {
				t.Fatalf("invalid comparison accepted: %+v", got)
			}
			if got := AnalyzeQuery(rule); len(got.Errors) == 0 || got.Expression != nil {
				t.Fatalf("invalid semantic comparison accepted: %+v", got)
			}
		}
	}
}
