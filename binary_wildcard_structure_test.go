package sigma

import (
	"encoding/json"
	"reflect"
	"testing"
)

// Binary patterns cannot share string Alternatives: each token stream is an
// indivisible operand, including inside all/threshold and negated selections.
// The single-selection value threshold is a nonstandard parser extension;
// Sigma quantifiers ordinarily count named selections.
func TestBinaryWildcardSelectionStructure(t *testing.T) {
	for _, tc := range []struct {
		name, mods, condition string
		kind                  ExpressionKind
		threshold             int
	}{
		{"alternatives", "wide", "sel", ExpressionOr, 0},
		{"all values", "wide|all", "sel", ExpressionAnd, 0},
		{"value threshold extension", "wide", "2 of sel", ExpressionThreshold, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := ExtractConditions(modifierRule("  sel: {F|"+tc.mods+": ['a*b', 'a?b', 'ab*']}\n", tc.condition))
			if len(result.Errors) != 0 {
				t.Fatal(result.Errors)
			}
			expr := result.Expression
			if expr == nil || expr.Kind != tc.kind || expr.Threshold != tc.threshold || len(expr.Children) != 3 {
				t.Fatalf("wrong selection structure: %+v", expr)
			}
			want := [][]BinaryToken{
				{{Kind: "literal", Base64: "YQA="}, {Kind: "star"}, {Kind: "literal", Base64: "YgA="}},
				{{Kind: "literal", Base64: "YQA="}, {Kind: "any"}, {Kind: "literal", Base64: "YgA="}},
				{{Kind: "literal", Base64: "YQBiAA=="}, {Kind: "star"}},
			}
			for i, child := range expr.Children {
				if child.Kind != ExpressionCondition || child.Condition == nil {
					t.Fatalf("child %d is not an operand: %+v", i, child)
				}
				c := child.Condition
				if c.BinaryValue == nil || !reflect.DeepEqual(c.BinaryValue.Tokens, want[i]) || len(c.Alternatives) != 0 {
					t.Fatalf("operand %d changed or coalesced: %+v", i, c)
				}
			}
			raw, err := json.Marshal(expr)
			if err != nil {
				t.Fatal(err)
			}
			var restored Expression
			if err := json.Unmarshal(raw, &restored); err != nil || !reflect.DeepEqual(expr, &restored) {
				t.Fatalf("AST round trip: %v", err)
			}
		})
	}
}

func TestNegatedBinaryWildcardMapKeepsGroupingAndOwnedTokens(t *testing.T) {
	result := AnalyzeQuery(modifierRule("  sel: {F|wide: 'a*b', G|utf16be: 'x?y'}\n", "not sel"))
	if len(result.Errors) != 0 {
		t.Fatal(result.Errors)
	}
	expr := result.Expression
	if expr == nil || expr.Kind != ExpressionNot || len(expr.Children) != 1 {
		t.Fatalf("missing NOT group: %+v", expr)
	}
	group := expr.Children[0]
	if group.Kind != ExpressionAnd || len(group.Children) != 2 {
		t.Fatalf("lost field conjunction: %+v", group)
	}
	if len(result.Conditions) != 2 || !result.Conditions[0].Negated || !result.Conditions[1].Negated || result.Conditions[1].LogicalOp != "OR" {
		t.Fatalf("wrong De Morgan projection: %+v", result.Conditions)
	}
	for i, child := range group.Children {
		if child.Condition == nil || child.Condition.Negated || child.Condition.BinaryValue == nil || !reflect.DeepEqual(child.Condition.BinaryValue, result.Conditions[i].BinaryValue) {
			t.Fatalf("operand %d: %+v", i, child)
		}
	}
	result.Conditions[0].BinaryValue.Tokens[0].Base64 = "changed"
	if group.Children[0].Condition.BinaryValue.Tokens[0].Base64 != "YQA=" || result.Detections[0].Conditions[0].BinaryValue.Tokens[0].Base64 != "YQA=" {
		t.Fatal("negation projections alias token storage")
	}
}
