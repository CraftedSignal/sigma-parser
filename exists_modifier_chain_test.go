package sigma

import (
	"context"
	"strings"
	"testing"
)

func TestExistsModifierChainsPreserveSelectorSemantics(t *testing.T) {
	cases := []struct {
		name, chain string
		value       any
		wantKind    ExpressionKind
		wantNegated bool
	}{
		{"exists then neq true", "exists|neq", true, ExpressionNot, true},
		{"exists then neq false", "exists|neq", false, ExpressionNot, true},
		{"exists then neq list", "exists|neq", []any{true, false}, ExpressionNot, true},
		{"exists then all", "exists|all", []any{true, false}, ExpressionAnd, false},
		{"all and neq after exists", "exists|all|neq", []any{true, false}, ExpressionNot, true},
		{"neq then all after exists", "exists|neq|all", []any{true, false}, ExpressionNot, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := modifierRule("  sel: {F|"+tc.chain+": "+formatTestValue(tc.value)+"}\n", "sel")
			parsed := ExtractConditions(rule)
			contextParsed := ExtractConditionsContext(context.Background(), rule)
			semantic := AnalyzeQueryContext(context.Background(), rule)
			if len(parsed.Errors) != 0 || len(contextParsed.Errors) != 0 || len(semantic.Errors) != 0 {
				t.Fatalf("parse errors=%v context errors=%v semantic errors=%v", parsed.Errors, contextParsed.Errors, semantic.Errors)
			}
			if parsed.Expression == nil || parsed.Expression.Kind != tc.wantKind {
				t.Fatalf("expression=%+v, want top-level %s", parsed.Expression, tc.wantKind)
			}
			if tc.wantNegated && len(parsed.Expression.Children) != 1 {
				t.Fatalf("negation did not retain one child: %+v", parsed.Expression)
			}
			if len(parsed.Conditions) != len(expressionLeaves(parsed.Expression)) {
				t.Fatalf("legacy projection lost conditions: %+v", parsed.Conditions)
			}
			if len(parsed.Warnings) != 0 || len(contextParsed.Warnings) != 0 || len(semantic.Warnings) != 0 {
				t.Fatalf("representable legacy projection warned: parse=%v context=%v semantic=%v", parsed.Warnings, contextParsed.Warnings, semantic.Warnings)
			}
			for _, present := range []bool{false, true} {
				want := false
				switch tc.chain {
				case "exists|neq":
					want = !present
					if tc.value == false {
						want = present
					}
					if _, list := tc.value.([]any); list {
						want = false
					}
				case "exists|all":
					want = false // both presence and absence cannot hold together
				case "exists|all|neq", "exists|neq|all":
					want = true
				}
				event := map[string]bool{"F": present}
				if got := evaluateExistsExpression(parsed.Expression, event); got != want {
					t.Errorf("expression with F present=%t: got %t want %t", present, got, want)
				}
				if got := evaluateLegacyExistsConditions(parsed.Conditions, event); got != want {
					t.Errorf("legacy projection with F present=%t: got %t want %t", present, got, want)
				}
			}
			if len(semantic.Detections) != 1 || semantic.Expression == nil || semantic.Expression.Kind != tc.wantKind {
				t.Fatalf("semantic API did not preserve expression: %+v", semantic)
			}
			if got := expressionLeaves(parsed.Expression); len(got) == 0 {
				t.Fatal("expression has no predicates")
			} else {
				for _, condition := range got {
					if condition.Operator != "exists" || condition.Field != "F" {
						t.Fatalf("unexpected exists predicate: %+v", condition)
					}
				}
			}
		})
	}
}

func TestExistsModifierChainsRejectInvalidOrderAndTypes(t *testing.T) {
	for _, tc := range []struct{ chain, value string }{
		{"neq|exists", "true"},
		{"exists|contains", "x"},
		{"exists|exists", "true"},
	} {
		t.Run(tc.chain, func(t *testing.T) {
			rule := modifierRule("  sel: {F|"+tc.chain+": "+tc.value+"}\n", "sel")
			parsed := ExtractConditions(rule)
			semantic := AnalyzeQuery(rule)
			if len(parsed.Errors) == 0 || parsed.Expression != nil || len(parsed.Conditions) != 0 {
				t.Fatalf("expected parse rejection, got %+v", parsed)
			}
			if len(semantic.Errors) == 0 || semantic.Expression != nil || len(semantic.Conditions) != 0 {
				t.Fatalf("expected semantic rejection, got %+v", semantic)
			}
			wantError := strings.Split(tc.chain, "|")[len(strings.Split(tc.chain, "|"))-1]
			if tc.chain == "exists|contains" {
				wantError = "contains"
			}
			if !strings.Contains(strings.Join(parsed.Errors, " "), wantError) {
				t.Fatalf("error should identify invalid modifier %q: %v", wantError, parsed.Errors)
			}
		})
	}
}

func formatTestValue(value any) string {
	switch value := value.(type) {
	case bool:
		if value {
			return "true"
		}
		return "false"
	case []any:
		return "[true, false]"
	default:
		return "null"
	}
}

func evaluateExistsExpression(expression *Expression, event map[string]bool) bool {
	if expression == nil {
		return false
	}
	switch expression.Kind {
	case ExpressionCondition:
		condition := expression.Condition
		match := event[condition.Field] == (condition.Value == "true")
		if condition.Negated {
			return !match
		}
		return match
	case ExpressionNot:
		return !evaluateExistsExpression(expression.Children[0], event)
	case ExpressionAnd:
		for _, child := range expression.Children {
			if !evaluateExistsExpression(child, event) {
				return false
			}
		}
		return true
	case ExpressionOr:
		for _, child := range expression.Children {
			if evaluateExistsExpression(child, event) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func evaluateLegacyExistsConditions(conditions []Condition, event map[string]bool) bool {
	if len(conditions) == 0 {
		return false
	}
	result := true
	for _, condition := range conditions {
		match := event[condition.Field] == (condition.Value == "true")
		if condition.Negated {
			match = !match
		}
		if condition.LogicalOp == "OR" {
			result = result || match
		} else {
			result = result && match
		}
	}
	return result
}

func TestExistsModifierNegationWarnsWhenFlatProjectionLosesGrouping(t *testing.T) {
	rule := "title: Grouped exists negation\nlogsource: {category: test}\ndetection:\n  other: {H: z}\n  sel: {F|exists|all|neq: [true, false]}\n  condition: other and sel\n"
	for api, result := range map[string]*ParseResult{"public": ExtractConditions(rule), "context": ExtractConditionsContext(context.Background(), rule)} {
		if len(result.Errors) != 0 || !hasWarning(result.Warnings, "flat") {
			t.Fatalf("%s API should warn about lossy projection: errors=%v warnings=%v", api, result.Errors, result.Warnings)
		}
		if result.Expression == nil || result.Expression.Kind != ExpressionAnd || len(result.Expression.Children) != 2 || result.Expression.Children[1].Kind != ExpressionNot {
			t.Fatalf("%s API changed authoritative grouped expression: %+v", api, result.Expression)
		}
	}
	semantic := AnalyzeQueryContext(context.Background(), rule)
	if len(semantic.Errors) != 0 || !hasWarning(semantic.Warnings, "flat") {
		t.Fatalf("semantic API should carry projection warning: errors=%v warnings=%v", semantic.Errors, semantic.Warnings)
	}
}

func TestFlatProjectionWarningsFollowEffectiveBooleanGrouping(t *testing.T) {
	cases := []struct {
		name, condition string
		wantWarning     bool
	}{
		{"and with negated and", "c and not (a and b)", true},
		{"negated and with trailing term", "not (a and b) and c", true},
		{"top-level negated and", "not (a and b)", false},
		{"double negation", "not not (a and b)", false},
		{"and with negated or", "c and not (a or b)", false},
		{"not single selection", "not sel", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := "title: Boolean projection\nlogsource: {category: test}\ndetection:\n  a: {A: a}\n  b: {B: b}\n  c: {C: c}\n  sel: {S: s}\n  condition: " + tc.condition + "\n"
			result := ExtractConditions(rule)
			if len(result.Errors) != 0 {
				t.Fatalf("parse errors: %v", result.Errors)
			}
			if got := hasWarning(result.Warnings, "flat"); got != tc.wantWarning {
				t.Fatalf("warning=%t want %t: %v", got, tc.wantWarning, result.Warnings)
			}
			if !tc.wantWarning {
				for mask := 0; mask < 16; mask++ {
					event := map[string]string{"A": "", "B": "", "C": "", "S": ""}
					for bit, field := range []string{"A", "B", "C", "S"} {
						if mask&(1<<bit) != 0 {
							event[field] = map[string]string{"A": "a", "B": "b", "C": "c", "S": "s"}[field]
						}
					}
					if flat, tree := evaluateFlatConditions(result.Conditions, event), evaluateStringExpression(result.Expression, event); flat != tree {
						t.Fatalf("mask %04b: flat=%t tree=%t", mask, flat, tree)
					}
				}
			}
		})
	}
}

func evaluateStringExpression(expression *Expression, event map[string]string) bool {
	if expression == nil {
		return false
	}
	switch expression.Kind {
	case ExpressionCondition:
		c := expression.Condition
		match := event[c.Field] == c.Value
		for _, alternative := range c.Alternatives {
			match = match || event[c.Field] == alternative
		}
		if c.Negated {
			return !match
		}
		return match
	case ExpressionNot:
		return !evaluateStringExpression(expression.Children[0], event)
	case ExpressionAnd:
		for _, child := range expression.Children {
			if !evaluateStringExpression(child, event) {
				return false
			}
		}
		return true
	case ExpressionOr:
		for _, child := range expression.Children {
			if evaluateStringExpression(child, event) {
				return true
			}
		}
		return false
	default:
		return false
	}
}
