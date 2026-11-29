package sigma

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestExpressionPreservesCrossFieldOr(t *testing.T) {
	result := ExtractConditions(`
title: Cross-field OR
logsource:
  category: process_creation
detection:
  image_selection:
    Image|endswith: '\cmd.exe'
  command_selection:
    CommandLine|contains: whoami
  condition: image_selection or command_selection
`)
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", result.Errors)
	}
	if result.Expression == nil || result.Expression.Kind != ExpressionOr || len(result.Expression.Children) != 2 {
		t.Fatalf("expected two-child OR expression, got %#v", result.Expression)
	}
}

func TestExpressionPreservesNestedBooleanGroups(t *testing.T) {
	result := ExtractConditions(`
title: Nested expression
logsource:
  category: process_creation
detection:
  first:
    Image|endswith: '\cmd.exe'
  second:
    CommandLine|contains: whoami
  filter:
    User: SYSTEM
  condition: (first or second) and not filter
`)
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", result.Errors)
	}
	expression := result.Expression
	if expression == nil || expression.Kind != ExpressionAnd || len(expression.Children) != 2 {
		t.Fatalf("expected top-level AND expression, got %#v", expression)
	}
	if expression.Children[0].Kind != ExpressionOr {
		t.Fatalf("expected first child to be OR, got %#v", expression.Children[0])
	}
	if expression.Children[1].Kind != ExpressionNot {
		t.Fatalf("expected second child to be NOT, got %#v", expression.Children[1])
	}
}

func TestExpressionPreservesNumericQuantifier(t *testing.T) {
	result := ExtractConditions(`
title: Threshold expression
logsource:
  category: process_creation
detection:
  selection_one:
    Image: one.exe
  selection_two:
    Image: two.exe
  selection_three:
    Image: three.exe
  condition: 2 of selection_*
`)
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", result.Errors)
	}
	if result.Expression == nil || result.Expression.Kind != ExpressionThreshold || result.Expression.Threshold != 2 {
		t.Fatalf("expected threshold expression, got %#v", result.Expression)
	}
}

func TestExpressionRejectsImpossibleThreshold(t *testing.T) {
	result := ExtractConditions(`
title: Invalid threshold
detection:
  selection:
    Image:
      - cmd.exe
      - powershell.exe
  condition: 3 of selection
`)
	if len(result.Errors) == 0 {
		t.Fatal("expected impossible threshold to be rejected")
	}
}

func TestExpressionRejectsOverflowingThreshold(t *testing.T) {
	result := ExtractConditions(`
title: Overflowing threshold
detection:
  selection_one:
    Image: one.exe
  selection_two:
    Image: two.exe
  condition: 999999999999999999999999999999 of selection_*
`)
	if len(result.Errors) == 0 {
		t.Fatalf("expected overflowing threshold to be rejected, got expression %#v", result.Expression)
	}
	if result.Expression != nil {
		t.Fatalf("overflowing threshold produced a semantic expression: %#v", result.Expression)
	}
}

func TestExpressionRejectsZeroThreshold(t *testing.T) {
	result := ExtractConditions(`
title: Zero threshold
detection:
  selection_one:
    Image: one.exe
  selection_two:
    Image: two.exe
  condition: 0 of selection_*
`)
	if len(result.Errors) == 0 {
		t.Fatalf("expected zero threshold to be rejected, got expression %#v", result.Expression)
	}
	if result.Expression != nil {
		t.Fatalf("zero threshold produced a semantic expression: %#v", result.Expression)
	}
}

func TestExpressionCountsValuesOfSingleSelectionThreshold(t *testing.T) {
	result := ExtractConditions(`
title: Two evasive PowerShell flags
detection:
  selection_image:
    Image|endswith: '\powershell.exe'
  flags:
    CommandLine|contains:
      - '-NoProfile'
      - '-EncodedCommand'
      - '-NoProfile'
      - '-NonInteractive'
  condition: selection_image and 2 of flags
`)
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", result.Errors)
	}
	if result.Expression == nil || result.Expression.Kind != ExpressionAnd || len(result.Expression.Children) != 2 {
		t.Fatalf("expected image AND flag threshold, got %#v", result.Expression)
	}
	threshold := result.Expression.Children[1]
	if threshold.Kind != ExpressionThreshold || threshold.Threshold != 2 {
		t.Fatalf("expected 2-of threshold, got %#v", threshold)
	}
	var values []string
	for _, child := range threshold.Children {
		if child.Kind != ExpressionCondition || child.Condition.Field != "CommandLine" || child.Condition.Operator != "contains" || len(child.Condition.Alternatives) != 0 {
			t.Fatalf("expected one contains condition per value, got %#v", child)
		}
		values = append(values, child.Condition.Value)
	}
	if want := []string{"-NoProfile", "-EncodedCommand", "-NonInteractive"}; !reflect.DeepEqual(values, want) {
		t.Fatalf("threshold values = %v, want %v", values, want)
	}
}

func TestExpressionCountsValuesOfKeywordListThreshold(t *testing.T) {
	rule := `
title: Keyword threshold
detection:
  flags:
    - alpha
    - beta
    - gamma
    - alpha
  condition: 2 of flags
`
	parsed := ExtractConditions(rule)
	semantic := AnalyzeQuery(rule)
	if len(parsed.Errors) != 0 || len(semantic.Errors) != 0 {
		t.Fatalf("keyword-list threshold should count its values: parse=%v semantic=%v", parsed.Errors, semantic.Errors)
	}
	assertKeywordThreshold(t, parsed.Expression, []string{"alpha", "beta", "gamma"})
	assertKeywordThreshold(t, truthSemanticExpression(semantic.Expression), []string{"alpha", "beta", "gamma"})

	parsedJSON, err := json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	var restored ParseResult
	if err := json.Unmarshal(parsedJSON, &restored); err != nil {
		t.Fatal(err)
	}
	assertKeywordThreshold(t, restored.Expression, []string{"alpha", "beta", "gamma"})

	semanticJSON, err := json.Marshal(semantic)
	if err != nil {
		t.Fatal(err)
	}
	var restoredSemantic SemanticQuery
	if err := json.Unmarshal(semanticJSON, &restoredSemantic); err != nil {
		t.Fatal(err)
	}
	assertKeywordThreshold(t, truthSemanticExpression(restoredSemantic.Expression), []string{"alpha", "beta", "gamma"})
}

func TestKeywordListThresholdPreservesCompositionAndDiagnostics(t *testing.T) {
	base := `title: Keyword threshold
detection:
  flags: [alpha, beta, gamma]
  selection: {Image: cmd.exe}
  condition: `

	grouped := ExtractConditions(base + "(2 of flags) and selection\n")
	if len(grouped.Errors) != 0 || grouped.Expression == nil || grouped.Expression.Kind != ExpressionAnd || len(grouped.Expression.Children) != 2 {
		t.Fatalf("grouped threshold expression=%#v errors=%v", grouped.Expression, grouped.Errors)
	}
	assertKeywordThreshold(t, grouped.Expression.Children[0], []string{"alpha", "beta", "gamma"})

	negated := ExtractConditions(base + "not 2 of flags\n")
	if len(negated.Errors) != 0 || negated.Expression == nil || negated.Expression.Kind != ExpressionNot || len(negated.Expression.Children) != 1 {
		t.Fatalf("negated threshold expression=%#v errors=%v", negated.Expression, negated.Errors)
	}
	assertKeywordThreshold(t, negated.Expression.Children[0], []string{"alpha", "beta", "gamma"})

	ordinaryOr := ExtractConditions(base + "flags\n")
	if len(ordinaryOr.Errors) != 0 || ordinaryOr.Expression == nil || ordinaryOr.Expression.Kind != ExpressionCondition || ordinaryOr.Expression.Condition == nil || ordinaryOr.Expression.Condition.Operator != "keyword" || !reflect.DeepEqual(ordinaryOr.Expression.Condition.Alternatives, []string{"alpha", "beta", "gamma"}) {
		t.Fatalf("ordinary keyword-list OR changed: expression=%#v errors=%v", ordinaryOr.Expression, ordinaryOr.Errors)
	}

	for _, condition := range []string{"4 of flags", "2 of flag*"} {
		rejected := ExtractConditions(base + condition + "\n")
		if len(rejected.Errors) == 0 {
			t.Errorf("condition %q must retain threshold diagnostics: expression=%#v errors=%v", condition, rejected.Expression, rejected.Errors)
		}
	}
}

func assertKeywordThreshold(t *testing.T, expression *Expression, values []string) {
	t.Helper()
	if expression == nil || expression.Kind != ExpressionThreshold || expression.Threshold != 2 || len(expression.Children) != len(values) {
		t.Fatalf("expected two-of-%d threshold, got %#v", len(values), expression)
	}
	for i, child := range expression.Children {
		if child.Kind != ExpressionCondition || child.Condition == nil || child.Condition.Operator != "keyword" {
			t.Fatalf("threshold child %d should be a keyword condition, got %#v", i, child)
		}
		conditionValues := child.Condition.Alternatives
		if len(conditionValues) == 0 {
			conditionValues = []string{child.Condition.Value}
		}
		if len(conditionValues) != 1 || conditionValues[0] != values[i] {
			t.Fatalf("threshold child %d values=%q; want one unit %q", i, conditionValues, values[i])
		}
	}
	for _, tc := range []struct {
		event string
		want  bool
	}{
		{"nothing", false},
		{"alpha", false},
		{"alpha and beta", true},
		{"beta plus gamma", true},
		{"alpha beta gamma", true},
	} {
		matches := 0
		for _, child := range expression.Children {
			condition := child.Condition
			value := condition.Value
			if len(condition.Alternatives) > 0 {
				value = condition.Alternatives[0]
			}
			if strings.Contains(strings.ToLower(tc.event), strings.ToLower(value)) {
				matches++
			}
		}
		if got := matches >= expression.Threshold; got != tc.want {
			t.Errorf("event %q matched %d threshold units: got %t want %t", tc.event, matches, got, tc.want)
		}
	}
}

func TestExpressionWildcardThresholdStillCountsSelections(t *testing.T) {
	result := ExtractConditions(`
title: Wildcard threshold over one selection
detection:
  selection_flags:
    CommandLine|contains:
      - '-NoProfile'
      - '-EncodedCommand'
  condition: 2 of selection_*
`)
	if len(result.Errors) == 0 {
		t.Fatal("expected 2 of a wildcard matching one selection to be rejected")
	}
}
