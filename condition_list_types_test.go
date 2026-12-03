package sigma

import (
	"context"
	"strings"
	"testing"
)

type conditionAPIResult struct {
	errors         []string
	hasExpression  bool
	conditionCount int
	conditions     []Condition
}

func conditionAPIResults(rule string) map[string]conditionAPIResult {
	result := make(map[string]conditionAPIResult)
	parsed := ExtractConditions(rule)
	result["ExtractConditions"] = conditionAPIResult{parsed.Errors, parsed.Expression != nil, len(parsed.Conditions), parsed.Conditions}
	parsed = ExtractConditionsContext(context.Background(), rule)
	result["ExtractConditionsContext"] = conditionAPIResult{parsed.Errors, parsed.Expression != nil, len(parsed.Conditions), parsed.Conditions}
	semantic := AnalyzeQuery(rule)
	result["AnalyzeQuery"] = conditionAPIResult{semantic.Errors, semantic.Expression != nil, len(semantic.Conditions), semantic.Conditions}
	semantic = AnalyzeQueryContext(context.Background(), rule)
	result["AnalyzeQueryContext"] = conditionAPIResult{semantic.Errors, semantic.Expression != nil, len(semantic.Conditions), semantic.Conditions}
	return result
}

func TestConditionListRequiresStringItemsAcrossPublicAPIs(t *testing.T) {
	cases := []struct {
		name, selection, condition string
	}{
		{name: "integer resolving as selector", selection: "'1': {A: x}", condition: "[1]"},
		{name: "boolean resolving as selector", selection: "true: {A: x}", condition: "[true]"},
		{name: "null", selection: "selector: {A: x}", condition: "[null]"},
		{name: "float", selection: "selector: {A: x}", condition: "[1.5]"},
		{name: "mapping", selection: "selector: {A: x}", condition: "[{selector: true}]"},
		{name: "nested sequence", selection: "selector: {A: x}", condition: "[[selector]]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := "title: typed condition list\nlogsource: {category: test}\ndetection:\n  " + tc.selection + "\n  condition: " + tc.condition + "\n"
			for api, result := range conditionAPIResults(rule) {
				if len(result.errors) == 0 || !strings.Contains(strings.Join(result.errors, " "), "condition list item") {
					t.Errorf("%s errors = %q; want a condition-list item type error", api, result.errors)
				}
				if result.hasExpression || result.conditionCount != 0 {
					t.Errorf("%s invented a condition from invalid item: expression=%t conditions=%v", api, result.hasExpression, result.conditions)
				}
			}
		})
	}
}

func TestConditionListKeepsStringItemsBestEffortAcrossPublicAPIs(t *testing.T) {
	rule := "title: mixed condition list\nlogsource: {category: test}\ndetection:\n  selector: {A: x}\n  condition: [selector, 1]\n"
	for api, result := range conditionAPIResults(rule) {
		if !result.hasExpression || result.conditionCount != 1 || len(result.errors) == 0 || !strings.Contains(strings.Join(result.errors, " "), "condition list item") {
			t.Errorf("%s errors=%q expression=%t conditions=%d; want type diagnostic plus best-effort valid selector", api, result.errors, result.hasExpression, result.conditionCount)
		} else if result.conditions[0].Field != "A" || result.conditions[0].Value != "x" {
			t.Errorf("%s retained wrong condition: %+v", api, result.conditions[0])
		}
	}
}

func TestQuotedNumericConditionSelectorRemainsValid(t *testing.T) {
	rule := "title: numeric selector\nlogsource: {category: test}\ndetection:\n  '1': {A: x}\n  condition: ['1']\n"
	for api, result := range conditionAPIResults(rule) {
		if len(result.errors) != 0 || !result.hasExpression || result.conditionCount != 1 {
			t.Errorf("%s errors=%q expression=%t conditions=%d; quoted numeric selector is a string and should remain valid", api, result.errors, result.hasExpression, result.conditionCount)
		}
	}
}

func TestStandaloneNonStringConditionKeepsExistingDiagnostic(t *testing.T) {
	rule := "title: typed condition\nlogsource: {category: test}\ndetection:\n  selector: {A: x}\n  condition: 1\n"
	for api, result := range conditionAPIResults(rule) {
		if len(result.errors) == 0 || !strings.Contains(strings.Join(result.errors, " "), "unsupported condition expression type int") {
			t.Errorf("%s errors = %q; want existing unsupported type diagnostic", api, result.errors)
		}
	}
}
