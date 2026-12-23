package sigma

import (
	"context"
	"strings"
	"testing"
)

func TestDetectionSelectorNamesRetainYAMLStringIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, selector, condition string
	}{
		{name: "boolean key does not bind as text", selector: "true", condition: "'true'"},
		{name: "integer key does not bind as text", selector: "1", condition: "'1'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := "title: typed selector\n" +
				"logsource: {category: test}\n" +
				"detection:\n  " + tc.selector + ": {Field: value}\n  condition: " + tc.condition + "\n"
			for api, result := range conditionAPIResults(rule) {
				if len(result.errors) == 0 || result.conditionCount != 0 {
					t.Errorf("%s accepted a non-string selector name as a text binding: %+v", api, result)
				}
			}
			parsed := ExtractConditions(rule)
			if !parsed.ExpressionIncomplete {
				t.Errorf("ExtractConditions ExpressionIncomplete=false, want unresolved typed selector: %+v", parsed)
			}
			semantic := AnalyzeQuery(rule)
			if !semantic.ExpressionIncomplete {
				t.Errorf("AnalyzeQuery ExpressionIncomplete=false, want unresolved typed selector: %+v", semantic)
			}
			file := ExtractFile(rule)
			if len(file.Errors) == 0 || len(file.Rules) != 1 || len(file.Correlations) != 0 || !file.Rules[0].ExpressionIncomplete || len(file.Rules[0].Conditions) != 0 {
				t.Errorf("ExtractFile did not retain only an incomplete rule without typed-key binding: %+v", file)
			}
			for api, file := range map[string]*FileV2{
				"ExtractFileV2":    ExtractFileV2(rule),
				"V2 context":       ExtractFileV2Context(context.Background(), rule),
				"V2 compatibility": ExtractFileV2WithOptions(rule, FileV2Options{}),
			} {
				if len(file.Errors) == 0 || len(file.Rules) != 1 || len(file.Correlations) != 0 || !file.Rules[0].ExpressionIncomplete || len(file.Rules[0].Conditions) != 0 {
					t.Errorf("%s did not retain only an incomplete rule without typed-key binding: %+v", api, file)
				}
			}
		})
	}
}

func TestQuotedDetectionSelectorNamesRemainValid(t *testing.T) {
	for _, tc := range []struct{ selector, condition string }{
		{selector: "'true'", condition: "'true'"},
		{selector: "'1'", condition: "'1'"},
	} {
		rule := "title: quoted selector\n" +
			"logsource: {category: test}\n" +
			"detection:\n  " + tc.selector + ": {Field: value}\n  condition: " + tc.condition + "\n"
		for api, result := range conditionAPIResults(rule) {
			if len(result.errors) != 0 || !result.hasExpression || result.conditionCount != 1 || result.conditions[0].Field != "Field" || result.conditions[0].Value != "value" {
				t.Errorf("%s rejected string selector control: %+v", api, result)
			}
		}
		file := ExtractFile(rule)
		if len(file.Errors) != 0 || len(file.Rules) != 1 || file.Rules[0].ExpressionIncomplete || len(file.Rules[0].Conditions) != 1 {
			t.Errorf("ExtractFile rejected quoted selector control: %+v", file)
		}
		fileV2 := ExtractFileV2(rule)
		if len(fileV2.Errors) != 0 || len(fileV2.Rules) != 1 || fileV2.Rules[0].ExpressionIncomplete || len(fileV2.Rules[0].Conditions) != 1 {
			t.Errorf("ExtractFileV2 rejected quoted selector control: %+v", fileV2)
		}
	}
}

func TestDetectionSelectorTypeDiagnosticIsSpecific(t *testing.T) {
	rule := "title: boolean selector\nlogsource: {category: test}\ndetection:\n  true: {Field: value}\n  condition: 'true'\n"
	parsed := ExtractConditions(rule)
	if !strings.Contains(strings.Join(parsed.Errors, " "), "detection selector") {
		t.Fatalf("errors=%q, want selector-type diagnostic", parsed.Errors)
	}
}

func TestDetectionSelectorTypedKeyConflictSurvivesYAMLMerge(t *testing.T) {
	rule := "title: merged typed selector\n" +
		"logsource: {category: test}\n" +
		"defaults: &defaults {true: {A: x}}\n" +
		"detection:\n" +
		"  <<: *defaults\n" +
		"  'true': {B: y}\n" +
		"  condition: \"'true'\"\n"
	parsed := ExtractConditions(rule)
	if len(parsed.Errors) == 0 || !parsed.ExpressionIncomplete || len(parsed.Conditions) != 0 {
		t.Fatalf("typed/string merged selector collision was not rejected: %+v", parsed)
	}
	file := ExtractFile(rule)
	if len(file.Errors) == 0 || len(file.Rules) != 1 || !file.Rules[0].ExpressionIncomplete || len(file.Rules[0].Conditions) != 0 {
		t.Fatalf("ExtractFile lost merged selector key conflict: %+v", file)
	}
}
