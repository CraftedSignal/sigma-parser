package sigma

import (
	"strings"
	"testing"
)

func singletonAllRule(detection string) string {
	return "title: Singleton all\nlogsource: {category: test}\ndetection:\n" + detection + "  condition: selection\n"
}

func TestSingletonAllConformanceWarningPropagatesAcrossPublicAPIs(t *testing.T) {
	rule := singletonAllRule("  selection:\n    Field|all|neq: [alpha]\n")
	parsed := ExtractConditions(rule)
	semantic := AnalyzeQuery(rule)
	file := ExtractFile(rule)
	fileV2 := ExtractFileV2(rule)

	for name, result := range map[string]struct {
		errors, warnings []string
		conditions       []Condition
	}{
		"rule":     {parsed.Errors, parsed.Warnings, parsed.Conditions},
		"semantic": {semantic.Errors, semantic.Warnings, semantic.Conditions},
		"file":     {file.Errors, file.Warnings, file.Rules[0].Conditions},
		"file v2":  {fileV2.Errors, fileV2.Warnings, fileV2.Rules[0].Conditions},
	} {
		if len(result.errors) != 0 {
			t.Errorf("%s unexpectedly rejected the compatibility case: %v", name, result.errors)
		}
		if len(result.warnings) != 1 || !strings.Contains(result.warnings[0], "Sigma specification v2.1.0") ||
			!strings.Contains(result.warnings[0], "Field|all|neq") {
			t.Errorf("%s warning = %q, want one precise singleton-|all conformance warning", name, result.warnings)
		}
		if len(result.conditions) != 1 || result.conditions[0].Field != "Field" || !result.conditions[0].Negated {
			t.Errorf("%s changed existing semantics: %+v", name, result.conditions)
		}
	}
}

func TestSingletonAllWarningUsesAuthoredListLength(t *testing.T) {
	cases := []struct {
		name, selection string
		wantWarning     bool
	}{
		{"singleton field list", "Field|all: [alpha]", true},
		{"duplicate two-item list", "Field|all: [alpha, alpha]", false},
		{"two-item list", "Field|all: [alpha, beta]", false},
		{"singleton keyword modifier list", "'|all': [alpha]", true},
		{"two-item keyword modifier list", "'|all': [alpha, beta]", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			selection := "    " + tc.selection + "\n"
			result := ExtractConditions(singletonAllRule("  selection:\n" + selection))
			if len(result.Errors) != 0 {
				t.Fatalf("unexpected errors: %v", result.Errors)
			}
			got := hasWarning(result.Warnings, "Sigma specification v2.1.0")
			if got != tc.wantWarning {
				t.Fatalf("warning=%t want %t; warnings=%v", got, tc.wantWarning, result.Warnings)
			}
		})
	}
}

func TestSingletonAllFileWarningsNameRulesInCollections(t *testing.T) {
	collection := `title: First
logsource: {category: test}
detection:
  selection: {FirstField|all: [alpha]}
  condition: selection
---
title: Second
logsource: {category: test}
detection:
  selection: {SecondField|all: [beta]}
  condition: selection
`
	file := ExtractFile(collection)
	if len(file.Errors) != 0 || len(file.Rules) != 2 || len(file.Warnings) != 2 {
		t.Fatalf("errors=%v rules=%d warnings=%v", file.Errors, len(file.Rules), file.Warnings)
	}
	joined := strings.Join(file.Warnings, "\n")
	for _, fragment := range []string{`rule "First"`, `FirstField|all`, `rule "Second"`, `SecondField|all`, "Sigma specification v2.1.0"} {
		if !strings.Contains(joined, fragment) {
			t.Errorf("collection warnings %q missing %q", joined, fragment)
		}
	}
}

func TestSingletonAllWarningPropagatesFromStandaloneFilter(t *testing.T) {
	filter := `title: Filter tuning
logsource: {category: test}
filter:
  rules: any
  selection: {FilterField|all: [alpha]}
  condition: selection
`
	file := ExtractFileV2(filter)
	if len(file.Errors) != 0 || len(file.Filters) != 1 || len(file.Rules) != 0 || len(file.Warnings) != 1 {
		t.Fatalf("errors=%v filters=%d rules=%d warnings=%v", file.Errors, len(file.Filters), len(file.Rules), file.Warnings)
	}
	warning := file.Warnings[0]
	for _, fragment := range []string{`global filter "Filter tuning"`, `selection "selection"`, `FilterField|all`, "Sigma specification v2.1.0"} {
		if !strings.Contains(warning, fragment) {
			t.Errorf("filter warning %q missing %q", warning, fragment)
		}
	}
	if condition := file.Filters[0].Selections[0].Expression.Condition; condition == nil || condition.Field != "FilterField" || condition.Operator != "=" {
		t.Fatalf("filter condition semantics changed: %+v", file.Filters[0].Selections[0].Expression)
	}
}

func TestSingletonAllWarningsDeduplicateAcrossRuleAndFilterCollections(t *testing.T) {
	collection := `title: Rule one
name: rule_one
logsource: {category: test}
detection:
  selection: {RuleField|all: [alpha]}
  condition: selection
---
title: Rule two
name: rule_two
logsource: {category: test}
detection:
  selection: {Other: value}
  condition: selection
---
title: Filter one
logsource: {category: test}
filter:
  rules: any
  selection: {FilterField|all: [alpha]}
  condition: selection
---
title: Filter one
logsource: {category: test}
filter:
  rules: any
  selection: {FilterField|all: [alpha]}
  condition: selection
`
	file := ExtractFileV2(collection)
	if len(file.Errors) != 0 || len(file.Rules) != 2 || len(file.Filters) != 2 || len(file.Warnings) != 2 {
		t.Fatalf("errors=%v rules=%d filters=%d warnings=%v", file.Errors, len(file.Rules), len(file.Filters), file.Warnings)
	}
	joined := strings.Join(file.Warnings, "\n")
	for _, fragment := range []string{`rule "rule_one"`, `RuleField|all`, `global filter "Filter one"`, `FilterField|all`} {
		if !strings.Contains(joined, fragment) {
			t.Errorf("collection warnings %q missing %q", joined, fragment)
		}
	}
}
