package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func incompleteFlag(t *testing.T, value any) bool {
	t.Helper()
	field := reflect.ValueOf(value).Elem().FieldByName("ExpressionIncomplete")
	if !field.IsValid() {
		t.Fatal("ExpressionIncomplete field is missing")
	}
	return field.Bool()
}

func TestExpressionIncompleteProvenance(t *testing.T) {
	for _, tc := range []struct {
		name, selectors, condition string
		want                       bool
	}{
		{"valid", "  sel: {Field: value}\n", "sel", false},
		{"quoted boolean field name", "  sel: {'true': value}\n", "sel", false},
		{"plain boolean field name", "  sel: {true: value}\n", "sel", true},
		{"missing", "  sel: {Field: value}\n", "sel and missing", true},
		{"missing quantifier", "  sel: {Field: value}\n", "all of absent*", true},
		{"partial quantifier", "  sel: {Field: value}\n  sel_bad: {}\n", "all of sel*", true},
		{"malformed", "  sel: {}\n", "sel", true},
		{"partial fields", "  sel: {Field: value, Bad: {nested: value}}\n", "sel", true},
		{"partial list", "  sel: [{Field: value}, []]\n", "sel", true},
		{"unused malformed", "  sel: {Field: value}\n  unused: {}\n", "sel", false},
		{"syntax", "  sel: {Field: value}\n", "sel and", true},
		{"invalid threshold", "  sel: {Field: value}\n", "2 of sel", true},
		{"empty aggregation", "  sel: {Field: value}\n", "sel |", false},
		{"bad aggregation characters", "  sel: {Field: value}\n", "sel | @", false},
		{"warning", "  sel: {CommandLine: '-dump'}\n", "sel", false},
		{"aggregation only", "  sel: {Field: value}\n", "sel | nonsense() > 2", false},
		{"nested condition list", "  sel: {Field: value}\n  other: {Other: value}\n", "[sel, [other]]", true},
		{"deeply nested condition list", "  sel: {Field: value}\n  other: {Other: value}\n", "[sel, [[other]]]", true},
		{"nested condition list only", "  other: {Other: value}\n", "[[other]]", true},
		{"condition list", "  sel: {Field: value}\n", "[sel, 4]", true},
		{"empty list member", "  sel: {Field: value}\n", "[sel, '']", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := "title: Test\ndetection:\n" + tc.selectors + "  condition: " + tc.condition + "\n"
			for api, value := range map[string]any{"extract": ExtractConditions(input), "extract context": ExtractConditionsContext(context.Background(), input), "semantic": AnalyzeQuery(input), "semantic context": AnalyzeQueryContext(context.Background(), input)} {
				if got := incompleteFlag(t, value); got != tc.want {
					t.Errorf("%s incomplete=%v want %v: %+v", api, got, tc.want, value)
				}
				data, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				clone := reflect.New(reflect.TypeOf(value).Elem()).Interface()
				if err := json.Unmarshal(data, clone); err != nil {
					t.Fatal(err)
				}
				if incompleteFlag(t, clone) != tc.want {
					t.Errorf("%s JSON lost flag", api)
				}
			}
			for api, rules := range map[string][]*ParseResult{"file": ExtractFile(input).DetectionRules(), "v2": ExtractFileV2(input).DetectionRules(), "file context": ExtractFileContext(context.Background(), input).DetectionRules(), "v2 context": ExtractFileV2Context(context.Background(), input).DetectionRules()} {
				if len(rules) != 1 || incompleteFlag(t, rules[0]) != tc.want {
					t.Errorf("%s rules=%+v", api, rules)
				}
			}
		})
	}
}

func TestExpressionIncompleteFailuresAndCollection(t *testing.T) {
	for _, input := range []string{"broken: [", "title: missing", strings.Repeat("x", MaxInputSize+1), "detection:\n  sel: {Field: value}\n  condition: sel\n---\ndetection:\n  sel: {Field: value}\n  condition: sel and absent\n"} {
		if !incompleteFlag(t, ExtractConditions(input)) || !incompleteFlag(t, AnalyzeQuery(input)) {
			t.Fatal("failure/partial collection reported complete")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !incompleteFlag(t, ExtractConditionsContext(ctx, smallResourceRule)) || !incompleteFlag(t, AnalyzeQueryContext(ctx, smallResourceRule)) {
		t.Fatal("canceled parse reported complete")
	}
	result := ExtractConditions("detection:\n  sel: {Field: value}\n  condition: sel and missing\n")
	if result.Expression == nil || len(result.Conditions) == 0 {
		t.Fatal("best effort compatibility was lost")
	}
}
