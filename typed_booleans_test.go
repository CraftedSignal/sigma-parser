package sigma

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestBooleanAndStringOperandsRemainDistinct(t *testing.T) {
	for _, values := range []string{"[true, 'true']", "['true', true]", "[false, 'false']", "['false', false]", "[true, false]"} {
		rule := modifierRule("  sel: {Flag: "+values+"}\n", "sel")
		result := ExtractConditions(rule)
		leaves := expressionLeaves(result.Expression)
		if len(result.Errors) != 0 || len(leaves) != 2 || len(result.Conditions) != 2 {
			t.Errorf("%s: errors=%v leaves=%+v conditions=%+v", values, result.Errors, leaves, result.Conditions)
			continue
		}
		encoded, err := json.Marshal(leaves)
		if err != nil || !strings.Contains(string(encoded), `"bool_value":`) {
			t.Errorf("%s: missing typed boolean in %s: %v", values, encoded, err)
		}
	}
}

func TestBooleanOperandPublicProjections(t *testing.T) {
	rule := modifierRule("  sel: {Flag: [true, 'true', false, 'false']}\n", "sel")
	check := func(name string, conditions []Condition) {
		t.Helper()
		got := map[string]int{}
		for _, c := range conditions {
			if c.Field != "Flag" || c.Operator != "=" {
				t.Errorf("%s: unexpected condition %+v", name, c)
			}
			for _, value := range conditionValues(c) {
				got[value+"/"+c.BoolValue]++
			}
		}
		for _, key := range []string{"true/true", "true/", "false/false", "false/"} {
			if got[key] != 1 {
				t.Errorf("%s: missing %s in %+v", name, key, conditions)
			}
		}
	}
	for name, result := range map[string]*ParseResult{"extract": ExtractConditions(rule), "extract context": ExtractConditionsContext(context.Background(), rule)} {
		if len(result.Errors) != 0 {
			t.Fatalf("%s: %v", name, result.Errors)
		}
		check(name+" flat", result.Conditions)
		check(name+" tree", expressionLeaves(result.Expression))
	}
	for name, result := range map[string]*SemanticQuery{"analyze": AnalyzeQuery(rule), "analyze context": AnalyzeQueryContext(context.Background(), rule)} {
		if len(result.Errors) != 0 || len(result.Detections) != 1 {
			t.Fatalf("%s: %+v", name, result)
		}
		check(name+" flat", result.Conditions)
		check(name+" tree", expressionLeaves(semanticModifierExpression(result.Expression)))
		check(name+" detection", result.Detections[0].Conditions)
	}
	for name, file := range map[string]*File{"file": ExtractFile(rule), "file context": ExtractFileContext(context.Background(), rule)} {
		if len(file.Errors) != 0 || len(file.Rules) != 1 {
			t.Fatalf("%s: %+v", name, file)
		}
		check(name+" flat", file.Rules[0].Conditions)
		check(name+" tree", expressionLeaves(file.Rules[0].Expression))
	}
}

func TestBooleanOperandRolesAndCombinations(t *testing.T) {
	for _, tc := range []struct {
		entry, condition string
		kind             ExpressionKind
		bools            []string
	}{
		{"Flag|all: [true, 'true']", "sel", ExpressionAnd, []string{"true", ""}},
		{"Flag|neq: [true, 'true']", "sel", ExpressionNot, []string{"true", ""}},
		{"Flag: [true, 'true']", "not sel", ExpressionNot, []string{"true", ""}},
		{"Flag: [true, 'true']", "2 of sel", ExpressionThreshold, []string{"true", ""}},
		{"Flag|contains: [true, 'true']", "sel", ExpressionCondition, []string{""}},
		{"Flag|exists: true", "sel", ExpressionCondition, []string{""}},
		{"Flag|cased: true", "sel", ExpressionCondition, []string{"true"}},
		{"Flag: &bool TRUE", "sel", ExpressionCondition, []string{"true"}},
	} {
		result := ExtractConditions(modifierRule("  sel: {"+tc.entry+"}\n", tc.condition))
		leaves := expressionLeaves(result.Expression)
		if len(result.Errors) != 0 || result.Expression == nil || result.Expression.Kind != tc.kind || len(leaves) != len(tc.bools) {
			t.Errorf("%s: %+v", tc.entry, result)
			continue
		}
		for i, want := range tc.bools {
			if leaves[i].BoolValue != want {
				t.Errorf("%s leaf %d: %+v", tc.entry, i, leaves[i])
			}
		}
	}
	rule := modifierRule("  sel: {Flag: [&b true, *b, 'true']}\n", "sel")
	r := ExtractConditions(rule)
	if len(r.Errors) != 0 || len(expressionLeaves(r.Expression)) != 2 {
		t.Errorf("alias: %+v", r)
	}
	for _, c := range []Condition{{Value: "true", BoolValue: "true"}, {Value: "false", BoolValue: "false"}, {Value: "false"}} {
		data, err := json.Marshal(c)
		if err != nil || strings.Contains(string(data), `"bool_value":`) != (c.BoolValue != "") {
			t.Errorf("JSON %s: %v", data, err)
		}
	}
}

func TestCasedBooleanAndStringOperandsRemainDistinct(t *testing.T) {
	for _, values := range []string{"[true, 'true']", "['true', true]"} {
		rule := modifierRule("  sel: {Flag|cased: "+values+"}\n", "sel")
		result := ExtractConditions(rule)
		leaves := expressionLeaves(result.Expression)
		if len(result.Errors) != 0 || len(leaves) != 2 || len(result.Conditions) != 2 {
			t.Errorf("%s: errors=%v leaves=%+v conditions=%+v", values, result.Errors, leaves, result.Conditions)
			continue
		}
		want := []string{"true", ""}
		if strings.HasPrefix(values, "['true'") {
			want = []string{"", "true"}
		}
		if leaves[0].BoolValue != want[0] || leaves[1].BoolValue != want[1] {
			t.Errorf("%s: lost authored operand types: %+v", values, leaves)
		}
		encoded, err := json.Marshal(leaves)
		if err != nil || !strings.Contains(string(encoded), `"bool_value":"true"`) {
			t.Errorf("%s: missing Boolean JSON provenance in %s: %v", values, encoded, err)
		}
	}
	rule := modifierRule("  sel: {Flag|cased: [true, 'true']}\n", "sel")
	for name, result := range map[string]*ParseResult{"extract": ExtractConditions(rule), "extract context": ExtractConditionsContext(context.Background(), rule)} {
		leaves := expressionLeaves(result.Expression)
		if len(result.Errors) != 0 || len(leaves) != 2 || leaves[0].BoolValue != "true" || leaves[1].BoolValue != "" {
			t.Errorf("%s: %+v", name, result)
		}
	}
	for name, result := range map[string]*SemanticQuery{"analyze": AnalyzeQuery(rule), "analyze context": AnalyzeQueryContext(context.Background(), rule)} {
		leaves := expressionLeaves(semanticModifierExpression(result.Expression))
		if len(result.Errors) != 0 || len(leaves) != 2 || leaves[0].BoolValue != "true" || leaves[1].BoolValue != "" {
			t.Errorf("%s: %+v", name, result)
		}
	}
	for name, file := range map[string]*File{"file": ExtractFile(rule), "file context": ExtractFileContext(context.Background(), rule)} {
		if len(file.Errors) != 0 || len(file.Rules) != 1 {
			t.Errorf("%s: %+v", name, file)
			continue
		}
		leaves := expressionLeaves(file.Rules[0].Expression)
		if len(leaves) != 2 || leaves[0].BoolValue != "true" || leaves[1].BoolValue != "" {
			t.Errorf("%s leaves: %+v", name, leaves)
		}
	}
	for _, entry := range []string{"Flag|cased: true", "Flag|cased|neq: true"} {
		r := ExtractConditions(modifierRule("  sel: {"+entry+"}\n", "sel"))
		leaves := expressionLeaves(r.Expression)
		if len(r.Errors) != 0 || len(leaves) != 1 || leaves[0].BoolValue != "true" || !leaves[0].CaseSensitive {
			t.Errorf("%s: %+v", entry, r)
		}
	}
}

func TestBooleanOperandReferencedCorrelation(t *testing.T) {
	doc := "title: Event\nname: event_rule\nlogsource: {category: process_creation}\ndetection:\n  sel: {Flag|cased: [true, 'true']}\n  condition: sel\n---\ntitle: Count\ncorrelation:\n  type: event_count\n  rules: [event_rule]\n  timespan: 5m\n  condition: {gte: 2}\n"
	f := ExtractFileContext(context.Background(), doc)
	if len(f.Errors) != 0 || len(f.Correlations) != 1 || len(f.Correlations[0].Rules) != 1 || f.Correlations[0].Rules[0].Rule == nil {
		t.Fatalf("correlation: %+v", f)
	}
	leaves := expressionLeaves(f.Correlations[0].Rules[0].Rule.Expression)
	if len(leaves) != 2 || leaves[0].BoolValue != "true" || leaves[1].BoolValue != "" {
		t.Fatalf("correlation lost operands: %+v", leaves)
	}
}

func TestBooleanOperandDedupAndTextControls(t *testing.T) {
	for _, detections := range []string{
		"  a: {Flag: true}\n  b: {Flag: 'true'}\n",
		"  a: {Flag: 'true'}\n  b: {Flag: true}\n",
	} {
		r := ExtractConditions(modifierRule(detections, "a or b"))
		leaves := expressionLeaves(r.Expression)
		if len(r.Errors) != 0 || len(leaves) != 2 || len(r.Conditions) != 2 || leaves[0].BoolValue == leaves[1].BoolValue {
			t.Errorf("distinct selectors: %+v", r)
		}
	}
	for _, entry := range []string{"Flag|contains: [true, 'true']", "Flag|contains: ['true', true]", "Flag|startswith: [false, 'false']", "Flag|endswith: ['false', false]"} {
		r := ExtractConditions(modifierRule("  sel: {"+entry+"}\n", "sel"))
		leaves := expressionLeaves(r.Expression)
		if len(r.Errors) != 0 || len(leaves) != 1 || leaves[0].BoolValue != "" {
			t.Errorf("text consumption %s: %+v", entry, r)
		}
	}
	r := ExtractConditions(modifierRule("  sel: [true, 'true']\n", "sel"))
	leaves := expressionLeaves(r.Expression)
	if len(r.Errors) != 0 || len(leaves) != 1 || leaves[0].BoolValue != "" || leaves[0].Operator != "keyword" {
		t.Errorf("keyword: %+v", r)
	}
	boolean := Condition{Field: "Flag", Operator: "=", Value: "false", BoolValue: "false"}
	text := Condition{Field: "Flag", Operator: "=", Value: "false"}
	if got := deduplicateConditions([]Condition{boolean, text, boolean}); len(got) != 2 || got[0].BoolValue != "false" || got[1].BoolValue != "" {
		t.Errorf("dedup: %+v", got)
	}
}

func TestBooleanOperandCopyBudgetAndCancellation(t *testing.T) {
	c := Condition{Field: "x", Operator: "=", Value: "false", BoolValue: "false"}
	for _, allowance := range []int{24, 23} {
		limits := defaultParseLimits()
		limits.outputBytes = allowance
		got := guardedWithLimits(context.Background(), "", limits, func(b *parseBudget) string {
			b.copyCondition(c)
			b.copyCondition(c)
			return "accepted"
		}, func(s string) string { return s })
		if allowance == 24 && got != "accepted" || allowance == 23 && !strings.Contains(got, "output bytes") {
			t.Errorf("allowance %d: %s", allowance, got)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rule := modifierRule("  sel: {Flag: [true, 'true']}\n", "sel")
	p, s, f := ExtractConditionsContext(ctx, rule), AnalyzeQueryContext(ctx, rule), ExtractFileContext(ctx, rule)
	if len(p.Errors) == 0 || p.Expression != nil || len(p.Conditions) != 0 || len(s.Errors) == 0 || s.Expression != nil || len(s.Detections) != 0 || len(f.Errors) == 0 || len(f.Rules) != 0 {
		t.Errorf("cancellation returned partial data: %+v %+v %+v", p, s, f)
	}
}
