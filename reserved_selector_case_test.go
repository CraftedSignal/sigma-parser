package sigma

import (
	"context"
	"fmt"
	"slices"
	"testing"
)

// Search identifiers are exact mapping keys. The official detection schema
// reserves condition only by exact spelling; pySigma 2b8f7ede preserves these
// differently cased identifiers in direct and quantified conditions.
func TestReservedNamedSelectorsPreserveTruth(t *testing.T) {
	for _, name := range []string{"Condition", "CONDITION", "cOnDiTiOn", "Timeframe", "TIMEFRAME", "timeFrame"} {
		for _, tc := range []struct {
			condition string
			want      func(truthAssignment) bool
		}{
			{"all of them", func(v truthAssignment) bool { return v.a && v.b }},
			{"1 of them", func(v truthAssignment) bool { return v.a || v.b }},
			{"not all of them", func(v truthAssignment) bool { return !(v.a && v.b) }},
			{"not 1 of them", func(v truthAssignment) bool { return !(v.a || v.b) }},
			{"selection and " + name, func(v truthAssignment) bool { return v.a && v.b }},
			{name, func(v truthAssignment) bool { return v.b }},
			{"all of " + name + "*", func(v truthAssignment) bool { return v.b }},
		} {
			rule := fmt.Sprintf("title: Case\nlogsource: {category: test}\ndetection:\n  selection: {A: yes}\n  %s: {B: yes}\n  _hidden: {C: yes}\n  condition: %s\n", name, tc.condition)
			t.Run(name+"/"+tc.condition, func(t *testing.T) { assertTruthTable(t, rule, tc.want) })
		}
	}
}

func TestReservedNamedSelectorsPublicAPIAndSpecialKeyControls(t *testing.T) {
	rule := "title: Collision\nlogsource: {category: test}\ndetection:\n  Condition: {A: yes}\n  CONDITION: {B: yes}\n  Timeframe: {C: yes}\n  TIMEFRAME: {D: yes}\n  timeframe: 5m\n  condition: all of them\n"
	for api, r := range map[string]*ParseResult{"extract": ExtractConditions(rule), "context": ExtractConditionsContext(context.Background(), rule)} {
		if len(r.Errors) != 0 || len(r.Conditions) != 4 || r.Timeframe != "5m" {
			t.Errorf("%s lost exact keys: %+v", api, r)
		}
		if r.Expression == nil || r.Expression.Kind != ExpressionAnd || len(r.Expression.Children) != 4 {
			t.Errorf("%s lost all-of scope: %+v", api, r.Expression)
		}
	}
	for api, s := range map[string]*SemanticQuery{"semantic": AnalyzeQuery(rule), "context": AnalyzeQueryContext(context.Background(), rule)} {
		var names []string
		for _, d := range s.Detections {
			names = append(names, d.Name)
		}
		if len(s.Errors) != 0 || !slices.Equal(names, []string{"CONDITION", "Condition", "TIMEFRAME", "Timeframe"}) || s.Timeframe != "5m" {
			t.Errorf("%s lost selector metadata: %+v", api, s)
		}
	}
	for api, f := range map[string]*File{"file": ExtractFile(rule), "context": ExtractFileContext(context.Background(), rule)} {
		if len(f.Errors) != 0 || len(f.Rules) != 1 || len(f.Rules[0].Conditions) != 4 || f.Rules[0].Timeframe != "5m" {
			t.Errorf("%s lost exact keys: %+v", api, f)
		}
	}
}

func TestReservedNamedSelectorsYAMLMergeAndNumericScope(t *testing.T) {
	for _, name := range []string{"Condition", "CONDITION", "Timeframe", "TIMEFRAME"} {
		rule := fmt.Sprintf("title: Merge\nlogsource: {category: test}\ndetection:\n  <<: &base\n    %s: {EventID: 9007199254740993}\n  timeframe: 5m\n  condition: all of them\n", name)
		r := ExtractConditions(rule)
		if len(r.Errors) != 0 || len(r.Conditions) != 1 || r.Conditions[0].NumberText != "9007199254740993" || r.Timeframe != "5m" {
			t.Errorf("%s merge changed selector or number: %+v", name, r)
		}
		s := AnalyzeQuery(rule)
		if len(s.Errors) != 0 || len(s.Detections) != 1 || s.Detections[0].Name != name || len(s.Detections[0].Conditions) != 1 || s.Detections[0].Conditions[0].NumberText != "9007199254740993" {
			t.Errorf("%s merge changed metadata: %+v", name, s)
		}
	}
	// Exact repeated special keys still are duplicate YAML keys.
	for _, metadata := range []string{"  condition: selection\n  condition: selection\n", "  timeframe: 5m\n  timeframe: 10m\n  condition: selection\n"} {
		r := ExtractConditions("title: Duplicate\ndetection:\n  selection: {A: yes}\n" + metadata)
		if len(r.Errors) == 0 {
			t.Errorf("accepted exact duplicate special key: %+v", r)
		}
	}
}
