package sigma

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func originalDriverSource(t *testing.T) ([]byte, []string) {
	t.Helper()
	data, err := os.ReadFile("testdata/corpus/windows/driver_load/driver_load_win_vuln_drivers.yml")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != "320f56a5ee052ce16bd9154c18e457244a5f8ba5fc01105873ce3bc3e500f728" {
		t.Fatalf("original corpus bytes changed: %s", got)
	}
	var authored struct {
		Detection struct {
			Selection struct {
				Hashes []string `yaml:"Hashes|contains"`
			} `yaml:"selection"`
		} `yaml:"detection"`
	}
	if err := yaml.Unmarshal(data, &authored); err != nil {
		t.Fatal(err)
	}
	var expected []string
	seen := map[string]bool{}
	for _, value := range authored.Detection.Selection.Hashes {
		if !seen[value] {
			seen[value] = true
			expected = append(expected, value)
		}
	}
	if len(expected) != 4432 {
		t.Fatalf("unexpected unique authored values: %d", len(expected))
	}
	return data, expected
}

func TestAnalyzeQueryOriginalDriverList(t *testing.T) {
	data, expected := originalDriverSource(t)
	assertOriginalDriverResult(t, AnalyzeQuery(string(data)), expected)
}

func TestAnalyzeQueryOriginalDriverDefaultBudgetMeasurement(t *testing.T) {
	data, expected := originalDriverSource(t)
	budget := newParseBudget(context.Background(), defaultParseLimits())
	got := analyzeQuery(string(data), budget)
	t.Logf("largest budget: nodes=%d conditions=%d output_bytes=%d work=%d", budget.nodes, budget.conditions, budget.outputBytes, budget.work)
	if budget.nodes != 97699 || budget.conditions != 8871 || budget.outputBytes != 3115654 || budget.work != 1502021 {
		t.Fatalf("unexpected measured budget counters")
	}
	assertOriginalDriverResult(t, got, expected)
}

func assertOriginalDriverResult(t *testing.T, got *SemanticQuery, expected []string) {
	t.Helper()
	if got == nil || len(got.Errors) != 0 || got.ExpressionIncomplete {
		t.Fatalf("original rule rejected: %+v", got)
	}
	if got.Title != "Vulnerable Driver Load" || got.Status != "test" || got.Level != "high" || got.LogSource == nil || got.LogSource.Product != "windows" || got.LogSource.Category != "driver_load" {
		t.Fatalf("metadata lost: %+v", got)
	}
	if got.ConditionExpression == nil || got.ConditionExpression.Operator != "ref" || got.ConditionExpression.Selector != "selection" || len(got.Detections) != 1 || got.Detections[0].Name != "selection" || len(got.Detections[0].Conditions) != 1 || got.Detections[0].ExpressionIncomplete || got.Detections[0].Expression == nil || got.Detections[0].Expression.Kind != ExpressionCondition || got.Detections[0].Expression.Condition == nil || len(got.Conditions) != 1 || got.Expression == nil || got.Expression.Kind != ExpressionCondition || got.Expression.Condition == nil {
		t.Fatal("selector or expression topology lost")
	}
	for name, c := range map[string]Condition{"flat": got.Conditions[0], "expression": *got.Expression.Condition, "detection": got.Detections[0].Conditions[0], "detection expression": *got.Detections[0].Expression.Condition} {
		if c.Field != "Hashes" || c.Operator != "contains" || c.Value != expected[0] || !reflect.DeepEqual(c.Alternatives, expected) {
			t.Errorf("%s lost authored values or condition metadata: field=%s operator=%s alternatives=%d", name, c.Field, c.Operator, len(c.Alternatives))
		}
	}
}

func TestReusedResolutionKeepsSelectionsAndIndependentCopies(t *testing.T) {
	const input = `title: Reuse
status: test
detection:
  selected: {Field|contains: [alpha, beta]}
  unused: {Other: spare}
  condition: selected
`
	b := newParseBudget(context.Background(), defaultParseLimits())
	rules, err := parseSigmaRules(input, b)
	if err != nil {
		t.Fatal(err)
	}
	var outcomes []ruleResolution
	parsed := extractConditionsFromRulesOwned(rules, &outcomes, b)
	semantic := semanticFromExtraction(parsed, b)
	enrichSemanticQueryFromResolutions(semantic, outcomes, b)
	if len(semantic.Errors) != 0 || semantic.Title != "Reuse" || semantic.ConditionExpression.Selector != "selected" || len(semantic.Detections) != 2 || semantic.Detections[0].Name != "selected" || semantic.Detections[1].Name != "unused" || semantic.Detections[1].Conditions[0].Value != "spare" {
		t.Fatalf("selection lost: %+v", semantic)
	}
	flat, tree, detection := &semantic.Conditions[0], semantic.Expression.Condition, &semantic.Detections[0].Conditions[0]
	if !reflect.DeepEqual(flat.Alternatives, []string{"alpha", "beta"}) || !reflect.DeepEqual(tree.Alternatives, flat.Alternatives) || !reflect.DeepEqual(detection.Alternatives, flat.Alternatives) {
		t.Fatal("alternatives lost")
	}
	flat.Alternatives[0] = "flat"
	tree.Alternatives[1] = "tree"
	detection.Alternatives[0] = "detection"
	if flat.Alternatives[1] != "beta" || tree.Alternatives[0] != "alpha" || detection.Alternatives[1] != "beta" || !reflect.DeepEqual(outcomes[0].items["selected"].conditions[0].Alternatives, []string{"alpha", "beta"}) {
		t.Fatal("semantic outputs alias one another or captured resolution")
	}
}

func TestReuseCollectionSelectorIdentity(t *testing.T) {
	const input = `title: first
detection:
  same: {Field: first}
  condition: same
---
title: second
detection:
  same: {Field: second}
  condition: same
`
	r := AnalyzeQuery(input)
	if len(r.Errors) != 0 || r.ExpressionIncomplete || len(r.Detections) != 2 || r.Detections[0].Name != "rule1_same" || r.Detections[1].Name != "rule2_same" || r.Detections[0].Conditions[0].Value != "first" || r.Detections[1].Conditions[0].Value != "second" || r.ConditionExpression == nil || r.ConditionExpression.Operator != "or" || len(r.ConditionExpression.Children) != 2 || r.ConditionExpression.Children[0].Selector != "rule1_same" || r.ConditionExpression.Children[1].Selector != "rule2_same" {
		t.Fatalf("collection scope lost: %+v", r)
	}
}

func TestReusedResolutionChargesDetectionCopies(t *testing.T) {
	const input = "title: Copies\ndetection:\n  selected: {Field: [alpha, beta]}\n  condition: selected\n"
	for _, resource := range []string{"nodes", "output bytes", "sufficient"} {
		t.Run(resource, func(t *testing.T) {
			b := newParseBudget(context.Background(), defaultParseLimits())
			rules, err := parseSigmaRules(input, b)
			if err != nil {
				t.Fatal(err)
			}
			var outcomes []ruleResolution
			parsed := extractConditionsFromRulesOwned(rules, &outcomes, b)
			semantic := semanticFromExtraction(parsed, b)
			if resource == "nodes" {
				b.limits.nodes = b.nodes + 3
			}
			if resource == "output bytes" {
				b.limits.outputBytes = b.outputBytes
			}
			recovered := observeSemanticRecoveryPanic(func() { enrichSemanticQueryFromResolutions(semantic, outcomes, b) })
			if resource == "sufficient" {
				if recovered != nil || len(semantic.Detections) != 1 {
					t.Fatalf("sufficient budget rejected: %v", recovered)
				}
				return
			}
			abort, ok := recovered.(parseAbort)
			if !ok || !strings.Contains(abort.err.Error(), resource) {
				t.Fatalf("missing %s accounting failure: %#v", resource, recovered)
			}
		})
	}
	b := newParseBudget(context.Background(), defaultParseLimits())
	in := []Condition{{Field: "F", Value: "a", Alternatives: []string{"a", "b"}}}
	out := cloneSemanticConditions(in, b)
	if b.nodes != 3 || b.conditions != 1 || !reflect.DeepEqual(out, in) {
		t.Fatalf("copy reservation = nodes %d, conditions %d", b.nodes, b.conditions)
	}
}

func TestReusedResolutionRecoveryIsAtomic(t *testing.T) {
	for _, mode := range []string{"panic", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			sentinel := errors.New("reuse sentinel")
			failures := 0
			entered := false
			result := guardedWithLimits(context.Background(), semanticRecoveryRule, defaultParseLimits(), func(b *parseBudget) *SemanticQuery {
				rules, err := parseSigmaRules(semanticRecoveryRule, b)
				if err != nil {
					t.Fatal(err)
				}
				var outcomes []ruleResolution
				parsed := extractConditionsFromRulesOwned(rules, &outcomes, b)
				semantic := semanticFromExtraction(parsed, b)
				if len(semantic.Errors) != 0 || semantic.Expression == nil {
					t.Fatal("real extraction failed")
				}
				entered = true
				if mode == "panic" {
					b.ctx = &semanticRecoveryContext{Context: b.ctx, value: sentinel}
				} else {
					ctx, cancel := context.WithCancel(b.ctx)
					cancel()
					b.ctx = ctx
				}
				enrichSemanticQueryFromResolutions(semantic, outcomes, b)
				return semantic
			}, func(message string) *SemanticQuery {
				failures++
				return &SemanticQuery{ExpressionIncomplete: true, Errors: []string{message}}
			})
			if !entered || failures != 1 || result.Expression != nil || len(result.Conditions) != 0 || len(result.Errors) != 1 || !result.ExpressionIncomplete {
				t.Fatalf("non-atomic recovery: %+v", result)
			}
			want := "context canceled"
			if mode == "panic" {
				want = "panic during parsing: reuse sentinel"
			}
			if result.Errors[0] != want {
				t.Fatalf("recovery error: %v", result.Errors)
			}
		})
	}
}

func TestOriginalDriverSharedBudgetMeasurement(t *testing.T) {
	data, err := os.ReadFile("testdata/corpus/windows/driver_load/driver_load_win_vuln_drivers.yml")
	if err != nil {
		t.Fatal(err)
	}
	var nodes, output, conditions, work int
	result := guardedWithLimits(context.Background(), string(data), defaultParseLimits(), func(b *parseBudget) *SemanticQuery {
		r := analyzeQuery(string(data), b)
		nodes, output, conditions, work = b.nodes, b.outputBytes, b.conditions, b.work
		return r
	}, func(message string) *SemanticQuery {
		return &SemanticQuery{ExpressionIncomplete: true, Errors: []string{message}}
	})
	if len(result.Errors) != 0 || result.ExpressionIncomplete || result.Expression == nil || len(result.Detections) != 1 {
		t.Fatalf("original rule rejected: %+v", result)
	}
	t.Logf("shared budget: nodes=%d output_bytes=%d conditions=%d work=%d", nodes, output, conditions, work)
}

func TestReuseCollectionGlobalRepeatAndReset(t *testing.T) {
	const input = `action: global
title: shared
detection:
  sel: {A: first}
  condition: sel
---
logsource: {product: windows}
---
action: repeat
detection:
  sel: {B: second}
---
action: reset
---
title: standalone
detection:
  sel: {C: third}
  condition: sel
`
	r := AnalyzeQuery(input)
	if len(r.Errors) != 0 || r.ExpressionIncomplete || len(r.Detections) != 3 || r.ConditionExpression == nil || len(r.ConditionExpression.Children) != 3 {
		t.Fatalf("collection result: %+v", r)
	}
	for i, want := range []struct {
		name   string
		fields []string
	}{{"rule1_sel", []string{"A"}}, {"rule2_sel", []string{"A", "B"}}, {"rule3_sel", []string{"C"}}} {
		d := r.Detections[i]
		if d.Name != want.name || r.ConditionExpression.Children[i].Selector != want.name || len(d.Conditions) != len(want.fields) {
			t.Fatalf("rule %d selection: %+v", i, d)
		}
		for j, field := range want.fields {
			if d.Conditions[j].Field != field {
				t.Fatalf("rule %d field %d: %+v", i, j, d.Conditions[j])
			}
		}
	}
}

func TestReuseConditionMetadataAndDamagedResolution(t *testing.T) {
	for _, tc := range []struct {
		input       string
		multiple    bool
		aggregation string
		wantErr     bool
	}{
		{"title: list\ndetection:\n  sel: {A: x}\n  condition: [sel, 'not sel']\n", true, "", false},
		{"title: aggregation\ndetection:\n  sel: {A: x}\n  condition: 'sel | count() > 2'\n", false, "count() > 2", false},
		{"title: damaged\ndetection:\n  sel: {A: x}\n  condition: '('", false, "", true},
	} {
		r := AnalyzeQuery(tc.input)
		if (len(r.Errors) > 0) != tc.wantErr || r.MultipleConditionStrings != tc.multiple || len(r.Detections) != 1 || r.Detections[0].Name != "sel" || r.Detections[0].Conditions[0].Value != "x" {
			t.Fatalf("lost outcome: %+v", r)
		}
		if tc.aggregation != "" && (len(r.Aggregations) != 1 || r.Aggregations[0] != tc.aggregation) {
			t.Fatalf("aggregation: %v", r.Aggregations)
		}
	}
}
