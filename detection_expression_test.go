package sigma

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The source pattern follows Bitbucket global permissions: a category and
// several action alternatives; the unused selection remains independently usable.
func TestDetectionExpressionPublicJSON(t *testing.T) {
	const input = `title: Permissions
detection:
  selected:
    category: Permissions
    action: [remove, "grant*"]
  unused: {other: spare}
  condition: selected
`
	data, err := json.Marshal(AnalyzeQuery(input))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Detections []struct {
			Name       string          `json:"name"`
			Expression json.RawMessage `json:"expression"`
			Risk       bool            `json:"conditions_may_lose_grouping"`
		} `json:"detections"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Detections) != 2 || got.Detections[0].Name != "selected" || len(got.Detections[0].Expression) == 0 || !got.Detections[0].Risk || got.Detections[1].Name != "unused" || len(got.Detections[1].Expression) == 0 {
		t.Fatalf("missing selection expression or grouping risk: %s", data)
	}
}

func TestAuditdSelectionExpressionAndFlatRisk(t *testing.T) {
	const source = `title: auditd
detection:
  selection:
    type: PATH
    name: [/etc/audit/*, /etc/libaudit.conf]
  unused: {other: spare}
  condition: selection
`
	q := AnalyzeQuery(source)
	if len(q.Errors) != 0 || len(q.Detections) != 2 {
		t.Fatalf("unexpected result: %+v", q)
	}
	d := q.Detections[0]
	if d.Name != "selection" || d.ExpressionIncomplete || !d.ConditionsMayLoseGrouping {
		t.Fatalf("detection state: %+v", d)
	}
	e := d.Expression
	if e == nil || e.Kind != ExpressionAnd || len(e.Children) != 2 || e.Children[0].Condition == nil || e.Children[0].Condition.Field != "type" || e.Children[0].Condition.Value != "PATH" || e.Children[0].Condition.Operator != "=" {
		t.Fatalf("unexpected AND: %+v", e)
	}
	o := e.Children[1]
	if o.Kind != ExpressionOr || len(o.Children) != 2 || o.Children[0].Condition == nil || o.Children[1].Condition == nil || o.Children[0].Condition.Field != "name" || o.Children[0].Condition.Operator != "startswith" || o.Children[0].Condition.Value != "/etc/audit/" || o.Children[1].Condition.Field != "name" || o.Children[1].Condition.Operator != "=" || o.Children[1].Condition.Value != "/etc/libaudit.conf" {
		t.Fatalf("unexpected OR: %+v", o)
	}
	for bits := 0; bits < 8; bits++ {
		a, b, c := bits&1 != 0, bits&2 != 0, bits&4 != 0
		if evalDetectionBool(e, a, b, c) != (a && (b || c)) {
			t.Fatalf("truth table %d", bits)
		}
	}
	if len(d.Conditions) != 3 || d.Conditions[1].LogicalOp != "AND" || d.Conditions[2].LogicalOp != "OR" {
		t.Fatalf("unexpected flat: %+v", d.Conditions)
	}
	found := false
	for _, w := range q.Warnings {
		if strings.Contains(w, `detection "selection" flat conditions may lose grouping`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing named warning: %v", q.Warnings)
	}
	if q.Detections[1].Expression == nil || q.Detections[1].Expression.Condition.Value != "spare" {
		t.Fatal("unused selection missing")
	}
}

func evalDetectionBool(e *SemanticExpression, a, b, c bool) bool {
	switch e.Kind {
	case ExpressionAnd:
		return evalDetectionBool(e.Children[0], a, b, c) && evalDetectionBool(e.Children[1], a, b, c)
	case ExpressionOr:
		return evalDetectionBool(e.Children[0], a, b, c) || evalDetectionBool(e.Children[1], a, b, c)
	case ExpressionCondition:
		if e.Condition.Field == "type" {
			return a
		}
		if e.Condition.Operator == "startswith" {
			return b
		}
		return c
	}
	return false
}

func TestDetectionCompactAlternativesNoRisk(t *testing.T) {
	const input = `title: Permissions
detection:
  selection:
    category: Permissions
    action: [remove, granted]
  condition: selection
`
	q := AnalyzeQuery(input)
	if len(q.Errors) != 0 || len(q.Detections) != 1 || q.Detections[0].ConditionsMayLoseGrouping {
		t.Fatalf("compact alternatives incorrectly marked: %+v", q)
	}
}

func TestDetectionExpressionIndependentAndBorrowed(t *testing.T) {
	const input = `title: Ownership
detection:
  selection: {Field: [alpha, beta]}
  condition: selection
`
	q := AnalyzeQuery(input)
	if len(q.Errors) != 0 || len(q.Detections) != 1 {
		t.Fatalf("%+v", q)
	}
	conditions := []*Condition{&q.Conditions[0], q.Expression.Condition, &q.Detections[0].Conditions[0], q.Detections[0].Expression.Condition}
	expected := []string{"alpha", "alpha", "alpha", "alpha"}
	for i, c := range conditions {
		c.Alternatives[0] = fmt.Sprintf("view-%d", i)
		expected[i] = fmt.Sprintf("view-%d", i)
		for j, other := range conditions {
			if other.Alternatives[0] != expected[j] || other.Alternatives[1] != "beta" {
				t.Fatalf("mutation of view %d changed view %d: %v", i, j, other.Alternatives)
			}
		}
	}
	original := &ParseResult{Expression: &Expression{Kind: ExpressionCondition, Condition: &Condition{Alternatives: []string{"x", "y"}}}}
	borrowed := semanticFromExtraction(original)
	borrowed.Expression.Condition.Alternatives[0] = "changed"
	if original.Expression.Condition.Alternatives[0] != "x" {
		t.Fatal("borrowing conversion modified input")
	}
}

func TestDetectionCollectionAndIncomplete(t *testing.T) {
	const input = `title: first
detection:
  selected: {Field: first}
  broken: {Other|unknown: value}
  condition: selected
---
title: second
detection:
  selected: {Field: second}
  condition: selected
`
	q := AnalyzeQuery(input)
	if len(q.Detections) != 3 || q.Detections[0].Name != "rule1_broken" || !q.Detections[0].ExpressionIncomplete || q.Detections[1].Name != "rule1_selected" || q.Detections[2].Name != "rule2_selected" || q.Detections[2].Expression.Condition.Value != "second" {
		t.Fatalf("bad collection/incomplete state: %+v", q.Detections)
	}
}

func TestAuditdOriginalSourceSelection(t *testing.T) {
	data, err := os.ReadFile("testdata/corpus/linux/auditd/path/lnx_auditd_auditing_config_change.yml")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != "bf5b786ce92b0da8cbec3f0e74c7cbd19648f3cf9d6eb56309cc672f7b9eea7d" {
		t.Fatal("source bytes changed")
	}
	q := AnalyzeQuery(string(data))
	if len(q.Errors) != 0 || len(q.Detections) != 1 {
		t.Fatalf("source rejected: %+v", q)
	}
	d := q.Detections[0]
	if !d.ConditionsMayLoseGrouping || d.Expression == nil || d.Expression.Kind != ExpressionAnd || len(d.Expression.Children) != 2 || d.Expression.Children[0].Condition.Field != "type" || d.Expression.Children[0].Condition.Value != "PATH" || d.Expression.Children[1].Kind != ExpressionOr {
		t.Fatalf("source predicate lost: %+v", d)
	}
	or := d.Expression.Children[1]
	if len(or.Children) != 2 {
		t.Fatalf("source alternatives: %+v", or)
	}
	starts, equal := or.Children[0].Condition, or.Children[1].Condition
	if starts == nil || equal == nil || starts.Field != "name" || starts.Operator != "startswith" || !reflect.DeepEqual(starts.Alternatives, []string{"/etc/audit/", "/etc/audisp/"}) || equal.Field != "name" || equal.Operator != "=" || equal.Value != "/etc/libaudit.conf" {
		t.Fatalf("typed source leaves: %+v %+v", starts, equal)
	}
}

func TestDetectionExpressionCopyBudgetAndAtomicCancellation(t *testing.T) {
	c := Condition{Field: "F", Value: "alpha", Alternatives: []string{"alpha", "beta"}}
	items := map[string]*detectionItem{"selection": {name: "selection", expr: &Expression{Kind: ExpressionCondition, Condition: &c}, conditions: []Condition{c}}}
	baseline := newParseBudget(context.Background(), defaultParseLimits())
	baseline.node(2)
	cloneSemanticConditions([]Condition{c}, baseline)
	for _, resource := range []string{"nodes", "conditions", "output bytes"} {
		t.Run(resource, func(t *testing.T) {
			b := newParseBudget(context.Background(), defaultParseLimits())
			switch resource {
			case "nodes":
				b.limits.nodes = baseline.nodes + 1
			case "conditions":
				b.limits.conditions = baseline.conditions
			case "output bytes":
				b.limits.outputBytes = baseline.outputBytes
			}
			recovered := observeSemanticRecoveryPanic(func() { semanticDetectionsFromItems(items, b) })
			abort, ok := recovered.(parseAbort)
			if !ok || !strings.Contains(abort.err.Error(), resource) {
				t.Fatalf("actual expression copy did not hit %s limit: %#v", resource, recovered)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := guardedWithLimits(ctx, "", defaultParseLimits(), func(b *parseBudget) *SemanticQuery {
		private := &Expression{Kind: ExpressionCondition, Condition: &Condition{Field: "F", Value: "v"}}
		moved := semanticExpressionConsume(private, b)
		if private.Condition != nil || moved.Condition == nil {
			t.Fatal("ownership not transferred")
		}
		cancel()
		semanticDetectionsFromItems(items, b)
		return &SemanticQuery{Expression: moved}
	}, func(message string) *SemanticQuery {
		return &SemanticQuery{ExpressionIncomplete: true, Errors: []string{message}}
	})
	if !result.ExpressionIncomplete || result.Expression != nil || len(result.Errors) != 1 {
		t.Fatalf("cancellation returned partial result: %+v", result)
	}
}

func TestDetectionNestedOperandIndependence(t *testing.T) {
	for _, tc := range []struct{ name, field, value string }{
		{"wildcard", "F", "'a*b'"}, {"binary", "F|wide", "'a*b'"}, {"expansion", "F|contains|expand", "'%name%?'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := fmt.Sprintf("title: t\ndetection:\n  sel: {%s: %s}\n  condition: sel\n", tc.field, tc.value)
			q := AnalyzeQuery(input)
			if len(q.Errors) != 0 || len(q.Detections) != 1 {
				t.Fatalf("parse: %+v", q)
			}
			conditions := []*Condition{&q.Conditions[0], q.Expression.Condition, &q.Detections[0].Conditions[0], q.Detections[0].Expression.Condition}
			for i, c := range conditions {
				snapshots := make([]string, len(conditions))
				for j, other := range conditions {
					data, err := json.Marshal(other)
					if err != nil {
						t.Fatal(err)
					}
					snapshots[j] = string(data)
				}
				sentinel := fmt.Sprintf("view-%d", i)
				switch tc.name {
				case "wildcard":
					if c.WildcardValue == nil || len(c.WildcardValue.Tokens) == 0 {
						t.Fatal("missing wildcard")
					}
					c.WildcardValue.Tokens[0].Kind = sentinel
					if c.WildcardValue.Tokens[0].Kind != sentinel {
						t.Fatal("wildcard mutation failed")
					}
				case "binary":
					if c.BinaryValue == nil || len(c.BinaryValue.Tokens) == 0 {
						t.Fatal("missing binary tokens")
					}
					c.BinaryValue.Tokens[0].Kind = sentinel
					if c.BinaryValue.Tokens[0].Kind != sentinel {
						t.Fatal("binary mutation failed")
					}
				case "expansion":
					if c.Expansion == nil || len(c.Expansion.Modifiers) == 0 {
						t.Fatal("missing expansion")
					}
					c.Expansion.Modifiers[0] = sentinel
					if c.Expansion.Modifiers[0] != sentinel {
						t.Fatal("expansion mutation failed")
					}
				}
				for j, other := range conditions {
					if j == i {
						continue
					}
					data, err := json.Marshal(other)
					if err != nil {
						t.Fatal(err)
					}
					if string(data) != snapshots[j] {
						t.Fatalf("mutation of view %d changed view %d", i, j)
					}
				}
			}
		})
	}
}

func TestBitbucketOriginalCompactSelection(t *testing.T) {
	data, err := os.ReadFile("testdata/corpus/application/bitbucket/audit/bitbucket_audit_global_permissions_change_detected.yml")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != "4922ef9900eade517afe3db86ed258b7916049e6b0e2c20285bc1cacb667722b" {
		t.Fatal("source bytes changed")
	}
	q := AnalyzeQuery(string(data))
	if len(q.Errors) != 0 || len(q.Detections) != 1 || q.Detections[0].ConditionsMayLoseGrouping {
		t.Fatalf("compact original incorrectly flagged: %+v", q)
	}
	for _, w := range q.Warnings {
		if strings.Contains(w, "grouping") {
			t.Fatalf("unexpected grouping warning: %s", w)
		}
	}
}

func TestDetectionOwnershipFaultIsAtomic(t *testing.T) {
	result := guardedWithLimits(context.Background(), "", defaultParseLimits(), func(b *parseBudget) *SemanticQuery {
		private := &Expression{Kind: ExpressionCondition, Condition: &Condition{Field: "F", Value: "v"}}
		moved := semanticExpressionConsume(private, b)
		if private.Condition != nil || moved.Condition == nil {
			t.Fatal("ownership not transferred")
		}
		panic("injected fault after transfer")
	}, func(message string) *SemanticQuery {
		return &SemanticQuery{ExpressionIncomplete: true, Errors: []string{message}}
	})
	if !result.ExpressionIncomplete || result.Expression != nil || len(result.Errors) != 1 {
		t.Fatalf("fault returned partial result: %+v", result)
	}
}
