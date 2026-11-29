package sigma

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// The specification distinguishes lowercase `them` from identifier patterns:
// https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/specification/sigma-rules-specification.md#L594-L625
// Pinned pySigma confirms exact authored case, wildcard matching and private names:
// https://github.com/SigmaHQ/pySigma/blob/2b8f7ede906e3037c98c8b2e4b850c5a98d900a3/sigma/conditions.py#L252-L272
const selectorCaseDetections = "  Them: {A|exists: true}\n  THEM: {B|exists: true}\n  tHeM: {C|exists: true}\n  them: {D|exists: true}\n  Them_suffix: {E|exists: true}\n  _hidden: {H|exists: true}\n"

func selectorCaseRule(condition string) string {
	return "title: Selector casing\nlogsource: {category: test}\ndetection:\n" + selectorCaseDetections + "  condition: " + condition + "\n"
}

func selectorCaseResults(t *testing.T, rule string) map[string]*Expression {
	t.Helper()
	ctx := context.Background()
	out := map[string]*Expression{}
	for name, r := range map[string]*ParseResult{"extract": ExtractConditions(rule), "extract-context": ExtractConditionsContext(ctx, rule)} {
		if len(r.Errors) != 0 {
			t.Fatalf("%s errors: %v", name, r.Errors)
		}
		out[name] = r.Expression
	}
	for name, r := range map[string]*SemanticQuery{"analyze": AnalyzeQuery(rule), "analyze-context": AnalyzeQueryContext(ctx, rule)} {
		if len(r.Errors) != 0 {
			t.Fatalf("%s errors: %v", name, r.Errors)
		}
		out[name] = truthSemanticExpression(r.Expression)
	}
	for name, f := range map[string]*File{"file": ExtractFile(rule), "file-context": ExtractFileContext(ctx, rule)} {
		if len(f.Errors) != 0 || len(f.Rules) != 1 {
			t.Fatalf("%s errors=%v rules=%d", name, f.Errors, len(f.Rules))
		}
		out[name] = f.Rules[0].Expression
	}
	return out
}

// Existence truth is independent of parser grouping: a bit represents presence
// of one event field. All 64 presence assignments are tested through six APIs.
func selectorPresenceTruth(t *testing.T, e *Expression, bits int) bool {
	t.Helper()
	if e == nil {
		t.Fatal("missing expression")
		return false
	}
	switch e.Kind {
	case ExpressionCondition:
		c := e.Condition
		if c == nil || c.Operator != "exists" || c.NullTest || len(c.Alternatives) != 0 {
			t.Fatalf("unexpected existence operand: %+v", c)
		}
		index := strings.Index("ABCDEH", c.Field)
		if len(c.Field) != 1 || index < 0 {
			t.Fatalf("unknown field: %q", c.Field)
		}
		value := (bits&(1<<index) != 0) == (c.Value == "true")
		if c.Negated {
			value = !value
		}
		return value
	case ExpressionNot:
		if len(e.Children) != 1 {
			t.Fatal("invalid NOT arity")
		}
		return !selectorPresenceTruth(t, e.Children[0], bits)
	case ExpressionAnd, ExpressionOr:
		value := e.Kind == ExpressionAnd
		for _, child := range e.Children {
			v := selectorPresenceTruth(t, child, bits)
			if e.Kind == ExpressionAnd {
				value = value && v
			} else {
				value = value || v
			}
		}
		return value
	default:
		t.Fatalf("unexpected node: %s", e.Kind)
		return false
	}
}

func TestSelectorPatternAuthoredCaseTruth(t *testing.T) {
	for _, tc := range []struct {
		condition string
		want      func(int) bool
	}{
		{"1 of Them", func(b int) bool { return b&1 != 0 }},
		{"all of Them", func(b int) bool { return b&1 != 0 }},
		{"not 1 of Them", func(b int) bool { return b&1 == 0 }},
		{"not all of Them", func(b int) bool { return b&1 == 0 }},
		{"1 of THEM", func(b int) bool { return b&2 != 0 }},
		{"all of tHeM", func(b int) bool { return b&4 != 0 }},
		{"1 of Them*", func(b int) bool { return b&17 != 0 }},
		{"all of Them*", func(b int) bool { return b&17 == 17 }},
		{"not all of Them*", func(b int) bool { return b&17 != 17 }},
		{"1 of THEM*", func(b int) bool { return b&2 != 0 }},
		{"1 of them", func(b int) bool { return b&31 != 0 }},
		{"all of them", func(b int) bool { return b&31 == 31 }},
		// Preserve existing operator-keyword compatibility independently of pattern case.
		{"ALL OF them", func(b int) bool { return b&31 == 31 }},
		{"NOT 1 OF Them", func(b int) bool { return b&1 == 0 }},
		{"not 1 of them", func(b int) bool { return b&31 == 0 }},
		{"not all of them", func(b int) bool { return b&31 != 31 }},
		{"1 of _*", func(b int) bool { return b&32 != 0 }},
		{"1 of Them and not all of THEM", func(b int) bool { return b&1 != 0 && b&2 == 0 }},
		{"(1 of Them or 1 of THEM) and not 1 of tHeM", func(b int) bool { return b&3 != 0 && b&4 == 0 }},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			for api, expression := range selectorCaseResults(t, selectorCaseRule(tc.condition)) {
				for bits := 0; bits < 64; bits++ {
					if got := selectorPresenceTruth(t, expression, bits); got != tc.want(bits) {
						t.Fatalf("%s presence=%06b got=%v want=%v", api, bits, got, tc.want(bits))
					}
				}
			}
		})
	}
}

func TestSelectorPatternCaseMetadata(t *testing.T) {
	for _, pattern := range []string{"Them", "THEM", "tHeM", "Them*", "them"} {
		r := AnalyzeQuery(selectorCaseRule("1 of " + pattern))
		if len(r.Errors) != 0 || r.ConditionExpression == nil || r.ConditionExpression.Pattern != pattern {
			t.Fatalf("authored pattern %q lost: errors=%v expression=%+v", pattern, r.Errors, r.ConditionExpression)
		}
	}
}

func TestSelectorPatternAbsentCaseIsNotThem(t *testing.T) {
	rule := "title: Missing literal pattern\nlogsource: {category: test}\ndetection:\n  other: {A|exists: true}\n  condition: 1 of Them\n"
	for name, r := range map[string]*ParseResult{"extract": ExtractConditions(rule), "context": ExtractConditionsContext(context.Background(), rule)} {
		if !strings.Contains(strings.Join(r.Errors, " "), `"Them" matches no search identifier`) || r.Expression != nil {
			t.Errorf("%s certified absent exact selector: %+v", name, r)
		}
	}
	for name, r := range map[string]*SemanticQuery{"analyze": AnalyzeQuery(rule), "context": AnalyzeQueryContext(context.Background(), rule)} {
		if len(r.Errors) == 0 || r.Expression != nil {
			t.Errorf("%s certified absent pattern: %+v", name, r)
		}
	}
	for name, r := range map[string]*File{"file": ExtractFile(rule), "context": ExtractFileContext(context.Background(), rule)} {
		if len(r.Errors) == 0 {
			t.Errorf("%s certified absent pattern: %+v", name, r)
		}
	}
}

func TestSelectorPatternCaseCancellationAndBudgets(t *testing.T) {
	rule := selectorCaseRule("not (1 of Them or all of them)")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p, m, f := ExtractConditionsContext(ctx, rule), AnalyzeQueryContext(ctx, rule), ExtractFileContext(ctx, rule)
	if len(p.Errors) == 0 || p.Expression != nil || len(m.Errors) == 0 || m.Expression != nil || len(f.Errors) == 0 || len(f.Rules) != 0 {
		t.Fatal("cancellation published semantics")
	}
	for _, resource := range []string{"work", "conditions", "nodes"} {
		limits := defaultParseLimits()
		switch resource {
		case "work":
			limits.work = 1
		case "conditions":
			limits.conditions = 1
		case "nodes":
			limits.nodes = 1
		}
		r := extractWithTestLimits(rule, limits)
		if !strings.Contains(strings.Join(r.Errors, " "), resource) || r.Expression != nil || len(r.Conditions) != 0 {
			t.Fatalf("%s published partial semantics: %+v", resource, r)
		}
	}
	// Bounded syntax lookahead must not scan or normalize away authored casing.
	for _, pattern := range []string{"Them", "THEM", "tHeM"} {
		b := newParseBudget(context.Background(), defaultParseLimits())
		node, _, errs := parseConditionExpr(fmt.Sprintf("1 of %s", pattern), b)
		q, ok := node.(condNodeQuantifier)
		if len(errs) != 0 || !ok || q.pattern != pattern {
			t.Fatalf("pattern changed: %q %#v %v", pattern, node, errs)
		}
	}
}

func TestSelectorPatternFalseExistence(t *testing.T) {
	rule := strings.Replace(selectorCaseRule("not 1 of Them"), "A|exists: true", "A|exists: false", 1)
	for api, expression := range selectorCaseResults(t, rule) {
		for bits := 0; bits < 64; bits++ {
			if got := selectorPresenceTruth(t, expression, bits); got != (bits&1 != 0) {
				t.Fatalf("%s presence=%06b negated missing-field selector got=%v", api, bits, got)
			}
		}
	}
}

func TestSelectorPatternNamedThresholdExtension(t *testing.T) {
	rule := "title: Named threshold\nlogsource: {category: test}\ndetection:\n  Them: {Command|contains: [alpha, beta]}\n  other: {B|exists: true}\n  condition: 2 of Them\n"
	for api, expression := range selectorCaseResults(t, rule) {
		if expression == nil || expression.Kind != ExpressionThreshold || expression.Threshold != 2 || len(expression.Children) != 2 {
			t.Fatalf("%s lost named threshold extension: %+v", api, expression)
		}
		for _, child := range expression.Children {
			if child.Condition == nil || child.Condition.Field != "Command" {
				t.Fatalf("%s expanded uppercase name across selectors: %+v", api, child)
			}
		}
	}
}
