package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestFieldedAllStarRetainsWildcardIdentity(t *testing.T) {
	rule := "title: Test\nlogsource: {category: process_creation}\ndetection:\n  sel: {Field: '*'}\n  condition: sel\n"
	p, s := ExtractConditions(rule), AnalyzeQuery(rule)
	if len(p.Errors) != 0 || len(s.Errors) != 0 {
		t.Fatalf("errors: %v / %v", p.Errors, s.Errors)
	}
	for name, conditions := range map[string][]Condition{"parse": p.Conditions, "semantic": s.Conditions} {
		if len(conditions) != 1 {
			t.Fatalf("%s: %v", name, conditions)
		}
		c := conditions[0]
		if c.Operator != "exists" || c.Value != "true" {
			t.Fatalf("%s legacy projection: %+v", name, c)
		}
		if c.WildcardValue == nil || !reflect.DeepEqual(c.WildcardValue.Tokens, []WildcardToken{{Kind: "star"}}) {
			t.Fatalf("%s lost authoritative wildcard: %+v", name, c)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		var decoded Condition
		if err := json.Unmarshal(raw, &decoded); err != nil || !reflect.DeepEqual(c.WildcardValue, decoded.WildcardValue) {
			t.Fatalf("%s JSON: %s (%v)", name, raw, err)
		}
	}
}

func TestFieldedAllStarVariantsAndControls(t *testing.T) {
	for _, tc := range []struct {
		entry  string
		stars  int
		tokens bool
	}{
		{"Field: '*'", 1, true},
		{"Field: '**'", 2, true},
		{"Field|contains: ''", 1, true},
		{"Field|startswith: ''", 1, true},
		{"Field|endswith: ''", 1, true},
		{"Field|base64offset|contains: ''", 1, true},
		{"Field|cased: '*'", 1, true},
		{"Field|expand: '*'", 1, true},
		{"Field|exists: true", 0, false},
		{"Field|exists: false", 0, false},
		{"Field: null", 0, false},
		{"Field: ''", 0, false},
		{"Field|utf16le|contains: ''", 0, false},
	} {
		t.Run(tc.entry, func(t *testing.T) {
			rule := "title: Test\nlogsource: {category: process_creation}\ndetection:\n  sel: {" + tc.entry + "}\n  condition: sel\n"
			p, s, f := ExtractConditions(rule), AnalyzeQuery(rule), ExtractFile(rule)
			if len(p.Errors)+len(s.Errors)+len(f.Errors) != 0 {
				t.Fatalf("errors %v / %v / %v", p.Errors, s.Errors, f.Errors)
			}
			for name, expr := range map[string]*Expression{"parse": p.Expression, "semantic": truthSemanticExpression(s.Expression), "file": f.DetectionRules()[0].Expression} {
				leaves := expressionLeaves(expr)
				if len(leaves) == 0 {
					t.Fatalf("%s has no leaves", name)
				}
				for _, c := range leaves {
					if (c.WildcardValue != nil) != tc.tokens {
						t.Fatalf("%s: unexpected metadata %+v", name, c)
					}
					if tc.tokens {
						if c.Operator != "exists" || c.Value != "true" || c.BinaryValue != nil || len(c.WildcardValue.Tokens) != tc.stars {
							t.Fatalf("%s: bad wildcard %+v", name, c)
						}
						for _, tok := range c.WildcardValue.Tokens {
							if tok.Kind != "star" || tok.Value != "" {
								t.Fatalf("%s: token %+v", name, tok)
							}
						}
					}
				}
			}
		})
	}
	escaped := ExtractConditions("title: Test\nlogsource: {category: process_creation}\ndetection:\n  sel: {Field: '\\*'}\n  condition: sel\n")
	if len(escaped.Errors) > 0 || len(escaped.Conditions) != 1 || !reflect.DeepEqual(escaped.Conditions[0].WildcardValue.Tokens, []WildcardToken{{Kind: "literal", Value: "*"}}) {
		t.Fatalf("escaped literal: %+v", escaped)
	}
}

func TestFieldedAllStarGroupingAndDedup(t *testing.T) {
	for _, op := range []string{"and", "or"} {
		rule := "title: Test\nlogsource: {category: process_creation}\ndetection:\n  a: {Field: '*'}\n  b: {Field|exists: true}\n  condition: a " + op + " b\n"
		p, s := ExtractConditions(rule), AnalyzeQuery(rule)
		if len(p.Errors)+len(s.Errors) != 0 {
			t.Fatalf("%s: %v / %v", op, p.Errors, s.Errors)
		}
		for name, expr := range map[string]*Expression{"parse": p.Expression, "semantic": truthSemanticExpression(s.Expression)} {
			want := ExpressionAnd
			if op == "or" {
				want = ExpressionOr
			}
			leaves := expressionLeaves(expr)
			if expr == nil || expr.Kind != want || len(leaves) != 2 || leaves[0].WildcardValue == nil || leaves[1].WildcardValue != nil {
				t.Fatalf("%s %s tree: %+v", op, name, expr)
			}
		}
		for name, conditions := range map[string][]Condition{"parse": p.Conditions, "semantic": s.Conditions} {
			if len(conditions) != 2 || conditions[0].WildcardValue == nil || conditions[1].WildcardValue != nil {
				t.Fatalf("%s %s dedup: %+v", op, name, conditions)
			}
		}
	}
	for _, tc := range []struct {
		entry, condition string
		kind             ExpressionKind
	}{
		{"Field: '*'", "not sel", ExpressionNot},
		{"Field|neq: '*'", "sel", ExpressionNot},
		{"Field: ['*', abc]", "sel", ExpressionOr},
		{"Field|all: ['*', abc]", "sel", ExpressionAnd},
	} {
		rule := "title: Test\nlogsource: {category: process_creation}\ndetection:\n  sel: {" + tc.entry + "}\n  condition: " + tc.condition + "\n"
		p, s := ExtractConditions(rule), AnalyzeQuery(rule)
		if len(p.Errors)+len(s.Errors) != 0 {
			t.Fatalf("%s: %v / %v", tc.entry, p.Errors, s.Errors)
		}
		for name, expr := range map[string]*Expression{"parse": p.Expression, "semantic": truthSemanticExpression(s.Expression)} {
			leaves := expressionLeaves(expr)
			if expr == nil || expr.Kind != tc.kind || len(leaves) == 0 || leaves[0].WildcardValue == nil {
				t.Fatalf("%s %s tree: %+v", tc.entry, name, expr)
			}
		}
	}
}

func TestFieldedAllStarExpansionAndCopies(t *testing.T) {
	rule := "title: Test\nlogsource: {category: process_creation}\ndetection:\n  sel: {Field|expand: '*'}\n  condition: sel\n"
	p, s := ExtractConditions(rule), AnalyzeQuery(rule)
	if len(p.Errors)+len(s.Errors) != 0 || len(p.Conditions) != 1 || !p.Conditions[0].RequiresExpansion || !s.Conditions[0].RequiresExpansion {
		t.Fatalf("expansion lost: %+v / %+v", p, s)
	}
	p.Conditions[0].WildcardValue.Tokens[0].Kind = "mutated"
	if expressionLeaves(p.Expression)[0].WildcardValue.Tokens[0].Kind != "star" {
		t.Fatal("flat and expression tokens alias")
	}
	s.Conditions[0].WildcardValue.Tokens[0].Kind = "mutated"
	if s.Detections[0].Conditions[0].WildcardValue.Tokens[0].Kind != "star" || expressionLeaves(truthSemanticExpression(s.Expression))[0].WildcardValue.Tokens[0].Kind != "star" {
		t.Fatal("semantic token projections alias")
	}
}

func TestFieldedAllStarResourceLimitsAndCancellation(t *testing.T) {
	const rule = "title: Test\nlogsource: {category: process_creation}\ndetection:\n  sel: {Field: '**'}\n  condition: sel\n"
	for _, semantic := range []bool{false, true} {
		var used parseBudget
		type result struct {
			conditions []Condition
			expression bool
			detections bool
			errors     []string
		}
		run := func(limits parseLimits) result {
			return guardedWithLimits(context.Background(), rule, limits, func(b *parseBudget) result {
				var out result
				if semantic {
					r := analyzeQuery(rule, b)
					out = result{r.Conditions, r.Expression != nil, len(r.Detections) > 0, r.Errors}
				} else {
					r := extractConditionsInternal(rule, b)
					out = result{r.Conditions, r.Expression != nil, false, r.Errors}
				}
				used = *b
				return out
			}, func(message string) result { return result{errors: []string{message}} })
		}
		baseline := run(defaultParseLimits())
		if len(baseline.errors) != 0 || len(baseline.conditions) != 1 || baseline.conditions[0].WildcardValue == nil {
			t.Fatalf("baseline %+v", baseline)
		}
		for _, tc := range []struct {
			name  string
			value int
			set   func(*parseLimits, int)
		}{
			{"nodes", used.nodes, func(l *parseLimits, n int) { l.nodes = n }},
			{"output bytes", used.outputBytes, func(l *parseLimits, n int) { l.outputBytes = n }},
			{"work", used.work, func(l *parseLimits, n int) { l.work = n }},
		} {
			if tc.value <= 1 {
				t.Fatalf("%s missing budget charge", tc.name)
			}
			limits := defaultParseLimits()
			tc.set(&limits, tc.value-1)
			got := run(limits)
			if !strings.Contains(strings.Join(got.errors, " "), tc.name) || len(got.conditions) != 0 || got.expression || got.detections {
				t.Fatalf("semantic=%t %s budget: %+v", semantic, tc.name, got)
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p, s := ExtractConditionsContext(ctx, rule), AnalyzeQueryContext(ctx, rule)
	if len(p.Errors) == 0 || len(s.Errors) == 0 || p.Expression != nil || s.Expression != nil || len(p.Conditions)+len(s.Conditions)+len(s.Detections) != 0 {
		t.Fatalf("cancellation returned partial results: %+v / %+v", p, s)
	}
}
