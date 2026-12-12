package sigma

import (
	"fmt"
	"strings"
	"testing"
)

// This oracle implements only ordinary scalar equality and contains predicates
// on present, non-null strings. Its expected functions are authored independently
// of the parser, and all 64 assignments are checked after each query is parsed.
// Sigma 2.1.0 specifies 1/all quantifiers, OR < AND < NOT precedence, map AND,
// list OR and condition-list OR:
// https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html
// The all and neq modifier semantics are specified in:
// https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html
// Numeric N-of extensions are deliberately outside this specification oracle;
// TestSigmaThresholdExtensionTruthTables checks those separately.
type truthAssignment struct{ a, b, c, d, e, f bool }

func TestSigmaBooleanTruthTables(t *testing.T) {
	type expectation func(truthAssignment) bool
	cases := []struct {
		name, condition string
		want            expectation
	}{
		{"and binds before or", "sel_a or sel_b and sel_c", func(v truthAssignment) bool { return v.a || v.b && v.c }},
		{"and before trailing or", "sel_a and sel_b or sel_c", func(v truthAssignment) bool { return v.a && v.b || v.c }},
		{"not binds before and", "not sel_a and sel_b or sel_c", func(v truthAssignment) bool { return !v.a && v.b || v.c }},
		{"parentheses override precedence", "(sel_a or sel_b) and sel_c", func(v truthAssignment) bool { return (v.a || v.b) && v.c }},
		{"negated conjunction", "not (sel_a and sel_b)", func(v truthAssignment) bool { return !v.a || !v.b }},
		{"De Morgan disjunction", "not sel_a or not sel_b", func(v truthAssignment) bool { return !v.a || !v.b }},
		{"negated disjunction", "not (sel_a or sel_b)", func(v truthAssignment) bool { return !v.a && !v.b }},
		{"De Morgan conjunction", "not sel_a and not sel_b", func(v truthAssignment) bool { return !v.a && !v.b }},
		{"double negation", "not not sel_a", func(v truthAssignment) bool { return v.a }},
		{"duplicate selector OR", "sel_a or sel_a", func(v truthAssignment) bool { return v.a }},
		{"duplicate selector AND", "sel_a and sel_a", func(v truthAssignment) bool { return v.a }},
		{"contradiction", "sel_a and not sel_a", func(v truthAssignment) bool { return false }},
		{"tautology", "sel_a or not sel_a", func(v truthAssignment) bool { return true }},
		{"one of pattern", "1 of sel_*", func(v truthAssignment) bool { return v.a || v.b || v.c }},
		{"all of pattern", "all of sel_*", func(v truthAssignment) bool { return v.a && v.b && v.c }},
		{"one of them excludes private", "1 of them", func(v truthAssignment) bool { return v.a || v.b || v.c }},
		{"all of them excludes private", "all of them", func(v truthAssignment) bool { return v.a && v.b && v.c }},
		{"negated quantifier", "not 1 of sel_*", func(v truthAssignment) bool { return !v.a && !v.b && !v.c }},
		{"quantifier precedence", "sel_a or not all of sel_* and _private", func(v truthAssignment) bool { return v.a || (!v.a || !v.b || !v.c) && v.d }},
		{"middle pattern wildcard", "all of s*l_*", func(v truthAssignment) bool { return v.a && v.b && v.c }},
		{"condition list is OR", "\n    - sel_a and sel_b\n    - sel_c and _private", func(v truthAssignment) bool { return v.a && v.b || v.c && v.d }},
	}
	entries := []string{"  sel_a: {A: yes}\n", "  sel_b: {B: yes}\n", "  sel_c: {C: yes}\n", "  _private: {D: yes}\n"}
	for _, tc := range cases {
		for _, reverse := range []bool{false, true} {
			for _, rename := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/reverse=%t/rename=%t", tc.name, reverse, rename), func(t *testing.T) {
					var detection strings.Builder
					for i := range entries {
						j := i
						if reverse {
							j = len(entries) - 1 - i
						}
						detection.WriteString(entries[j])
					}
					rule := "title: Boolean oracle\nlogsource: {category: test}\ndetection:\n" + detection.String() + "  condition: " + tc.condition + "\n"
					if rename {
						rule = strings.ReplaceAll(rule, "sel_", "renamed_")
						rule = strings.ReplaceAll(rule, "s*l_*", "r*med_*")
					}
					assertTruthTable(t, rule, tc.want)
				})
			}
		}
	}
}

func TestSigmaDetectionTruthTables(t *testing.T) {
	cases := []struct {
		name, selection string
		want            func(truthAssignment) bool
	}{
		{"scalar", "{A: yes}", func(v truthAssignment) bool { return v.a }},
		{"map AND", "{A: yes, B: yes}", func(v truthAssignment) bool { return v.a && v.b }},
		{"list of maps OR", "[{A: yes, B: yes}, {C: yes, D: yes}]", func(v truthAssignment) bool { return v.a && v.b || v.c && v.d }},
		{"alternatives OR", "{Command|contains: [alpha, beta]}", func(v truthAssignment) bool { return v.e || v.f }},
		{"all AND", "{Command|contains|all: [alpha, beta]}", func(v truthAssignment) bool { return v.e && v.f }},
		{"neq negates alternatives", "{Command|contains|neq: [alpha, beta]}", func(v truthAssignment) bool { return !v.e && !v.f }},
		{"neq negates all", "{Command|contains|all|neq: [alpha, beta]}", func(v truthAssignment) bool { return !v.e || !v.f }},
		{"duplicates in alternatives", "{Command|contains: [alpha, beta, alpha]}", func(v truthAssignment) bool { return v.e || v.f }},
		{"duplicates in all", "{Command|contains|all: [alpha, beta, alpha]}", func(v truthAssignment) bool { return v.e && v.f }},
		{"map containing alternatives", "{A: yes, Command|contains: [alpha, beta]}", func(v truthAssignment) bool { return v.a && (v.e || v.f) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := "title: Detection oracle\nlogsource: {category: test}\ndetection:\n  sel: " + tc.selection + "\n  condition: sel\n"
			assertTruthTable(t, rule, tc.want)
		})
	}
}

// Numeric N-of is a parser extension: a selector pattern counts matching
// selections, while a single named selection counts its values.
func TestSigmaThresholdExtensionTruthTables(t *testing.T) {
	cases := []struct {
		name, detection, condition string
		want                       func(truthAssignment) bool
	}{
		{"extension selector threshold", "  sel_a: {A: yes}\n  sel_b: {B: yes}\n  sel_c: {C: yes}\n", "2 of sel_*", func(v truthAssignment) bool { return (v.a && v.b) || (v.a && v.c) || (v.b && v.c) }},
		{"extension negated selector threshold", "  sel_a: {A: yes}\n  sel_b: {B: yes}\n  sel_c: {C: yes}\n", "not (2 of sel_*)", func(v truthAssignment) bool { return (!v.a || !v.b) && (!v.a || !v.c) && (!v.b || !v.c) }},
		{"extension named value threshold", "  sel: {Command|contains: [alpha, beta]}\n", "2 of sel", func(v truthAssignment) bool { return v.e && v.f }},
		{"extension negated named value threshold", "  sel: {Command|contains: [alpha, beta]}\n", "not (2 of sel)", func(v truthAssignment) bool { return !v.e || !v.f }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := "title: Threshold extension oracle\nlogsource: {category: test}\ndetection:\n" + tc.detection + "  condition: " + tc.condition + "\n"
			assertTruthTable(t, rule, tc.want)
		})
	}
}

func assertTruthTable(t *testing.T, rule string, want func(truthAssignment) bool) {
	t.Helper()
	parsed, semantic := ExtractConditions(rule), AnalyzeQuery(rule)
	if len(parsed.Errors)+len(semantic.Errors) > 0 {
		t.Fatalf("parse errors: %v / %v\n%s", parsed.Errors, semantic.Errors, rule)
	}
	expressions := map[string]*Expression{"extraction": parsed.Expression, "semantic": truthSemanticExpression(semantic.Expression)}
	for bits := 0; bits < 64; bits++ {
		v := truthAssignment{bits&1 != 0, bits&2 != 0, bits&4 != 0, bits&8 != 0, bits&16 != 0, bits&32 != 0}
		event := map[string]string{}
		for i, field := range []string{"A", "B", "C", "D"} {
			event[field] = "no"
			if bits&(1<<i) != 0 {
				event[field] = "yes"
			}
		}
		event["Command"] = "other"
		if v.e {
			event["Command"] += " ALPHA"
		}
		if v.f {
			event["Command"] += " BeTa"
		}
		for api, expression := range expressions {
			if got := truthMatches(t, expression, event); got != want(v) {
				t.Fatalf("%s assignment=%06b %+v: got %t want %t\n%s", api, bits, v, got, want(v), rule)
			}
		}
	}
}

// This adapter only reads the public tree; it performs no parser simplification.
func truthSemanticExpression(e *SemanticExpression) *Expression {
	if e == nil {
		return nil
	}
	out := &Expression{Kind: e.Kind, Condition: e.Condition, Threshold: e.Threshold}
	for _, child := range e.Children {
		out.Children = append(out.Children, truthSemanticExpression(child))
	}
	return out
}

func truthMatches(t *testing.T, e *Expression, event map[string]string) bool {
	t.Helper()
	if e == nil {
		t.Fatal("missing expression")
		return false
	}
	switch e.Kind {
	case ExpressionCondition:
		c := e.Condition
		if c == nil || len(e.Children) != 0 {
			t.Fatal("malformed condition node")
			return false
		}
		value, ok := event[c.Field]
		if !ok {
			t.Fatalf("unexpected field %q", c.Field)
		}
		if c.DatePart != "" || c.ValueReference != "" || c.RequiresExpansion || c.NullTest || c.NumberText != "" {
			t.Fatalf("unsupported oracle condition: %+v", c)
		}
		choices := c.Alternatives
		if len(choices) == 0 {
			choices = []string{c.Value}
		}
		matched := false
		for _, choice := range choices {
			candidate := value
			if !c.CaseSensitive {
				candidate = strings.ToLower(candidate)
				choice = strings.ToLower(choice)
			}
			switch c.Operator {
			case "=":
				matched = matched || candidate == choice
			case "contains":
				matched = matched || strings.Contains(candidate, choice)
			default:
				t.Fatalf("unsupported oracle operator %q", c.Operator)
			}
		}
		if c.Negated {
			matched = !matched
		}
		return matched
	case ExpressionNot:
		if len(e.Children) != 1 {
			t.Fatal("NOT must have one child")
			return false
		}
		return !truthMatches(t, e.Children[0], event)
	case ExpressionThreshold:
		if e.Threshold < 1 || e.Threshold > len(e.Children) {
			t.Fatalf("threshold %d outside child count %d", e.Threshold, len(e.Children))
			return false
		}
		matched := 0
		// Visit every child before comparing, including after the threshold is met.
		for _, child := range e.Children {
			if truthMatches(t, child, event) {
				matched++
			}
		}
		return matched >= e.Threshold
	case ExpressionAnd, ExpressionOr:
		if len(e.Children) == 0 {
			t.Fatal("empty Boolean group")
			return false
		}
		// Evaluate every child so malformed leaves cannot hide behind short circuits.
		matched := e.Kind == ExpressionAnd
		for _, child := range e.Children {
			value := truthMatches(t, child, event)
			if e.Kind == ExpressionAnd {
				matched = matched && value
			} else {
				matched = matched || value
			}
		}
		return matched
	default:
		t.Fatalf("unsupported oracle expression kind %q", e.Kind)
		return false
	}
}
