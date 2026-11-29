package sigma

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestWildcardOperandMetadata(t *testing.T) {
	r := ExtractConditions("title: t\ndetection:\n  selection: {F: 'a?b'}\n  condition: selection\n")
	if len(r.Errors) > 0 || len(r.Conditions) != 1 {
		t.Fatalf("result %+v", r)
	}
	data, err := json.Marshal(r.Conditions[0])
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	if _, ok := wire["wildcard_value"]; !ok {
		t.Fatalf("missing authoritative wildcard operand: %s", data)
	}
}

func wildcardTokenRegex(t *testing.T, c Condition) *regexp.Regexp {
	t.Helper()
	if c.WildcardValue == nil {
		t.Fatalf("missing tokens: %+v", c)
	}
	var pattern strings.Builder
	pattern.WriteString("(?s)")
	if !c.CaseSensitive {
		pattern.WriteString("(?i)")
	}
	pattern.WriteString(`\A`)
	for _, token := range c.WildcardValue.Tokens {
		switch token.Kind {
		case "literal":
			pattern.WriteString(regexp.QuoteMeta(token.Value))
		case "star":
			pattern.WriteString(".*")
		case "any":
			pattern.WriteString(".")
		default:
			t.Fatalf("unknown token %+v", token)
		}
	}
	pattern.WriteString(`\z`)
	return regexp.MustCompile(pattern.String())
}

func TestWildcardOperandTruthAndProjections(t *testing.T) {
	patterns := []string{"a?b", "a*b?c", "a**?b", `a\*b`, `a\?b`, `a\\?b`, "α?界", "🌍?🌙", "*a?b*"}
	values := []string{"axb", "axb\n", "a\nb", "a\nb\n", "a\r\nb", "a*b", "a?b", "a\\xb", "α\n界", "🌍界🌙", "🌍\n🌙", "xa\nbx", "a🌍b", "A\nB", "a\nxxc"}
	for _, pattern := range patterns {
		for _, position := range []string{"", "contains", "startswith", "endswith"} {
			for _, cased := range []bool{false, true} {
				for _, negated := range []bool{false, true} {
					mods := ""
					if position != "" {
						mods += "|" + position
					}
					if cased {
						mods += "|cased"
					}
					condition := "sel"
					if negated {
						condition = "not sel"
					}
					source := fmt.Sprintf("title: Tokens\nname: token_rule\ndetection:\n  sel:\n    Payload%s: %q\n  condition: %s\n", mods, pattern, condition)
					r, s := ExtractConditions(source), AnalyzeQuery(source)
					if len(r.Errors)+len(s.Errors) > 0 {
						t.Fatalf("errors %v %v", r.Errors, s.Errors)
					}
					projections := [][]Condition{r.Conditions, flattenExpression(r.Expression, false), s.Conditions, flattenExpression(truthSemanticExpression(s.Expression), false), s.Detections[0].Conditions}
					for _, document := range []string{source, source + "---\ntitle: Correlation\ncorrelation:\n  type: event_count\n  rules: [token_rule]\n  timespan: 1h\n  condition: {gte: 2}\n"} {
						f := ExtractFile(document)
						if len(f.Errors) > 0 {
							t.Fatal(f.Errors)
						}
						d := f.DetectionRules()[0]
						projections = append(projections, d.Conditions, flattenExpression(d.Expression, false))
					}
					for index, conditions := range projections {
						if len(conditions) != 1 {
							t.Fatalf("conditions %+v", conditions)
						}
						c := conditions[0]
						// Detection summaries intentionally contain unnegated authored selectors.
						summary := index == 4
						encoded, err := json.Marshal(c)
						if err != nil {
							t.Fatal(err)
						}
						var roundtrip Condition
						if err = json.Unmarshal(encoded, &roundtrip); err != nil {
							t.Fatal(err)
						}
						if !reflect.DeepEqual(c.WildcardValue, roundtrip.WildcardValue) {
							t.Fatal("lost JSON tokens")
						}
						regex := wildcardTokenRegex(t, roundtrip)
						for _, value := range values {
							got := regex.MatchString(value) != roundtrip.Negated
							want := referenceSigmaGlob(pattern, value, position, cased)
							if negated && !summary {
								want = !want
							}
							if got != want {
								t.Fatalf("pattern %q position=%s cased=%t negated=%t projection=%d value=%q: got %t want %t tokens=%+v", pattern, position, cased, negated, index, value, got, want, c.WildcardValue)
							}
						}
					}
				}
			}
		}
	}
}

func TestWildcardOperandIdentityAndCopies(t *testing.T) {
	r := ExtractConditions("title: t\ndetection:\n  sel:\n    - {F: 'a?b'}\n    - {F|re: '^a.b$'}\n    - {F: 'c?d'}\n  condition: sel\n")
	if len(r.Errors) > 0 || len(r.Conditions) != 3 {
		t.Fatalf("roles merged: %+v", r)
	}
	c := r.Conditions[0]
	if c.WildcardValue == nil {
		t.Fatal("missing wildcard role")
	}
	for _, condition := range r.Conditions {
		if len(condition.Alternatives) != 0 {
			t.Fatal("merged authoritative tokens")
		}
	}
	if r.Conditions[1].WildcardValue != nil {
		t.Fatal("authored regex received tokens")
	}
	if conditionDedupKey(c) == conditionDedupKey(r.Conditions[1]) {
		t.Fatal("wildcard conflated with regex")
	}
	legacy := c
	legacy.Value = "changed compatibility projection"
	if conditionDedupKey(c) != conditionDedupKey(legacy) {
		t.Fatal("legacy value owns authoritative identity")
	}
	roundtrip, _ := json.Marshal(c)
	var decoded Condition
	if err := json.Unmarshal(roundtrip, &decoded); err != nil {
		t.Fatal(err)
	}
	if conditionDedupKey(c) != conditionDedupKey(decoded) {
		t.Fatal("JSON changed identity")
	}
	original := expressionLeaves(r.Expression)[0].WildcardValue.Tokens[0].Value
	r.Conditions[0].WildcardValue.Tokens[0].Value = "mutated"
	if expressionLeaves(r.Expression)[0].WildcardValue.Tokens[0].Value != original {
		t.Fatal("flat/tree alias")
	}
	clone := cloneExpression(r.Expression)
	expressionLeaves(clone)[0].WildcardValue.Tokens[0].Value = "cloned"
	if expressionLeaves(r.Expression)[0].WildcardValue.Tokens[0].Value != original {
		t.Fatal("expression clone alias")
	}
	s := AnalyzeQuery("title: t\ndetection:\n  sel: {F: 'a?b'}\n  condition: sel\n")
	s.Conditions[0].WildcardValue.Tokens[0].Value = "semantic"
	if s.Detections[0].Conditions[0].WildcardValue.Tokens[0].Value != "a" || expressionLeaves(truthSemanticExpression(s.Expression))[0].WildcardValue.Tokens[0].Value != "a" {
		t.Fatal("semantic projection alias")
	}
	// Repeated wildcards and escaped literals retain distinct token kinds.
	tokens := ExtractConditions("title: t\ndetection:\n  sel: {F: 'a**?\\*b'}\n  condition: sel\n").Conditions[0].WildcardValue.Tokens
	want := []WildcardToken{{Kind: "literal", Value: "a"}, {Kind: "star"}, {Kind: "star"}, {Kind: "any"}, {Kind: "literal", Value: "*b"}}
	if !reflect.DeepEqual(tokens, want) {
		t.Fatalf("tokens %+v want %+v", tokens, want)
	}
	for _, source := range []string{"F|re: 'a.b$'", "F|utf16le: '\\*'"} {
		control := ExtractConditions("title: t\ndetection:\n  sel: {" + source + "}\n  condition: sel\n")
		if len(control.Errors) > 0 || control.Conditions[0].WildcardValue != nil {
			t.Fatalf("invented string token role: %+v", control)
		}
	}
}

func TestWildcardOperandBudgets(t *testing.T) {
	const source = "title: t\ndetection:\n  sel: {F: 'a?b'}\n  condition: sel\n"
	var output, nodes int
	control := guardedWithLimits(context.Background(), source, defaultParseLimits(), func(b *parseBudget) *ParseResult {
		r := extractConditionsInternal(source, b)
		output, nodes = b.outputBytes, b.nodes
		return r
	}, func(message string) *ParseResult { return &ParseResult{Errors: []string{message}} })
	if len(control.Errors) > 0 {
		t.Fatal(control.Errors)
	}
	for _, resource := range []string{"nodes", "output bytes"} {
		limits := defaultParseLimits()
		if resource == "nodes" {
			limits.nodes = nodes - 1
		} else {
			limits.outputBytes = output - 1
		}
		r := extractWithTestLimits(source, limits)
		if !strings.Contains(strings.Join(r.Errors, " "), resource) || len(r.Conditions) > 0 || r.Expression != nil {
			t.Fatalf("partial budget result %+v", r)
		}
	}
	limits := defaultParseLimits()
	limits.outputBytes = 32
	r := guardedWithLimits(context.Background(), "", limits, func(b *parseBudget) *ParseResult {
		b.copyCondition(Condition{WildcardValue: &WildcardOperand{Tokens: []WildcardToken{{Kind: "literal", Value: strings.Repeat("x", 64)}}}})
		return &ParseResult{}
	}, func(message string) *ParseResult { return &ParseResult{Errors: []string{message}} })
	if len(r.Errors) == 0 {
		t.Fatal("token copy bypassed budget")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := ExtractConditionsContext(ctx, source); len(r.Errors) == 0 || r.Expression != nil || len(r.Conditions) > 0 {
		t.Fatal("cancellation exposed partial tokens")
	}
}

func TestWildcardEngineFixtures(t *testing.T) {
	data, err := os.ReadFile("testdata/differential/wildcard_engines.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		Pattern, Position string
		Tokens            []WildcardToken
		Values            [][]json.RawMessage
	}
	if err = json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range fixtures {
		mods := "|cased"
		if fixture.Position != "" {
			mods += "|" + fixture.Position
		}
		source := fmt.Sprintf("title: t\ndetection:\n  sel:\n    F%s: %q\n  condition: sel\n", mods, fixture.Pattern)
		r := ExtractConditions(source)
		if len(r.Errors) > 0 {
			t.Fatal(r.Errors)
		}
		c := r.Conditions[0]
		if c.WildcardValue == nil || !reflect.DeepEqual(c.WildcardValue.Tokens, fixture.Tokens) {
			t.Fatalf("fixture tokens %+v want %+v", c.WildcardValue, fixture.Tokens)
		}
		for _, pair := range fixture.Values {
			var value string
			var want bool
			if err := json.Unmarshal(pair[0], &value); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(pair[1], &want); err != nil {
				t.Fatal(err)
			}
			if got := wildcardTokenRegex(t, c).MatchString(value); got != want {
				t.Fatalf("%q value %q got%t want%t", fixture.Pattern, value, got, want)
			}
		}
	}
}

func TestWildcardOperandKeywordsAndModifierOrder(t *testing.T) {
	keyword := ExtractConditions("title: t\ndetection:\n  sel: ['a?b']\n  condition: sel\n")
	if len(keyword.Errors) > 0 || len(keyword.Conditions) != 1 {
		t.Fatalf("keyword %+v", keyword)
	}
	c := keyword.Conditions[0]
	want := []WildcardToken{{Kind: "star"}, {Kind: "literal", Value: "a"}, {Kind: "any"}, {Kind: "literal", Value: "b"}, {Kind: "star"}}
	if c.WildcardValue == nil || !reflect.DeepEqual(c.WildcardValue.Tokens, want) || !wildcardTokenRegex(t, c).MatchString("prefixa\nbsuffix") {
		t.Fatalf("keyword token position %+v", c)
	}
	negated := ExtractConditions("title: t\ndetection:\n  sel: {F|neq: 'a?b'}\n  condition: sel\n")
	if len(negated.Errors) > 0 || !negated.Conditions[0].Negated || negated.Conditions[0].WildcardValue == nil {
		t.Fatalf("neq metadata %+v", negated)
	}
	expanded := ExtractConditions("title: t\ndetection:\n  sel: {F|expand: '%placeholder%?'}\n  condition: sel\n")
	if len(expanded.Errors) > 0 || !expanded.Conditions[0].RequiresExpansion || expanded.Conditions[0].WildcardValue == nil {
		t.Fatalf("placeholder pipeline requirement lost %+v", expanded)
	}
	windash := ExtractConditions("title: t\ndetection:\n  sel: {F|windash|contains: '-a?b'}\n  condition: sel\n")
	if len(windash.Errors) > 0 || len(windash.Conditions) != 5 {
		t.Fatalf("windash variants %+v", windash)
	}
	for i, c := range windash.Conditions {
		value := string(windashVariants[i]) + "a\nb"
		if c.WildcardValue == nil || !wildcardTokenRegex(t, c).MatchString("prefix"+value+"suffix") {
			t.Fatalf("lost final modifier variant %+v", c)
		}
	}
}
