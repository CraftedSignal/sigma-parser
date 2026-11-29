package sigma

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// Sigma string wildcards match characters, without a newline exception:
// https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html#string-wildcard
// This independent rune-based glob matcher never calls parser string helpers
// or converts the expected pattern into a regular expression.
func referenceSigmaGlob(pattern, value, position string, cased bool) bool {
	p, v := []rune(pattern), []rune(value)
	type state struct{ pattern, value int }
	memo, seen := map[state]bool{}, map[state]bool{}
	var match func(int, int) bool
	match = func(i, j int) bool {
		key := state{i, j}
		if seen[key] {
			return memo[key]
		}
		seen[key] = true
		result := false
		switch {
		case i == len(p):
			result = j == len(v) || position == "contains" || position == "startswith"
		case p[i] == '*':
			result = match(i+1, j) || j < len(v) && match(i, j+1)
		case p[i] == '?':
			result = j < len(v) && match(i+1, j+1)
		default:
			literal, next := p[i], i+1
			if literal == '\\' && next < len(p) && strings.ContainsRune(`*?\`, p[next]) {
				literal = p[next]
				next++
			}
			if j < len(v) {
				equal := literal == v[j]
				if !cased {
					equal = strings.EqualFold(string(literal), string(v[j]))
				}
				result = equal && match(next, j+1)
			}
		}
		memo[key] = result
		return result
	}
	if position == "contains" || position == "endswith" {
		for start := 0; start <= len(v); start++ {
			if match(0, start) {
				return true
			}
		}
		return false
	}
	return match(0, 0)
}

func TestWildcardStringSemanticsAgainstGlobOracle(t *testing.T) {
	patterns := []string{"", "ab", "a\nb", "α界", "🌍界🌙", "a?b", "a*b", "?", "*", "**", "a**b", "a?*b", "a*b?c", "*a?b*", `a\*b`, `a\?b`, `a\\?b`, `a\`, `a\q*b`, "α?界", "α*界", "🌍?🌙", "line1\n?line2"}
	values := []string{"", "ab", "a\nb", "a\r\nb", "a\tb", "xa\nby", "A\nB", "a\u2028b", "a\u0085b", "a🌍b", "a*b", "a?b", "a\\\nb", `a\`, "a\\q\nb", "α\n界", "Α\n界", "🌍\n🌙", "line1\n\nline2", "a\n\nb", "a\nb\nc", "prefixa\nbsuffix", "a.b", "a\nb\n", "a b", "α界", "xα界y", "🌍界🌙", "Α界"}
	// Go regexp uses Unicode simple folding for (?i). Exercise fold cycles
	// that lowercase normalization does not preserve, plus non-fold equivalents.
	patterns = append(patterns, "Σ", "Σ?", "S", "S?", "K", "K?", "İ", "ß")
	values = append(values, "ς", "ςx", "σ", "Σ", "ſ", "ſx", "s", "K", "Kx", "k", "i", "İ", "ss", "ß", "ẞ")
	for _, pattern := range patterns {
		for _, position := range []string{"", "contains", "startswith", "endswith"} {
			for _, cased := range []bool{false, true} {
				modifiers := ""
				if position != "" {
					modifiers += "|" + position
				}
				if cased {
					modifiers += "|cased"
				}
				t.Run(fmt.Sprintf("%q%s", pattern, modifiers), func(t *testing.T) {
					rule := fmt.Sprintf("title: Wildcard oracle\nlogsource: {category: test}\ndetection:\n  sel:\n    Payload%s: %q\n  condition: sel\n", modifiers, pattern)
					parsed, semantic := ExtractConditions(rule), AnalyzeQuery(rule)
					if len(parsed.Errors)+len(semantic.Errors) > 0 {
						t.Fatalf("errors: %v / %v", parsed.Errors, semantic.Errors)
					}
					for api, conditions := range map[string][]Condition{"extract": parsed.Conditions, "semantic": semantic.Conditions} {
						if len(conditions) != 1 {
							t.Fatalf("%s expected one predicate, got %+v", api, conditions)
						}
						match := wildcardConditionMatcher(t, conditions[0])
						for _, value := range values {
							if got, want := match(value), referenceSigmaGlob(pattern, value, position, cased); got != want {
								t.Fatalf("%s pattern=%q position=%s cased=%t value=%q: got %t want %t condition=%+v", api, pattern, position, cased, value, got, want, conditions[0])
							}
						}
					}
				})
			}
		}
	}
}

// The oracle above must also agree with fixed examples, including Unicode
// rune cardinality and escaped wildcard/backslash literals.
func TestReferenceSigmaGlobExamples(t *testing.T) {
	for _, tc := range []struct {
		pattern, value, position string
		want                     bool
	}{
		{"a?b", "a\nb", "", true}, {"a?b", "a\r\nb", "", false}, {"a*b", "a\r\nb", "", true},
		{"🌍?🌙", "🌍界🌙", "", true}, {"🌍?🌙", "🌍\n🌙", "", true}, {"🌍?🌙", "🌍ab🌙", "", false},
		{`a\*b`, "a*b", "", true}, {`a\*b`, "a\nb", "", false}, {`a\?b`, "a?b", "", true},
		{`a\\?b`, "a\\\nb", "", true}, {`a\`, "prefixa\\", "endswith", true},
		{"a?b", "prefixa\nbsuffix", "contains", true}, {"a?b", "prefixa\nbsuffix", "startswith", false},
	} {
		if got := referenceSigmaGlob(tc.pattern, tc.value, tc.position, true); got != tc.want {
			t.Errorf("pattern=%q value=%q position=%s: got %t want %t", tc.pattern, tc.value, tc.position, got, tc.want)
		}
	}
}

// This test adapter chooses Go Unicode simple folding, matching regexp (?i)
// and the independent EqualFold glob oracle. Sigma requires case-insensitivity
// but does not prescribe simple versus full Unicode folding. The parser exports
// literals and flags, not an event evaluator; these choices are test assumptions.
// Events in this suite always contain Payload with a string value. The exists
// projection is interpreted only within that domain, excluding missing/null values.
func wildcardConditionMatcher(t *testing.T, c Condition) func(string) bool {
	t.Helper()
	if c.Operator == "matches" {
		flags := ""
		if !c.CaseSensitive {
			flags += "i"
		}
		if c.Multiline {
			flags += "m"
		}
		if c.DotAll {
			flags += "s"
		}
		pattern := c.Value
		if flags != "" {
			pattern = "(?" + flags + ")" + pattern
		}
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			t.Fatalf("invalid exported regex %q: %v", pattern, err)
		}
		return func(value string) bool { return compiled.MatchString(value) != c.Negated }
	}
	return func(value string) bool {
		candidate, literal := value, c.Value
		if !c.CaseSensitive {
			candidate = wildcardTestFold(candidate)
			literal = wildcardTestFold(literal)
		}
		var matched bool
		switch c.Operator {
		case "=":
			matched = candidate == literal
		case "contains":
			matched = strings.Contains(candidate, literal)
		case "startswith":
			matched = strings.HasPrefix(candidate, literal)
		case "endswith":
			matched = strings.HasSuffix(candidate, literal)
		case "exists":
			if c.Value != "true" {
				t.Fatalf("unsupported existence test: %+v", c)
			}
			matched = true
		default:
			t.Fatalf("unsupported glob operator %q", c.Operator)
		}
		return matched != c.Negated
	}
}

func TestGeneratedWildcardRegexSurvivesNegationAndGrouping(t *testing.T) {
	rule := "title: Grouped glob\nlogsource: {category: test}\ndetection:\n  sel: {Payload: 'a?b'}\n  gate: {Marker: x}\n  condition: gate and not sel\n"
	parsed, semantic := ExtractConditions(rule), AnalyzeQuery(rule)
	if len(parsed.Errors)+len(semantic.Errors) > 0 {
		t.Fatalf("errors: %v / %v", parsed.Errors, semantic.Errors)
	}
	for api, tree := range map[string]*Expression{"extract": parsed.Expression, "semantic": semanticModifierExpression(semantic.Expression)} {
		for _, value := range []string{"a\nb", "a🌍b", "a\r\nb", "other"} {
			want := !referenceSigmaGlob("a?b", value, "", false)
			if got := wildcardTreeMatches(t, tree, value); got != want {
				t.Fatalf("%s grouped value=%q: got %t want %t", api, value, got, want)
			}
		}
	}
}

func wildcardTreeMatches(t *testing.T, e *Expression, value string) bool {
	t.Helper()
	if e == nil {
		t.Fatal("missing glob expression")
		return false
	}
	switch e.Kind {
	case ExpressionCondition:
		if e.Condition == nil {
			t.Fatal("missing glob leaf")
			return false
		}
		fieldValue := value
		if e.Condition.Field == "Marker" {
			fieldValue = "x"
		} else if e.Condition.Field != "Payload" {
			t.Fatalf("unexpected field %q", e.Condition.Field)
		}
		return wildcardConditionMatcher(t, *e.Condition)(fieldValue)
	case ExpressionNot:
		if len(e.Children) != 1 {
			t.Fatal("malformed NOT")
			return false
		}
		return !wildcardTreeMatches(t, e.Children[0], value)
	case ExpressionAnd, ExpressionOr:
		result := e.Kind == ExpressionAnd
		for _, child := range e.Children {
			matched := wildcardTreeMatches(t, child, value)
			if e.Kind == ExpressionAnd {
				result = result && matched
			} else {
				result = result || matched
			}
		}
		return result
	default:
		t.Fatalf("unexpected glob node %q", e.Kind)
		return false
	}
}

func TestAuthoredRegexFlagsRemainExplicit(t *testing.T) {
	for _, tc := range []struct {
		modifier                 string
		dotAll, multiline, match bool
	}{
		{"re", false, false, false}, {"re|i", false, false, false}, {"re|m", false, true, false}, {"re|s", true, false, true}, {"re|m|s", true, true, true},
	} {
		rule := fmt.Sprintf("title: Regex controls\ndetection:\n  sel: {Payload|%s: '^a.b$'}\n  condition: sel\n", tc.modifier)
		parsed, semantic := ExtractConditions(rule), AnalyzeQuery(rule)
		if len(parsed.Errors)+len(semantic.Errors) > 0 {
			t.Fatalf("%s errors: %v / %v", tc.modifier, parsed.Errors, semantic.Errors)
		}
		for api, conditions := range map[string][]Condition{"extract": parsed.Conditions, "semantic": semantic.Conditions} {
			if len(conditions) != 1 || conditions[0].DotAll != tc.dotAll || conditions[0].Multiline != tc.multiline {
				t.Fatalf("%s %s flags changed: %+v", api, tc.modifier, conditions)
			}
			if got := wildcardConditionMatcher(t, conditions[0])("a\nb"); got != tc.match {
				t.Fatalf("%s %s newline match=%t want %t", api, tc.modifier, got, tc.match)
			}
		}
	}
}

// Canonicalize each simple-fold cycle independently of the oracle's EqualFold.
// Lowercasing alone misses e.g. final sigma and long s, and conflates dotted I.
func wildcardTestFold(value string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < least {
				least = next
			}
		}
		return least
	}, value)
}

func TestWildcardUnicodeFoldExamples(t *testing.T) {
	for _, tc := range []struct {
		pattern, value string
		want           bool
	}{
		{"Σ", "ς", true}, {"Σ", "σ", true}, {"S", "ſ", true},
		{"K", "K", true}, {"İ", "i", false}, {"ß", "ss", false}, {"ß", "ẞ", true},
	} {
		for _, cased := range []bool{false, true} {
			want := tc.want && !cased
			if got := referenceSigmaGlob(tc.pattern, tc.value, "", cased); got != want {
				t.Errorf("oracle %q/%q cased=%t: got %t want %t", tc.pattern, tc.value, cased, got, want)
			}
			for _, op := range []string{"=", "contains", "startswith", "endswith", "matches"} {
				c := Condition{Operator: op, Value: tc.pattern, CaseSensitive: cased}
				if op == "matches" {
					c.Value = "^" + regexp.QuoteMeta(tc.pattern) + "$"
				}
				if got := wildcardConditionMatcher(t, c)(tc.value); got != want {
					t.Errorf("adapter %s %q/%q cased=%t: got %t want %t", op, tc.pattern, tc.value, cased, got, want)
				}
			}
		}
	}
}
