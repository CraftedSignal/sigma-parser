package sigma_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	sigma "github.com/craftedsignal/sigma-parser"
)

// Sigma's escape table specifies that pairs of backslashes represent literal
// backslashes; an unpaired backslash before * or ? makes it literal:
// https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#escape-character
// The existing wildcard truth table covers up to two backslashes. This oracle
// checks longer runs, reading only the exported token contract after JSON.
func TestWildcardBackslashParity(t *testing.T) {
	for _, wildcard := range []string{"*", "?"} {
		for count := 0; count <= 6; count++ {
			for _, position := range []string{"", "contains", "startswith", "endswith"} {
				name := fmt.Sprintf("%s/slashes=%d/position=%s", wildcard, count, position)
				t.Run(name, func(t *testing.T) {
					literalSlashes := strings.Repeat(`\`, count/2)
					pattern := "α" + strings.Repeat(`\`, count) + wildcard + "🌙"
					core := regexp.QuoteMeta("α" + literalSlashes)
					if count%2 == 1 {
						core += regexp.QuoteMeta(wildcard)
					} else if wildcard == "*" {
						core += ".*"
					} else {
						core += "."
					}
					core += regexp.QuoteMeta("🌙")
					if position != "contains" && position != "endswith" {
						core = `\A` + core
					}
					if position != "contains" && position != "startswith" {
						core += `\z`
					}
					expected := regexp.MustCompile("(?s)" + core)

					mods := "|cased"
					if position != "" {
						mods += "|" + position
					}
					source := fmt.Sprintf("title: parity\nlogsource: {category: test}\ndetection:\n  sel: {Field%s: %q}\n  condition: sel\n", mods, pattern)
					parsed, semantic := sigma.ExtractConditions(source), sigma.AnalyzeQuery(source)
					if len(parsed.Errors) != 0 || len(semantic.Errors) != 0 || parsed.Expression == nil || semantic.Expression == nil || parsed.Expression.Condition == nil || semantic.Expression.Condition == nil {
						t.Fatalf("missing expression: extraction errors %v; semantic errors %v", parsed.Errors, semantic.Errors)
					}
					matchingCharacter := "x"
					if count%2 == 1 {
						matchingCharacter = wildcard
					}
					matchingCore := "α" + literalSlashes + matchingCharacter + "🌙"
					values := []string{
						"α" + literalSlashes + "🌙",
						"α" + literalSlashes + wildcard + "🌙",
						"α" + literalSlashes + "x🌙",
						"α" + literalSlashes + "\n🌙",
						"prefix" + matchingCore,
						matchingCore + "suffix",
						"prefixα" + literalSlashes + "x🌙suffix",
						"α" + literalSlashes + "😀🌙",
						"α" + literalSlashes + "xx🌙",
						"α" + literalSlashes + `\` + "x🌙",
					}
					for api, condition := range map[string]*sigma.Condition{"extraction": parsed.Expression.Condition, "semantic": semantic.Expression.Condition} {
						encoded, err := json.Marshal(condition)
						if err != nil {
							t.Fatal(err)
						}
						var roundtrip sigma.Condition
						if err := json.Unmarshal(encoded, &roundtrip); err != nil {
							t.Fatal(err)
						}
						if !roundtrip.CaseSensitive {
							t.Fatalf("%s: case-sensitive modifier lost", api)
						}
						actual := parityTokenMatcher(t, &roundtrip)
						for _, value := range values {
							if got, want := actual.MatchString(value), expected.MatchString(value); got != want {
								t.Errorf("%s value %q: got %t, want %t; tokens %+v", api, value, got, want, roundtrip.WildcardValue.Tokens)
							}
						}
					}
				})
			}
		}
	}
}

// Interpret only the public whole-value token contract, without decoding Sigma
// escapes a second time. Newlines are included in both wildcard kinds.
func parityTokenMatcher(t *testing.T, c *sigma.Condition) *regexp.Regexp {
	t.Helper()
	if c.WildcardValue == nil {
		t.Fatal("missing wildcard operand")
	}
	var pattern strings.Builder
	pattern.WriteString(`(?s)\A`)
	for _, token := range c.WildcardValue.Tokens {
		switch token.Kind {
		case "literal":
			pattern.WriteString(regexp.QuoteMeta(token.Value))
		case "star":
			pattern.WriteString(".*")
		case "any":
			pattern.WriteString(".")
		default:
			t.Fatalf("unknown token kind %q", token.Kind)
		}
	}
	pattern.WriteString(`\z`)
	return regexp.MustCompile(pattern.String())
}
