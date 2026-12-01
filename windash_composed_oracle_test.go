package sigma_test

import (
	"encoding/json"
	"testing"

	sigma "github.com/craftedsignal/sigma-parser"
)

// Sigma specifies five interchangeable windash characters, escaped wildcard
// literals, AND for |all values, and ordinary selector Boolean grouping:
// https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md#string-modifiers
// https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#escape-character
// Unlike the expansion-count and standalone wildcard tests, these hand-authored
// events exercise the composed whole expression, including both all branches.
func TestWindashEscapesAllAndNestedBoolean(t *testing.T) {
	const rule = `title: windash composition
logsource: {category: test}
detection:
  sel:
    F|windash|contains|all|cased:
      - 'a\*b-'
      - 'x\\?y/'
  veto: {Block|exists: true}
  bypass: {Bypass|exists: true}
  condition: (sel and not veto) or bypass
`
	cases := []struct {
		name  string
		event map[string]any
		want  bool
	}{
		{"both flags", map[string]any{"F": `a*b- x\Zy/`}, true},
		{"unicode flags and any", map[string]any{"F": `a*b― x\🌙y—`}, true},
		{"non-dash", map[string]any{"F": `a*b_ x\Zy/`}, false},
		{"escaped star is literal", map[string]any{"F": `aXb- x\Zy/`}, false},
		{"escaped slash is literal", map[string]any{"F": `a*b- xZy/`}, false},
		{"all requires second value", map[string]any{"F": `a*b-`}, false},
		{"veto present null", map[string]any{"F": `a*b- x\Zy/`, "Block": nil}, false},
		{"bypass present null", map[string]any{"F": `unrelated`, "Bypass": nil}, true},
		{"bypass overrides veto", map[string]any{"F": `a*b- x\Zy/`, "Block": nil, "Bypass": nil}, true},
	}
	parsed, semantic := sigma.ExtractConditions(rule), sigma.AnalyzeQuery(rule)
	if len(parsed.Errors) != 0 || len(semantic.Errors) != 0 || parsed.Expression == nil || semantic.Expression == nil {
		t.Fatalf("missing expression: extraction errors %v; semantic errors %v", parsed.Errors, semantic.Errors)
	}
	for api, expression := range map[string]any{"extraction": parsed.Expression, "semantic": semantic.Expression} {
		wire, err := json.Marshal(expression)
		if err != nil {
			t.Fatal(err)
		}
		var root windashOracleNode
		if err := json.Unmarshal(wire, &root); err != nil {
			t.Fatal(err)
		}
		for _, tc := range cases {
			t.Run(api+"/"+tc.name, func(t *testing.T) {
				if got := evalWindashOracle(t, &root, tc.event); got != tc.want {
					t.Fatalf("got %t want %t", got, tc.want)
				}
			})
		}
	}
}

// This common wire shape reads either public expression after JSON. Interpret
// token kinds and explicit existence only; it does not reimplement windash or
// Sigma escape decoding.
type windashOracleNode struct {
	Kind      string
	Condition *sigma.Condition
	Children  []*windashOracleNode
}

func evalWindashOracle(t *testing.T, n *windashOracleNode, event map[string]any) bool {
	t.Helper()
	if n == nil {
		t.Fatal("missing expression node")
	}
	switch n.Kind {
	case "condition":
		c := n.Condition
		if c == nil {
			t.Fatal("missing condition")
		}
		if c.Negated {
			t.Fatalf("unexpected leaf negation: %+v", c)
		}
		value, present := event[c.Field]
		if c.Operator == "exists" && c.WildcardValue == nil && !c.NullTest {
			if c.Value != "true" {
				t.Fatalf("unexpected existence condition %+v", c)
			}
			return present
		}
		if c.Field != "F" || c.WildcardValue == nil || !c.CaseSensitive {
			t.Fatalf("unexpected wildcard condition %+v", c)
		}
		text, ok := value.(string)
		if !present || !ok {
			return false
		}
		return parityTokenMatcher(t, c).MatchString(text)
	case "not":
		if len(n.Children) != 1 {
			t.Fatal("invalid not node")
		}
		return !evalWindashOracle(t, n.Children[0], event)
	case "and", "or":
		if len(n.Children) < 2 {
			t.Fatalf("invalid %s node", n.Kind)
		}
		result := n.Kind == "and"
		for _, child := range n.Children {
			value := evalWindashOracle(t, child, event)
			if n.Kind == "and" {
				result = result && value
			} else {
				result = result || value
			}
		}
		return result
	default:
		t.Fatalf("unexpected expression kind %q", n.Kind)
		return false
	}
}
