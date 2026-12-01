package sigma_test

import (
	"encoding/json"
	"math/big"
	"testing"

	sigma "github.com/craftedsignal/sigma-parser"
)

// Sigma's comparisons operate on numbers, value lists are OR by default, and
// |all links list values by AND:
// https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md#numeric-modifiers
// Evaluate exact rational synthetic inputs at strict boundaries. This tests the
// public expression and NumberText together; it does not prescribe a backend's
// number representation, coercion, or handling of missing fields.
func TestNumericComparisonExactBoundaryTruth(t *testing.T) {
	type sample struct {
		value string
		want  bool
	}
	cases := []struct {
		name, entry, condition string
		values                 []sample
	}{
		{"large gt all", `F|gt|all: [9007199254740992, 9007199254740993]`, "sel", []sample{{"9007199254740991", false}, {"9007199254740992", false}, {"9007199254740993", false}, {"9007199254740994", true}}},
		{"precise lte or", `F|lte: [1.000000000000000001, 1.000000000000000002]`, "sel", []sample{{"1", true}, {"1.000000000000000001", true}, {"1.000000000000000002", true}, {"1.000000000000000003", false}}},
		{"signed gte all", `F|gte|all: [-9007199254740993, 1e-18]`, "sel", []sample{{"-9007199254740993", false}, {"1e-19", false}, {"1e-18", true}, {"2e-18", true}}},
		{"negated lt or", `F|lt: [1.000000000000000001, 1.000000000000000002]`, "not sel", []sample{{"1", false}, {"1.000000000000000001", false}, {"1.000000000000000002", true}, {"1.000000000000000003", true}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := "title: numeric boundary\nlogsource: {category: test}\ndetection:\n  sel: {" + tc.entry + "}\n  condition: " + tc.condition + "\n"
			parsed, semantic := sigma.ExtractConditions(rule), sigma.AnalyzeQuery(rule)
			if len(parsed.Errors) != 0 || len(semantic.Errors) != 0 || parsed.Expression == nil || semantic.Expression == nil {
				t.Fatalf("missing expression: %v / %v", parsed.Errors, semantic.Errors)
			}
			for api, expression := range map[string]any{"extraction": parsed.Expression, "semantic": semantic.Expression} {
				wire, err := json.Marshal(expression)
				if err != nil {
					t.Fatal(err)
				}
				var root numericOracleNode
				if err = json.Unmarshal(wire, &root); err != nil {
					t.Fatal(err)
				}
				for _, value := range tc.values {
					got := evalNumericOracle(t, &root, parseOracleRat(t, value.value))
					if got != value.want {
						t.Errorf("%s value %s: got %t want %t", api, value.value, got, value.want)
					}
				}
			}
		})
	}
}

type numericOracleNode struct {
	Kind      string
	Condition *sigma.Condition
	Children  []*numericOracleNode
}

func parseOracleRat(t *testing.T, text string) *big.Rat {
	t.Helper()
	r, ok := new(big.Rat).SetString(text)
	if !ok {
		t.Fatalf("invalid exact number %q", text)
	}
	return r
}

func evalNumericOracle(t *testing.T, n *numericOracleNode, value *big.Rat) bool {
	t.Helper()
	if n == nil {
		t.Fatal("missing expression node")
	}
	switch n.Kind {
	case "condition":
		c := n.Condition
		if c == nil || c.Field != "F" || c.NumberText == "" || c.Negated || c.ValueReference != "" || len(c.Alternatives) != 0 {
			t.Fatalf("unexpected numeric condition %+v", c)
		}
		cmp := value.Cmp(parseOracleRat(t, c.NumberText))
		switch c.Operator {
		case ">":
			return cmp > 0
		case ">=":
			return cmp >= 0
		case "<":
			return cmp < 0
		case "<=":
			return cmp <= 0
		default:
			t.Fatalf("unexpected operator %q", c.Operator)
		}
	case "not":
		if len(n.Children) != 1 {
			t.Fatal("invalid not")
		}
		return !evalNumericOracle(t, n.Children[0], value)
	case "and", "or":
		if len(n.Children) < 2 {
			t.Fatalf("invalid %s node", n.Kind)
		}
		result := n.Kind == "and"
		for _, child := range n.Children {
			v := evalNumericOracle(t, child, value)
			if n.Kind == "and" {
				result = result && v
			} else {
				result = result || v
			}
		}
		return result
	default:
		t.Fatalf("unexpected expression %q", n.Kind)
	}
	return false
}
