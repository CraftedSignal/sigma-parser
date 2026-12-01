package sigma

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// This matrix uses literal strings and list-linking modifiers, without value
// transformations. It independently
// checks grouping, map/list linking, selector expansion, and eager rejection.
func TestPySigmaConditionStructuralDifferential(t *testing.T) {
	python, pset := os.LookupEnv("SIGMA_PYSIGMA_PYTHON")
	reference, rset := os.LookupEnv("SIGMA_PYSIGMA_PATH")
	if !pset && !rset {
		t.Skip("set SIGMA_PYSIGMA_PYTHON and SIGMA_PYSIGMA_PATH for the pinned local oracle")
	}
	if strings.TrimSpace(python) == "" || strings.TrimSpace(reference) == "" {
		t.Fatal("explicit differential opt-in requires both oracle variables")
	}
	type fixture struct {
		Name          string           `json:"name"`
		Documents     []map[string]any `json:"documents"`
		Structural    bool             `json:"structural"`
		Invalid       bool             `json:"-"`
		Extension     bool             `json:"-"`
		KeywordShapes bool             `json:"keyword_shapes,omitempty"`
	}
	var cases []fixture
	add := func(name string, condition any, invalid, extension bool) {
		cases = append(cases, fixture{name, []map[string]any{{"title": "structural", "logsource": map[string]any{"category": "test"}, "detection": map[string]any{
			"a": map[string]any{"A": "alpha", "B": "beta"}, "b": map[string]any{"C": []string{"gamma", "delta"}}, "c": []string{"one", "two"}, "_private": map[string]any{"Hidden": "secret"}, "condition": condition,
		}}}, true, invalid, extension, false})
	}
	for _, condition := range []string{"a", "b", "c", "a or b and c", "(a or b) and c", "a and not b", "not (a or b)", "1 of them", "all of them", "1 of *", "all of *", "1 of a*", "all of a*", "a or a", "not not a"} {
		add(condition, condition, false, false)
	}
	add("condition list", []string{"a and not b", "c"}, false, false)
	add("map list", "maps and not c", false, false)
	cases[len(cases)-1].Documents[0]["detection"].(map[string]any)["maps"] = []any{map[string]any{"M": "one", "N": "two"}, map[string]any{"P": "three"}}
	for _, condition := range []string{"missing", "a and", "(a or b", "a b", "1 of absent*", "not", "a or )"} {
		add("invalid/"+condition, condition, true, false)
	}
	for _, condition := range []string{"2 of *", "2 of b", "2 of c"} {
		add("extension/"+condition, condition, false, true)
	}
	for _, shape := range []struct {
		name      string
		selection any
	}{
		{"list", []string{"alpha", "beta"}},
		{"all", map[string]any{"|all": []string{"alpha", "beta"}}},
		{"keyword maps", []any{map[string]any{"|all": []string{"alpha", "beta"}}, map[string]any{"|all": []string{"gamma", "delta"}}}},
		{"mixed map", map[string]any{"|all": []string{"alpha", "beta"}, "F": "gamma"}},
		{"mixed list", []any{map[string]any{"|all": []string{"alpha", "beta"}}, map[string]any{"F": "gamma"}}},
	} {
		for _, name := range []string{"s", "_private"} {
			cases = append(cases, fixture{Name: "keyword shape/" + shape.name + "/" + name, Structural: true, KeywordShapes: true, Documents: []map[string]any{{"title": "keyword shape", "logsource": map[string]any{"category": "test"}, "detection": map[string]any{name: shape.selection, "condition": name}}}})
		}
	}
	input, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "testdata/differential/pysigma_reference.py", reference)
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = bytes.NewReader(input)
	stdout, stderr := &pysigmaLimitedOutput{}, &pysigmaLimitedOutput{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("structural oracle: %v\n%s", err, stderr.String())
	}
	type output struct {
		Name     string          `json:"name"`
		Accepted bool            `json:"accepted"`
		Trees    []string        `json:"trees"`
		Keywords map[string]bool `json:"keywords,omitempty"`
	}
	var expected []output
	decoder := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&expected); err != nil {
		t.Fatal(err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		t.Fatalf("oracle response has trailing data: %v", err)
	}
	if len(expected) != len(cases) {
		t.Fatalf("oracle returned %d cases, want %d", len(expected), len(cases))
	}
	for i, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			want := expected[i]
			if want.Name != tc.Name {
				t.Fatalf("case identity %q", want.Name)
			}
			doc, err := yaml.Marshal(tc.Documents[0])
			if err != nil {
				t.Fatal(err)
			}
			got := ExtractConditions(string(doc))
			accepted := len(got.Errors) == 0 && got.Expression != nil
			if tc.Extension {
				if want.Accepted || !accepted {
					t.Fatalf("documented numeric extension: Go accepted=%t errors=%v, pySigma accepted=%t", accepted, got.Errors, want.Accepted)
				}
				return
			}
			if want.Accepted == tc.Invalid {
				t.Fatalf("oracle acceptance=%t, invalid fixture=%t", want.Accepted, tc.Invalid)
			}
			if accepted != want.Accepted {
				t.Fatalf("Go accepted=%t errors=%v, pySigma accepted=%t", accepted, got.Errors, want.Accepted)
			}
			if !accepted {
				return
			}
			if tc.KeywordShapes {
				semantic := AnalyzeQuery(string(doc))
				if len(semantic.Errors) > 0 {
					t.Fatal(semantic.Errors)
				}
				keywords := make(map[string]bool)
				for _, detection := range semantic.Detections {
					keywords[detection.Name] = detection.Keyword
				}
				if !reflect.DeepEqual(keywords, want.Keywords) {
					t.Fatalf("Go keyword shapes=%v, pySigma=%v", keywords, want.Keywords)
				}
			}
			if err := validateStructuralVocabulary(got.Expression); err != nil {
				t.Fatal(err)
			}
			tree := structuralTree(got.Expression)
			expectedTree := structuralGroup("or", want.Trees)
			if tree != expectedTree {
				t.Fatalf("Go structure %s; pySigma %s", tree, expectedTree)
			}
		})
	}
	t.Logf("compared %d eager structural cases (including 3 explicit extension divergences)", len(cases))
}

func structuralGroup(op string, children []string) string {
	sort.Strings(children)
	if len(children) == 1 && op != "not" {
		return children[0]
	}
	return op + "(" + strings.Join(children, ",") + ")"
}

func structuralTree(expr *Expression) string {
	if expr.Kind == ExpressionCondition {
		c := expr.Condition
		values := []string{c.Value}
		if len(c.Alternatives) > 0 {
			values = c.Alternatives
		}
		leaves := make([]string, 0, len(values))
		for _, value := range values {
			leaf, _ := json.Marshal([]string{"eq", c.Field, value})
			leaves = append(leaves, string(leaf))
		}
		tree := structuralGroup("or", leaves)
		if c.Negated {
			return structuralGroup("not", []string{tree})
		}
		return tree
	}
	op := string(expr.Kind)
	children := []string{}
	var appendChild func(*Expression)
	appendChild = func(child *Expression) {
		if op == "or" && child.Kind == ExpressionCondition && len(child.Condition.Alternatives) > 1 && !child.Condition.Negated {
			for _, value := range child.Condition.Alternatives {
				condition := *child.Condition
				condition.Value, condition.Alternatives = value, nil
				children = append(children, structuralTree(&Expression{Kind: ExpressionCondition, Condition: &condition}))
			}
		} else if child.Kind == expr.Kind && (op == "and" || op == "or") {
			for _, nested := range child.Children {
				appendChild(nested)
			}
		} else {
			children = append(children, structuralTree(child))
		}
	}
	for _, child := range expr.Children {
		appendChild(child)
	}
	if op != "and" && op != "or" && op != "not" {
		return fmt.Sprintf("unsupported:%s", op)
	}
	return structuralGroup(op, children)
}

// A whitelist comparison makes new semantic fields fail closed as well. The
// structural oracle must never relabel contains/regex/cased/etc. as equality.
func validateStructuralVocabulary(expr *Expression) error {
	if expr == nil {
		return fmt.Errorf("nil structural expression")
	}
	if expr.Kind == ExpressionCondition {
		if expr.Condition == nil || len(expr.Children) != 0 || expr.Threshold != 0 {
			return fmt.Errorf("malformed structural leaf")
		}
		c := expr.Condition
		operator := "="
		if c.Field == "" {
			operator = "keyword"
		}
		allowed := Condition{Field: c.Field, Operator: operator, Value: c.Value, Alternatives: c.Alternatives}
		if !reflect.DeepEqual(*c, allowed) {
			return fmt.Errorf("unsupported structural leaf semantics: %+v", *c)
		}
		return nil
	}
	if expr.Condition != nil || expr.Threshold != 0 || len(expr.Children) == 0 {
		return fmt.Errorf("malformed structural group")
	}
	switch expr.Kind {
	case ExpressionAnd, ExpressionOr:
	case ExpressionNot:
		if len(expr.Children) != 1 {
			return fmt.Errorf("structural NOT requires one child")
		}
	default:
		return fmt.Errorf("unsupported structural kind %q", expr.Kind)
	}
	for _, child := range expr.Children {
		if err := validateStructuralVocabulary(child); err != nil {
			return err
		}
	}
	return nil
}

func TestStructuralVocabularyRejectsUnsupportedSemantics(t *testing.T) {
	base := Condition{Field: "F", Operator: "=", Value: "literal"}
	leaf := func(c Condition) *Expression { return &Expression{Kind: ExpressionCondition, Condition: &c} }
	if err := validateStructuralVocabulary(leaf(base)); err != nil {
		t.Fatal(err)
	}
	keyword := Condition{Operator: "keyword", Value: "literal"}
	if err := validateStructuralVocabulary(leaf(keyword)); err != nil {
		t.Fatal(err)
	}
	for _, operator := range []string{"contains", "matches", "exists", "keyword"} {
		c := base
		c.Operator = operator
		if validateStructuralVocabulary(leaf(c)) == nil {
			t.Fatalf("accepted field operator %s", operator)
		}
	}
	keyword.Operator = "="
	if validateStructuralVocabulary(leaf(keyword)) == nil {
		t.Fatal("accepted equality as keyword")
	}
	// Cover every semantic flag, including newly added fields automatically.
	typ := reflect.TypeOf(base)
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if name == "Field" || name == "Operator" || name == "Value" || name == "Alternatives" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			c := base
			field := reflect.ValueOf(&c).Elem().Field(i)
			switch field.Kind() {
			case reflect.Bool:
				field.SetBool(true)
			case reflect.String:
				field.SetString("unsupported")
			case reflect.Int:
				field.SetInt(1)
			case reflect.Pointer:
				field.Set(reflect.New(field.Type().Elem()))
			default:
				t.Fatalf("add guard fixture for %s", name)
			}
			if validateStructuralVocabulary(leaf(c)) == nil {
				t.Fatalf("accepted unsupported %s", name)
			}
		})
	}
	for _, expr := range []*Expression{nil, {Kind: ExpressionCondition}, {Kind: ExpressionThreshold, Threshold: 2}, {Kind: ExpressionNot, Children: []*Expression{leaf(base), leaf(base)}}} {
		if validateStructuralVocabulary(expr) == nil {
			t.Fatalf("accepted malformed/unsupported tree %+v", expr)
		}
	}
}
