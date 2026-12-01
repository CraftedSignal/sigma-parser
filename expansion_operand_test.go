package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestExpandPreservesAuthoredScalarAndModifierOrder(t *testing.T) {
	for _, tc := range []struct {
		field, scalar string
		mods          []string
	}{
		{"F|expand", `\%name%`, []string{"expand"}},
		{"F|expand", `\\%name%`, []string{"expand"}},
		{"F|expand", ``, []string{"expand"}},
		{"F|expand", `é\%名%?`, []string{"expand"}},
		{"F|contains|expand|cased", `pre\%plain%name%*`, []string{"contains", "expand", "cased"}},
		{"F|expand|contains", `pre\\%name%?`, []string{"expand", "contains"}},
		{"F|re|i|expand", `\%name%.*`, []string{"re", "i", "expand"}},
		{"F|expand|fieldref", `%name%`, []string{"expand", "fieldref"}},
	} {
		rule := "title: t\nlogsource: {category: process_creation}\ndetection:\n  sel: {" + tc.field + ": '" + tc.scalar + "'}\n  condition: sel\n"
		p, s := ExtractConditions(rule), ExtractFile(rule)
		if len(p.Errors) > 0 || len(s.Errors) > 0 || len(p.Conditions) != 1 || len(s.Rules) != 1 || len(s.Rules[0].Conditions) != 1 {
			t.Fatalf("%s: parse %v / %v", tc.field, p.Errors, s.Errors)
		}
		for _, c := range []Condition{p.Conditions[0], s.Rules[0].Conditions[0]} {
			blob, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			var decoded struct {
				Expansion *struct {
					Source    string   `json:"source"`
					Modifiers []string `json:"modifiers"`
				} `json:"expansion"`
			}
			if err = json.Unmarshal(blob, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Expansion == nil || decoded.Expansion.Source != tc.scalar || !reflect.DeepEqual(decoded.Expansion.Modifiers, tc.mods) {
				t.Fatalf("%s %q lost expansion operand: %s", tc.field, tc.scalar, blob)
			}
			if !c.RequiresExpansion {
				t.Fatalf("legacy RequiresExpansion changed: %+v", c)
			}
		}
	}
}

func TestExpandEscapingDoesNotDeduplicateDistinctAlternatives(t *testing.T) {
	rule := "title: t\nlogsource: {category: process_creation}\ndetection:\n  sel:\n    F|expand:\n      - '\\%name%'\n      - '\\\\%name%'\n  condition: sel\n"
	p, s := ExtractConditions(rule), ExtractFile(rule)
	if len(p.Errors) > 0 || len(s.Errors) > 0 || len(p.Conditions) != 2 || len(s.Rules) != 1 || len(s.Rules[0].Conditions) != 2 {
		t.Fatalf("distinct authored alternatives lost: %+v / %+v", p, s)
	}
	x, _ := json.Marshal(p.Conditions[0])
	y, _ := json.Marshal(p.Conditions[1])
	if string(x) == string(y) {
		t.Fatalf("distinct expansion operands identical: %s", x)
	}
}

func TestExpandCopiesAndLiteralControls(t *testing.T) {
	rule := "title: t\nlogsource: {category: process_creation}\ndetection:\n  sel: {F|contains|expand: '\\\\%name%?'}\n  condition: sel and not sel\n"
	p, s, f := ExtractConditions(rule), AnalyzeQuery(rule), ExtractFile(rule)
	if len(p.Errors)+len(s.Errors)+len(f.Errors) != 0 || len(p.Conditions) != 2 || len(s.Conditions) != 2 || len(f.Rules) != 1 || len(f.Rules[0].Conditions) != 2 {
		t.Fatalf("expansion projections: %+v / %+v / %+v", p, s, f)
	}
	leaf := expressionLeaves(p.Expression)[0]
	semanticLeaf := expressionLeaves(truthSemanticExpression(s.Expression))[0]
	if p.Conditions[0].Expansion == nil || p.Conditions[1].Expansion == nil || leaf.Expansion == nil || semanticLeaf.Expansion == nil || s.Detections[0].Conditions[0].Expansion == nil {
		t.Fatal("missing expansion copies")
	}
	p.Conditions[0].Expansion.Modifiers[0] = "changed"
	if p.Conditions[1].Expansion.Modifiers[0] != "contains" || leaf.Expansion.Modifiers[0] != "contains" {
		t.Fatal("parse expansion copies share modifier storage")
	}
	s.Conditions[0].Expansion.Modifiers[0] = "changed"
	if semanticLeaf.Expansion.Modifiers[0] != "contains" || s.Detections[0].Conditions[0].Expansion.Modifiers[0] != "contains" {
		t.Fatal("semantic expansion copies share modifier storage")
	}
	for _, c := range f.Rules[0].Conditions {
		if c.Expansion == nil || c.Expansion.Source != `\\%name%?` || !reflect.DeepEqual(c.Expansion.Modifiers, []string{"contains", "expand"}) {
			t.Fatalf("file expansion lost: %+v", c)
		}
	}
	literal := ExtractConditions("title: t\nlogsource: {category: process_creation}\ndetection:\n  sel: {F: '%name%'}\n  condition: sel\n")
	if len(literal.Errors) != 0 || len(literal.Conditions) != 1 || literal.Conditions[0].Expansion != nil || literal.Conditions[0].RequiresExpansion {
		t.Fatalf("literal unexpectedly expanded: %+v", literal)
	}
}

func TestExpandOperandsHonorCancellationAndBudgets(t *testing.T) {
	rule := "title: t\nlogsource: {category: process_creation}\ndetection:\n  sel: {F|contains|expand: '\\\\%name%?'}\n  condition: sel\n"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p := ExtractConditionsContext(ctx, rule); len(p.Errors) == 0 || len(p.Conditions) != 0 || p.Expression != nil {
		t.Fatalf("canceled extraction: %+v", p)
	}
	if f := ExtractFileContext(ctx, rule); len(f.Errors) == 0 || len(f.Rules) != 0 {
		t.Fatalf("canceled file: %+v", f)
	}
	for _, kind := range []string{"work", "output bytes", "nodes"} {
		var used parseBudget
		run := func(l parseLimits) *ParseResult {
			return guardedWithLimits(context.Background(), rule, l, func(b *parseBudget) *ParseResult { r := extractConditionsInternal(rule, b); used = *b; return r }, func(message string) *ParseResult { return &ParseResult{Errors: []string{message}} })
		}
		if p := run(defaultParseLimits()); len(p.Errors) != 0 || len(p.Conditions) != 1 || p.Conditions[0].Expansion == nil {
			t.Fatalf("baseline %s: %+v", kind, p)
		}
		limits := defaultParseLimits()
		switch kind {
		case "work":
			limits.work = used.work - 1
		case "output bytes":
			limits.outputBytes = used.outputBytes - 1
		case "nodes":
			limits.nodes = used.nodes - 1
		}
		p := run(limits)
		if len(p.Errors) == 0 || !strings.Contains(strings.Join(p.Errors, " "), kind) || len(p.Conditions) != 0 || p.Expression != nil {
			t.Fatalf("budget %s: %+v", kind, p)
		}
	}
}

func TestExpandProjectionJSONAndNegation(t *testing.T) {
	rule := "title: t\nlogsource: {category: process_creation}\ndetection:\n  sel:\n    F|expand|all:\n      - '\\%name%*x'\n      - '\\\\%name%*x'\n  condition: not sel\n"
	p, s, f := ExtractConditions(rule), AnalyzeQuery(rule), ExtractFile(rule)
	if len(p.Errors)+len(s.Errors)+len(f.Errors) != 0 || len(f.Rules) != 1 {
		t.Fatalf("errors: %+v / %+v / %+v", p.Errors, s.Errors, f.Errors)
	}
	for name, result := range map[string]*ParseResult{"extract": p, "file": f.Rules[0]} {
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var decoded ParseResult
		if err = json.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		leaves := expressionLeaves(decoded.Expression)
		if len(leaves) != 2 || len(decoded.Conditions) != 2 || !decoded.Conditions[0].Negated || !decoded.Conditions[1].Negated {
			t.Fatalf("%s lost negated all: %+v", name, decoded)
		}
		for i, want := range []string{`\%name%*x`, `\\%name%*x`} {
			if leaves[i].Expansion == nil || leaves[i].Expansion.Source != want || !reflect.DeepEqual(leaves[i].Expansion.Modifiers, []string{"expand", "all"}) || leaves[i].WildcardValue == nil {
				t.Fatalf("%s leaf %d lost provenance: %+v", name, i, leaves[i])
			}
		}
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var decoded SemanticQuery
	if err = json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	leaves := expressionLeaves(truthSemanticExpression(decoded.Expression))
	if len(leaves) != 2 || leaves[0].Expansion == nil || leaves[1].Expansion == nil || leaves[0].Expansion.Source == leaves[1].Expansion.Source {
		t.Fatalf("semantic JSON lost authored operands: %+v", decoded)
	}
}

func TestExpandFileSharedBudget(t *testing.T) {
	rule := "title: t\nlogsource: {category: process_creation}\ndetection:\n  sel: {F|contains|expand: '\\\\%name%?'}\n  condition: sel\n"
	var used parseBudget
	run := func(l parseLimits) *File {
		return guardedWithLimits(context.Background(), rule, l, func(b *parseBudget) *File { f := extractFile(rule, b); used = *b; return f }, func(message string) *File { return &File{Errors: []string{message}} })
	}
	base := run(defaultParseLimits())
	if len(base.Errors) != 0 || len(base.Rules) != 1 || base.Rules[0].Conditions[0].Expansion == nil {
		t.Fatalf("file baseline %+v", base)
	}
	for _, tc := range []struct {
		name string
		n    int
		set  func(*parseLimits, int)
	}{{"work", used.work, func(l *parseLimits, n int) { l.work = n }}, {"nodes", used.nodes, func(l *parseLimits, n int) { l.nodes = n }}, {"output bytes", used.outputBytes, func(l *parseLimits, n int) { l.outputBytes = n }}} {
		l := defaultParseLimits()
		tc.set(&l, tc.n-1)
		f := run(l)
		if len(f.Errors) == 0 || !strings.Contains(strings.Join(f.Errors, " "), tc.name) || len(f.Rules) != 0 {
			t.Fatalf("file %s limit: %+v", tc.name, f)
		}
	}
}
