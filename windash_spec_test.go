package sigma

import (
	"context"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
)

func TestWindashSpecChainingAndWildcardBoundaries(t *testing.T) {
	for _, mods := range []string{"windash|base64", "base64|windash"} {
		leaves := expressionLeaves(mustFieldExpression(t, "F|"+mods, "x-y"))
		got := conditionValues(leaves[0])
		want := []string{base64.StdEncoding.EncodeToString([]byte("x-y"))}
		if mods == "windash|base64" {
			want = nil
			for _, r := range windashVariants {
				want = append(want, base64.StdEncoding.EncodeToString([]byte("x"+string(r)+"y")))
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %q want %q", mods, got, want)
		}
	}
	r := ExtractConditions(modifierRule("  sel: {F|windash|contains: 'x-?/-'}\n", "sel"))
	if len(r.Errors) != 0 || len(r.Conditions) != 125 {
		t.Fatalf("wildcard permutations: %d errors %v", len(r.Conditions), r.Errors)
	}
	for _, c := range r.Conditions {
		if c.WildcardValue == nil {
			t.Fatal("lost wildcard operand")
		}
	}
}

func TestWindashSpecExpansionExhaustionHasNoPartialSemantics(t *testing.T) {
	input := modifierRule("  sel: {F|windash: '"+strings.Repeat("x/", 100)+"'}\n", "sel")
	r := ExtractConditions(input)
	if len(r.Errors) == 0 || len(r.Conditions) != 0 || r.Expression != nil {
		t.Fatalf("unbounded expansion or partial result: %+v", r)
	}
	for _, resource := range []string{"variants", "output bytes", "work"} {
		limits := defaultParseLimits()
		switch resource {
		case "variants":
			limits.variants = 4
		case "output bytes":
			limits.outputBytes = 16
		case "work":
			limits.work = 150
		}
		r := extractWithTestLimits(modifierRule("  sel: {F|windash: 'x/y'}\n", "sel"), limits)
		if !strings.Contains(strings.Join(r.Errors, " "), resource) || len(r.Conditions) != 0 || r.Expression != nil {
			t.Fatalf("%s: %+v", resource, r)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r = ExtractConditionsContext(ctx, input)
	if !strings.Contains(strings.Join(r.Errors, " "), "context canceled") || len(r.Conditions) != 0 || r.Expression != nil {
		t.Fatalf("canceled expansion: %+v", r)
	}
}
