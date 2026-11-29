package sigma

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func binaryOperandFromJSON(t *testing.T, c Condition) (string, string, string) {
	t.Helper()
	encoded, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Binary *struct {
			Base64     string `json:"base64"`
			Operator   string `json:"operator"`
			Transforms string `json:"transforms"`
		} `json:"binary_value"`
	}
	if err := json.Unmarshal(encoded, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.Binary == nil {
		t.Fatalf("missing authoritative binary operand: %s", encoded)
	}
	return wire.Binary.Base64, wire.Binary.Operator, wire.Binary.Transforms
}

func TestUTF16BinaryOperandsSurviveEveryProjection(t *testing.T) {
	for _, tc := range []struct{ mods, value, bytes, operator string }{
		{"utf16", "A", "\xff\xfeA\x00", "="},
		{"utf16le", "é", "\xe9\x00", "="},
		{"utf16be", "é", "\x00\xe9", "="},
		{"utf16le", "😀", "\x3d\xd8\x00\xde", "="},
		{"utf16le", "中", "\x2d\x4e", "="},
		{"utf16le", "", "", "="},
		{"utf16le|contains", "", "", "contains"},
		{"utf16le|contains", "A", "A\x00", "contains"},
		{"utf16be|startswith", "A", "\x00A", "startswith"},
		{"utf16|endswith", "A", "\xff\xfeA\x00", "endswith"},
		{"utf16le", `\*`, "*\x00", "="},
	} {
		t.Run(tc.mods+"/"+tc.value, func(t *testing.T) {
			rule := fmt.Sprintf("title: Bytes\nname: bytes_rule\ndetection:\n  selection:\n    Payload|%s: '%s'\n  condition: selection\n", tc.mods, tc.value)
			var projections [][]Condition
			for _, r := range []*ParseResult{ExtractConditions(rule), ExtractConditionsContext(context.Background(), rule)} {
				if len(r.Errors) != 0 {
					t.Fatal(r.Errors)
				}
				projections = append(projections, r.Conditions, expressionLeaves(r.Expression))
			}
			for _, s := range []*SemanticQuery{AnalyzeQuery(rule), AnalyzeQueryContext(context.Background(), rule)} {
				if len(s.Errors) != 0 || len(s.Detections) != 1 {
					t.Fatalf("semantic %+v", s)
				}
				projections = append(projections, s.Conditions, expressionLeaves(truthSemanticExpression(s.Expression)), s.Detections[0].Conditions)
			}
			for _, source := range []string{rule, rule + "---\ntitle: Correlated\ncorrelation:\n  type: event_count\n  rules: [bytes_rule]\n  timespan: 1h\n  condition: {gte: 2}\n"} {
				for _, f := range []*File{ExtractFile(source), ExtractFileContext(context.Background(), source)} {
					if len(f.Errors) != 0 || len(f.DetectionRules()) != 1 {
						t.Fatalf("file %+v", f)
					}
					r := f.DetectionRules()[0]
					projections = append(projections, r.Conditions, expressionLeaves(r.Expression))
				}
			}
			for _, conditions := range projections {
				if len(conditions) != 1 {
					t.Fatalf("conditions %+v", conditions)
				}
				data, op, transforms := binaryOperandFromJSON(t, conditions[0])
				if data != base64.StdEncoding.EncodeToString([]byte(tc.bytes)) || op != tc.operator || transforms != tc.mods {
					t.Errorf("binary %q %q %q want %x %s %s", data, op, transforms, tc.bytes, tc.operator, tc.mods)
				}
			}
		})
	}
}

func TestBinaryOperandOrderIdentityAndCopies(t *testing.T) {
	// Reference bytes were independently checked with pySigma 2b8f7ede by
	// appending base64 to each terminal encoding chain (wide aliases utf16le).
	for _, tc := range []struct{ mods, want string }{
		{"utf16le", "QQA="}, {"utf16be", "AEE="}, {"utf16", "//5BAA=="},
		{"utf16le|utf16le", "QQAAAA=="},
		{"utf16le|base64|utf16be", "AFEAUQBBAD0="},
	} {
		r := ExtractConditions(modifierRule("  sel: {Payload|"+tc.mods+": A}\n", "sel"))
		if len(r.Errors) != 0 || len(r.Conditions) != 1 || r.Conditions[0].BinaryValue == nil || r.Conditions[0].BinaryValue.Base64 != tc.want {
			t.Fatalf("%s: %+v", tc.mods, r)
		}
	}
	for _, mods := range []string{"utf16|base64", "utf16le|base64offset|contains"} {
		r := ExtractConditions(modifierRule("  sel: {Payload|"+mods+": A}\n", "sel"))
		if len(r.Errors) != 0 || len(r.Conditions) == 0 {
			t.Fatalf("%s: %+v", mods, r)
		}
		for _, c := range r.Conditions {
			if c.BinaryValue != nil {
				t.Errorf("text encoding retained binary role: %+v", c)
			}
		}
	}
	for _, mods := range []string{"utf16|utf16le|base64", "utf16|utf16be|base64", "utf16le|utf16be|base64"} {
		r := ExtractConditions(modifierRule("  sel: {Payload|"+mods+": é}\n", "sel"))
		if len(r.Errors) == 0 || r.Expression != nil || len(r.Conditions) != 0 {
			t.Errorf("invalid intermediate Unicode was silently replaced: %s %+v", mods, r)
		}
	}
	rule := modifierRule("  sel:\n    - {Payload|utf16le: A}\n    - {Payload: \"A\\0\"}\n", "sel")
	r := ExtractConditions(rule)
	if len(r.Errors) != 0 || len(r.Conditions) != 2 || r.Expression == nil || r.Expression.Kind != ExpressionOr || len(r.Expression.Children) != 2 {
		t.Fatalf("mixed roles lost: %+v", r)
	}
	if r.Conditions[0].Value != r.Conditions[1].Value || r.Conditions[0].BinaryValue == nil || r.Conditions[1].BinaryValue != nil {
		t.Fatalf("expected equal legacy bytes with distinct roles: %+v", r.Conditions)
	}
	if len(deduplicateConditions(r.Conditions)) != 2 {
		t.Fatal("binary and plain operands deduplicated")
	}
	r.Conditions[1].LogicalOp = "OR"
	if len(groupORConditions(r.Conditions)) != 2 {
		t.Fatal("binary and plain operands merged")
	}
	original := r.Conditions[0]
	encoded, _ := json.Marshal(original)
	var restored Condition
	if err := json.Unmarshal(encoded, &restored); err != nil || !reflect.DeepEqual(original.BinaryValue, restored.BinaryValue) {
		t.Fatalf("binary JSON identity changed: %v %s", err, encoded)
	}
	if conditionDedupKey(original) != conditionDedupKey(restored) {
		t.Fatal("JSON changed authoritative identity")
	}
	// Independent projected operands may be mutated without modifying siblings.
	r.Conditions[0].BinaryValue.Base64 = "changed"
	if r.Expression.Children[0].Condition.BinaryValue.Base64 == "changed" {
		t.Fatal("flat and tree binary operands alias")
	}
	s := AnalyzeQuery(modifierRule("  sel: {Payload|utf16: A}\n", "sel"))
	s.Conditions[0].BinaryValue.Base64 = "changed"
	if s.Expression.Condition.BinaryValue.Base64 == "changed" || s.Detections[0].Conditions[0].BinaryValue.Base64 == "changed" {
		t.Fatal("semantic projection binary operands alias")
	}
	cloned := cloneExpression(r.Expression)
	cloned.Children[0].Condition.BinaryValue.Base64 = "other"
	if r.Expression.Children[0].Condition.BinaryValue.Base64 == "other" {
		t.Fatal("cloned binary operand aliases original")
	}
}

func TestBinaryOperandBudgetsAndCancellation(t *testing.T) {
	rule := modifierRule("  sel: {Payload|utf16: A}\n", "sel or sel")
	var usedOutput, usedNodes int
	result := guardedWithLimits(context.Background(), rule, defaultParseLimits(), func(b *parseBudget) *ParseResult {
		out := extractConditionsInternal(rule, b)
		usedOutput, usedNodes = b.outputBytes, b.nodes
		return out
	}, func(message string) *ParseResult { return &ParseResult{Errors: []string{message}} })
	if len(result.Errors) != 0 || usedOutput == 0 || usedNodes == 0 {
		t.Fatalf("control %+v", result)
	}
	for _, resource := range []string{"output bytes", "nodes"} {
		limits := defaultParseLimits()
		if resource == "output bytes" {
			limits.outputBytes = usedOutput - 1
		} else {
			limits.nodes = usedNodes - 1
		}
		out := extractWithTestLimits(rule, limits)
		if !strings.Contains(strings.Join(out.Errors, " "), resource) || len(out.Conditions) != 0 || out.Expression != nil {
			t.Fatalf("%s budget exposed partial operand: %+v", resource, out)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, out := range []*ParseResult{ExtractConditionsContext(ctx, rule), {Errors: AnalyzeQueryContext(ctx, rule).Errors}} {
		if len(out.Errors) == 0 || len(out.Conditions) != 0 || out.Expression != nil {
			t.Fatalf("canceled parse: %+v", out)
		}
	}
	// Copy accounting must charge the new payload independently of legacy Value.
	limits := defaultParseLimits()
	limits.outputBytes = 32
	out := guardedWithLimits(context.Background(), "", limits, func(b *parseBudget) *ParseResult {
		b.copyCondition(Condition{BinaryValue: &BinaryOperand{Base64: strings.Repeat("A", 64), Operator: "="}})
		return &ParseResult{}
	}, func(message string) *ParseResult { return &ParseResult{Errors: []string{message}} })
	if len(out.Errors) == 0 {
		t.Fatal("binary payload bypassed copy output budget")
	}
}

func TestBinaryWindashOrderMatchesPySigma(t *testing.T) {
	// Actual pinned pySigma wide|windash|base64 output for 中: UTF16LE first
	// produces -N, then windash expands that transformed text, in this order.
	want := []string{"LU4=", "L04=", "4oCTTg==", "4oCUTg==", "4oCVTg=="}
	r := ExtractConditions(modifierRule("  sel: {Payload|utf16le|windash: 中}\n", "sel"))
	var got []string
	for _, c := range r.Conditions {
		if c.BinaryValue == nil || c.BinaryValue.Transforms != "utf16le|windash" || len(c.Alternatives) != 0 {
			t.Fatalf("lost binary variant role: %+v", c)
		}
		got = append(got, c.BinaryValue.Base64)
	}
	if len(r.Errors) != 0 || !slices.Equal(got, want) {
		t.Fatalf("windash after bytes: %v errors=%v", got, r.Errors)
	}
	reverse := ExtractConditions(modifierRule("  sel: {Payload|windash|utf16le: 中}\n", "sel"))
	if len(reverse.Errors) != 0 || len(reverse.Conditions) != 1 || reverse.Conditions[0].BinaryValue == nil || reverse.Conditions[0].BinaryValue.Base64 != "LU4=" {
		t.Fatalf("modifier order lost: %+v", reverse)
	}
	for _, mods := range []string{"utf16", "utf16le", "wide", "utf16be"} {
		keyword := ExtractConditions(modifierRule("  sel: {'|"+mods+"': A}\n", "sel"))
		if len(keyword.Errors) == 0 || len(keyword.Conditions) != 0 || keyword.Expression != nil {
			t.Fatalf("invented encoded keyword semantics: %s %+v", mods, keyword)
		}
	}
}
