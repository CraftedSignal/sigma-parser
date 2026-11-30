package sigma

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Sigma applies modifiers in authored order. Position modifiers introduce
// wildcards, which cannot be used as field references.
// https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html#value-modifiers
// https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html
func TestFieldReferenceRejectsPositionBeforeReference(t *testing.T) {
	for _, tc := range []struct{ chain, value, condition string }{
		{"contains|fieldref", "Target", "sel"},
		{"startswith|fieldref", "Target", "not sel"},
		{"endswith|fieldref", "'A\\*B'", "sel"},
		{"contains|neq|fieldref", "Target", "sel"},
		{"contains|all|fieldref", "[Target, Other]", "sel"},
		{"contains|expand|fieldref", "'%target%'", "sel"},
	} {
		t.Run(tc.chain, func(t *testing.T) {
			rule := modifierRule("  sel:\n    Field|"+tc.chain+": "+tc.value+"\n", tc.condition)
			for name, result := range map[string]*ParseResult{"extract": ExtractConditions(rule), "extract context": ExtractConditionsContext(context.Background(), rule)} {
				data, err := json.Marshal(result)
				if err != nil {
					t.Fatal(err)
				}
				var decoded ParseResult
				if err = json.Unmarshal(data, &decoded); err != nil {
					t.Fatal(err)
				}
				for _, r := range []*ParseResult{result, &decoded} {
					if !strings.Contains(strings.Join(r.Errors, "; "), "fieldref cannot follow a position modifier") || len(r.Conditions) != 0 || r.Expression != nil {
						t.Errorf("%s: errors=%v conditions=%+v expression=%+v", name, r.Errors, r.Conditions, r.Expression)
					}
				}
			}
			for name, result := range map[string]*SemanticQuery{"analyze": AnalyzeQuery(rule), "analyze context": AnalyzeQueryContext(context.Background(), rule)} {
				data, err := json.Marshal(result)
				if err != nil {
					t.Fatal(err)
				}
				var decoded SemanticQuery
				if err = json.Unmarshal(data, &decoded); err != nil {
					t.Fatal(err)
				}
				for _, r := range []*SemanticQuery{result, &decoded} {
					if !strings.Contains(strings.Join(r.Errors, "; "), "fieldref cannot follow a position modifier") || len(r.Conditions) != 0 || r.Expression != nil {
						t.Errorf("%s: errors=%v conditions=%+v expression=%+v", name, r.Errors, r.Conditions, r.Expression)
					}
				}
			}
		})
	}
}

func TestFieldReferencePositionErrorPreservesPartialResultContract(t *testing.T) {
	for _, condition := range []string{"good or bad", "good and bad", "good or not bad"} {
		rule := modifierRule("  good: {Good: value}\n  bad: {Field|contains|fieldref: Target}\n", condition)
		for name, result := range map[string]*ParseResult{"extract": ExtractConditions(rule), "extract context": ExtractConditionsContext(context.Background(), rule)} {
			if !strings.Contains(strings.Join(result.Errors, "; "), "fieldref cannot follow a position modifier") {
				t.Errorf("%s %s: missing diagnostic: %v", name, condition, result.Errors)
			}
			for _, c := range result.Conditions {
				if c.Field == "Field" {
					t.Errorf("%s %s: fabricated fieldref: %+v", name, condition, c)
				}
			}
			for _, c := range expressionLeaves(result.Expression) {
				if c.Field == "Field" {
					t.Errorf("%s %s: fabricated expression: %+v", name, condition, c)
				}
			}
		}
		for name, result := range map[string]*SemanticQuery{"analyze": AnalyzeQuery(rule), "analyze context": AnalyzeQueryContext(context.Background(), rule)} {
			if !strings.Contains(strings.Join(result.Errors, "; "), "fieldref cannot follow a position modifier") {
				t.Errorf("%s %s: missing diagnostic: %v", name, condition, result.Errors)
			}
			for _, c := range result.Conditions {
				if c.Field == "Field" {
					t.Errorf("%s %s: fabricated fieldref: %+v", name, condition, c)
				}
			}
			for _, c := range expressionLeaves(semanticModifierExpression(result.Expression)) {
				if c.Field == "Field" {
					t.Errorf("%s %s: fabricated expression: %+v", name, condition, c)
				}
			}
			for _, d := range result.Detections {
				for _, c := range d.Conditions {
					if c.Field == "Field" {
						t.Errorf("%s %s: fabricated detection: %+v", name, condition, c)
					}
				}
			}
		}
	}
}

func TestFieldReferenceBeforePositionRemainsSupported(t *testing.T) {
	for _, modifier := range []string{"contains", "startswith", "endswith"} {
		for _, tc := range []struct {
			chain, value, reference string
			expansion               bool
		}{
			{"fieldref|" + modifier, "Target", "Target", false},
			{"fieldref|" + modifier, "'A\\*B'", "A*B", false},
			{"expand|fieldref|" + modifier, "'%target%'", "%target%", true},
		} {
			rule := modifierRule("  sel:\n    Field|"+tc.chain+": "+tc.value+"\n", "sel")
			parsed, semantic := ExtractConditions(rule), AnalyzeQuery(rule)
			if len(parsed.Errors)+len(semantic.Errors) != 0 {
				t.Errorf("%s: %v / %v", tc.chain, parsed.Errors, semantic.Errors)
				continue
			}
			for name, conditions := range map[string][]Condition{"extract": parsed.Conditions, "analyze": semantic.Conditions} {
				if len(conditions) != 1 || conditions[0].Operator != modifier || conditions[0].ValueReference != tc.reference || conditions[0].RequiresExpansion != tc.expansion {
					t.Errorf("%s %s: %+v", name, tc.chain, conditions)
				}
			}
		}
	}
}

func TestFieldReferencePositionFileAndBudgets(t *testing.T) {
	rule := modifierRule("  sel: {Field|contains|fieldref: Target}\n", "sel")
	for name, result := range map[string]*File{"file": ExtractFile(rule), "file context": ExtractFileContext(context.Background(), rule)} {
		data, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var decoded File
		if err = json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		for _, r := range []*File{result, &decoded} {
			if !strings.Contains(strings.Join(r.Errors, "; "), "fieldref cannot follow a position modifier") || len(r.Rules) != 1 || len(r.Rules[0].Conditions) != 0 || r.Rules[0].Expression != nil {
				t.Errorf("%s: %+v", name, r)
			}
		}
	}
	limits := defaultParseLimits()
	limits.work = 1
	result := extractWithTestLimits(rule, limits)
	if !strings.Contains(strings.Join(result.Errors, "; "), "work") || len(result.Conditions) != 0 || result.Expression != nil {
		t.Fatalf("work budget: %+v", result)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	parsed, semantic, file := ExtractConditionsContext(ctx, rule), AnalyzeQueryContext(ctx, rule), ExtractFileContext(ctx, rule)
	if !strings.Contains(strings.Join(parsed.Errors, "; "), "context canceled") || len(parsed.Conditions) != 0 || parsed.Expression != nil {
		t.Errorf("canceled extraction: %+v", parsed)
	}
	if !strings.Contains(strings.Join(semantic.Errors, "; "), "context canceled") || len(semantic.Conditions) != 0 || semantic.Expression != nil {
		t.Errorf("canceled semantic: %+v", semantic)
	}
	if !strings.Contains(strings.Join(file.Errors, "; "), "context canceled") || len(file.Rules) != 0 {
		t.Errorf("canceled file: %+v", file)
	}
}
