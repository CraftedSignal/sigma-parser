package sigma

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestExpansionPlaceholdersRejectValueTransformsInEitherOrder(t *testing.T) {
	for _, tc := range []struct{ modifiers, value string }{
		{"expand|base64", "%Servers%"},
		{"expand|base64", "%审计%"},
		{"expand|base64", "%name with space%"},
		{"expand|base64", "%%Servers%"},
		{"expand|base64", `\%plain%name%`},
		{"expand|base64", `%A%-%审计%`},
		{"expand|base64offset", "%Servers%"},
		{"expand|utf16le", "%Servers%"},
		{"utf16be|expand", "%Servers%"},
		{"utf16|expand", "%Servers%"},
		{"wide|expand", "%Servers%"},
		{"expand|windash", "%Servers%"},
		{"windash|expand", "%/Servers%"},
	} {
		rule := modifierRule("  sel: {Image|"+tc.modifiers+": '"+tc.value+"'}\n", "sel")
		for name, result := range map[string]*ParseResult{
			"extract":         ExtractConditions(rule),
			"extract context": ExtractConditionsContext(context.Background(), rule),
		} {
			if len(result.Errors) == 0 || !strings.Contains(strings.Join(result.Errors, " "), "value-transform") || len(result.Conditions) != 0 || result.Expression != nil {
				t.Errorf("%s accepted %s: %+v", name, tc.modifiers, result)
			}
		}
		for name, result := range map[string]*SemanticQuery{
			"analyze":         AnalyzeQuery(rule),
			"analyze context": AnalyzeQueryContext(context.Background(), rule),
		} {
			if len(result.Errors) == 0 || !strings.Contains(strings.Join(result.Errors, " "), "value-transform") || len(result.Conditions) != 0 || result.Expression != nil {
				t.Errorf("%s accepted %s: %+v", name, tc.modifiers, result)
			}
		}
		for name, file := range map[string]*File{
			"file":         ExtractFile(rule),
			"file context": ExtractFileContext(context.Background(), rule),
		} {
			if len(file.Errors) == 0 || !strings.Contains(strings.Join(file.Errors, " "), "value-transform") || len(file.Rules) != 1 || file.Rules[0].Expression != nil || len(file.Rules[0].Conditions) != 0 {
				t.Errorf("%s accepted %s: %+v", name, tc.modifiers, file)
			}
		}
	}
}

func TestExpansionOrderPreservesRepresentableOperands(t *testing.T) {
	for _, tc := range []struct {
		modifiers, value, expected string
		requiresExpansion          bool
	}{
		{"expand", "%Servers%", "%Servers%", true},
		{"expand|contains", "%Servers%", "%Servers%", true},
		{"contains|expand", "%Servers%", "%Servers%", true},
		{"windash|expand", "%Servers%", "%Servers%", true},
		{"cased|expand", "%Servers%", "%Servers%", true},
		{"expand|cased", "%Servers%", "%Servers%", true},
		{"expand|neq", "%Servers%", "%Servers%", true},
		{"expand|base64", "literal", base64.StdEncoding.EncodeToString([]byte("literal")), false},
		{"expand|base64", "", "", false},
		{"base64|expand", "%Servers%", base64.StdEncoding.EncodeToString([]byte("%Servers%")), false},
	} {
		rule := modifierRule("  sel: {Image|"+tc.modifiers+": '"+tc.value+"'}\n", "sel")
		result := ExtractConditions(rule)
		if len(result.Errors) != 0 || len(result.Conditions) != 1 || result.Conditions[0].RequiresExpansion != tc.requiresExpansion || result.Conditions[0].Value != tc.expected {
			t.Errorf("%s %q: %+v", tc.modifiers, tc.value, result)
			continue
		}
		encoded, err := json.Marshal(result.Conditions[0])
		if err != nil || strings.Contains(string(encoded), `"RequiresExpansion":true`) != tc.requiresExpansion {
			t.Errorf("%s JSON %s: %v", tc.modifiers, encoded, err)
		}
	}
	for _, value := range []string{"%审计%", "%name with space%", "%%Servers%", `\%plain%name%`, `%A%-%审计%`} {
		rule := modifierRule("  sel: {Image|base64|expand: '"+value+"'}\n", "sel")
		want := base64.StdEncoding.EncodeToString([]byte(value))
		for name, result := range map[string]*ParseResult{"extract": ExtractConditions(rule), "extract context": ExtractConditionsContext(context.Background(), rule)} {
			if len(result.Errors) != 0 || len(result.Conditions) != 1 || result.Conditions[0].Value != want || result.Conditions[0].RequiresExpansion {
				t.Errorf("%s base64|expand %q: %+v", name, value, result)
			}
		}
		for name, result := range map[string]*SemanticQuery{"analyze": AnalyzeQuery(rule), "analyze context": AnalyzeQueryContext(context.Background(), rule)} {
			if len(result.Errors) != 0 || len(result.Conditions) != 1 || result.Conditions[0].Value != want || result.Conditions[0].RequiresExpansion {
				t.Errorf("%s base64|expand %q: %+v", name, value, result)
			}
		}
	}
	for _, chain := range []string{"base64offset|expand"} {
		r := ExtractConditions(modifierRule("  sel: {Image|"+chain+": '%Servers%'}\n", "sel"))
		if len(r.Errors) != 0 || len(r.Conditions) != 1 || r.Conditions[0].RequiresExpansion {
			t.Errorf("%s should consume the placeholder before expand: %+v", chain, r)
		}
	}
	mixedRule := modifierRule("  sel: {Image|expand: ['%A%', 'literal']}\n", "sel")
	checkMixed := func(name string, conditions []Condition, errs []string) {
		t.Helper()
		if len(errs) != 0 || len(conditions) != 2 || !conditions[0].RequiresExpansion || conditions[1].RequiresExpansion {
			t.Errorf("%s mixed placeholder metadata: errors=%v conditions=%+v", name, errs, conditions)
			return
		}
		encoded, err := json.Marshal(conditions)
		if err != nil || !strings.Contains(string(encoded), `"RequiresExpansion":true`) {
			t.Errorf("%s mixed JSON %s: %v", name, encoded, err)
		}
	}
	for name, result := range map[string]*ParseResult{"extract": ExtractConditions(mixedRule), "extract context": ExtractConditionsContext(context.Background(), mixedRule)} {
		checkMixed(name, result.Conditions, result.Errors)
	}
	for name, result := range map[string]*SemanticQuery{"analyze": AnalyzeQuery(mixedRule), "analyze context": AnalyzeQueryContext(context.Background(), mixedRule)} {
		checkMixed(name, result.Conditions, result.Errors)
	}
	for name, file := range map[string]*File{"file": ExtractFile(mixedRule), "file context": ExtractFileContext(context.Background(), mixedRule)} {
		if len(file.Errors) != 0 || len(file.Rules) != 1 {
			t.Errorf("%s mixed file: %+v", name, file)
			continue
		}
		checkMixed(name, file.Rules[0].Conditions, file.Errors)
	}
	rule := modifierRule("  sel: {Image|expand|all: ['%A%', '%B%']}\n", "sel")
	result := ExtractConditions(rule)
	if len(result.Errors) != 0 || result.Expression == nil || result.Expression.Kind != ExpressionAnd {
		t.Errorf("expand/all: %+v", result)
	}
}

func TestExpansionTransformChecksRespectBudgetsAndCancellation(t *testing.T) {
	placeholder := "%" + strings.Repeat("A", 512) + "%"
	rule := modifierRule("  sel: {Image|expand|base64: '"+placeholder+"'}\n", "sel")
	limits := defaultParseLimits()
	limits.work = 2_000
	result := extractWithTestLimits(rule, limits)
	if len(result.Errors) == 0 || !strings.Contains(strings.Join(result.Errors, " "), "value-transform") || len(result.Conditions) != 0 || result.Expression != nil {
		t.Fatalf("unsafe chain returned partial output: %+v", result)
	}
	limits.work = 100
	result = extractWithTestLimits(rule, limits)
	if len(result.Errors) == 0 || !strings.Contains(strings.Join(result.Errors, " "), "work") || len(result.Conditions) != 0 || result.Expression != nil {
		t.Fatalf("placeholder scan bypassed work budget: %+v", result)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result = ExtractConditionsContext(ctx, rule)
	if len(result.Errors) == 0 || len(result.Conditions) != 0 || result.Expression != nil {
		t.Fatalf("canceled parse returned partial output: %+v", result)
	}
}
