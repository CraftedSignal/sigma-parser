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
		{"expand|base64offset", "%Servers%"},
		{"expand|utf16le", "%Servers%"},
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
		{"expand|base64", "literal", base64.StdEncoding.EncodeToString([]byte("literal")), true},
		{"expand|base64", "", "", true},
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
	for _, chain := range []string{"utf16be|expand", "utf16|expand", "base64offset|expand", "wide|expand"} {
		r := ExtractConditions(modifierRule("  sel: {Image|"+chain+": '%Servers%'}\n", "sel"))
		if len(r.Errors) != 0 || len(r.Conditions) != 1 || r.Conditions[0].RequiresExpansion {
			t.Errorf("%s should consume the placeholder before expand: %+v", chain, r)
		}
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
