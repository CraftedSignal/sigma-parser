package sigma

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestExpandCannotCombineWithValueTransforms(t *testing.T) {
	transforms := []string{"base64", "base64offset", "utf16", "utf16le", "utf16be", "wide", "windash"}
	for _, transform := range transforms {
		for _, order := range []string{"expand|" + transform, transform + "|expand"} {
			for slashes := 0; slashes <= 5; slashes++ {
				value := strings.Repeat("\\", slashes) + "%Servers%"
				rule := modifierRule("  sel: {Image|"+order+": '"+value+"'}\n", "sel")
				result := ExtractConditions(rule)
				if len(result.Errors) == 0 || !strings.Contains(strings.Join(result.Errors, " "), "expand cannot be combined with value-transform") || len(result.Conditions) != 0 || result.Expression != nil {
					t.Errorf("ExtractConditions accepted %s with %d authored slashes or returned partial output: %+v", order, slashes, result)
				}
				encoded, err := json.Marshal(result)
				if err != nil || strings.Contains(string(encoded), `"Conditions":[{`) {
					t.Errorf("JSON for %s with %d slashes contains conditions: %s (%v)", order, slashes, encoded, err)
				}
				query := AnalyzeQuery(rule)
				if len(query.Errors) == 0 || len(query.Conditions) != 0 || query.Expression != nil {
					t.Errorf("AnalyzeQuery accepted %s with %d authored slashes: %+v", order, slashes, query)
				}
			}
		}
	}
	for _, order := range []string{"expand|base64", "base64|expand"} {
		rule := modifierRule("  sel: {Image|"+order+": ['%A%', 'literal']}\n", "sel")
		if result := ExtractConditions(rule); len(result.Errors) == 0 || len(result.Conditions) != 0 || result.Expression != nil {
			t.Errorf("mixed-list %s returned partial output: %+v", order, result)
		}
		query := AnalyzeQuery(rule)
		if len(query.Errors) == 0 || len(query.Conditions) != 0 || query.Expression != nil {
			t.Errorf("mixed-list AnalyzeQuery %s returned partial output: %+v", order, query)
		}
	}
}

func TestExpandAndNonEncodingModifiersRemainSupported(t *testing.T) {
	for _, modifiers := range []string{"expand", "expand|contains", "contains|expand", "expand|cased", "expand|neq"} {
		rule := modifierRule("  sel: {Image|"+modifiers+": '%Servers%'}\n", "sel")
		result := ExtractConditions(rule)
		if len(result.Errors) != 0 || len(result.Conditions) != 1 || result.Expression == nil || !result.Conditions[0].RequiresExpansion {
			t.Errorf("%s should remain supported: %+v", modifiers, result)
		}
	}
}
