package sigma

import (
	"encoding/json"
	"reflect"
	"testing"
)

// Sigma's Keywords search example uses a modifier-only mapping for keyword AND:
// https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html#keywords-search
func TestKeywordDetectionShapeFollowsResolvedFields(t *testing.T) {
	for _, tc := range []struct {
		name, selection string
		keyword         bool
	}{
		{"ordinary list", "[alpha, beta]", true},
		{"official keyword AND", "{'|all': [alpha, beta]}", true},
		{"keyword regex", "{'|re|i': 'alpha'}", true},
		{"keyword maps", "[{'|all': [alpha, beta]}, {'|re': gamma}]", true},
		{"mixed map", "{'|all': [alpha, beta], F: gamma}", false},
		{"mixed list", "[{'|all': [alpha, beta]}, {F: gamma}]", false},
		{"named fields", "{F: [alpha, beta]}", false},
		{"field reference", "{F|fieldref: Other}", false},
	} {
		for _, name := range []string{"selection", "_private"} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				rule := "detection:\n  " + name + ": " + tc.selection + "\n  condition: " + name + "\n"
				extracted, semantic := ExtractConditions(rule), AnalyzeQuery(rule)
				if len(extracted.Errors)+len(semantic.Errors) > 0 {
					t.Fatalf("errors=%v/%v", extracted.Errors, semantic.Errors)
				}
				if len(semantic.Detections) != 1 || semantic.Detections[0].Keyword != tc.keyword {
					t.Fatalf("keyword=%+v want %t", semantic.Detections, tc.keyword)
				}
				if !reflect.DeepEqual(extracted.Conditions, semantic.Conditions) || !reflect.DeepEqual(extracted.Expression, truthSemanticExpression(semantic.Expression)) {
					t.Fatal("keyword classification changed predicate semantics")
				}
				for _, condition := range semantic.Detections[0].Conditions {
					if tc.keyword && condition.Field != "" {
						t.Fatal("keyword includes a named field")
					}
				}
				encoded, err := json.Marshal(semantic)
				if err != nil {
					t.Fatal(err)
				}
				var decoded SemanticQuery
				if err := json.Unmarshal(encoded, &decoded); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(decoded.Detections, semantic.Detections) {
					t.Fatalf("JSON lost keyword shape: %s", encoded)
				}
			})
		}
	}
}

func TestInvalidDetectionShapesAreNotKeyword(t *testing.T) {
	for _, raw := range []any{nil, []any{}, orderedMap{}, orderedMap{{key: "", value: "alpha"}}, orderedMap{{key: "|all", value: "alpha"}}, orderedMap{{key: "|unknown", value: "alpha"}}, orderedMap{{key: "|fieldref", value: "Other"}}, orderedMap{{key: "|all", value: []any{"alpha", "beta"}}, {key: "F|unknown", value: "gamma"}}} {
		item, errors := resolveDetectionEntry("invalid", raw)
		if len(errors) == 0 || item.isKeyword {
			t.Fatalf("invalid/partial detection marked keyword: raw=%#v item=%+v errors=%v", raw, item, errors)
		}
	}
}
