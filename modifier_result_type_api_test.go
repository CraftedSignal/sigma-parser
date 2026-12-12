package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

type modifierResultAPIView struct {
	Errors               []string
	Conditions           []Condition
	Expression           json.RawMessage
	ExpressionIncomplete bool
	// Legacy extraction and semantic JSON use different published spellings.
	SemanticIncomplete bool `json:"expression_incomplete"`
	Rules              []*modifierResultAPIView
}

func TestModifierResultRolesAcrossAPIsAndJSON(t *testing.T) {
	for _, tc := range []struct {
		entry string
		valid bool
		want  Condition
	}{
		{entry: "Timestamp|hour|cased: 12"},
		{entry: "Timestamp|cased|hour: 12"},
		{entry: "Timestamp|cased|gt: 12"},
		{entry: "Timestamp|fieldref|gt|cased: Other"},
		{entry: "Timestamp|hour|gte: 12", valid: true, want: Condition{Field: "Timestamp", Operator: ">=", Value: "12", NumberText: "12", DatePart: "hour"}},
		{entry: "Timestamp|cased: 12", valid: true, want: Condition{Field: "Timestamp", Operator: "=", Value: "12", NumberText: "12", CaseSensitive: true}},
		{entry: "Timestamp|cased: true", valid: true, want: Condition{Field: "Timestamp", Operator: "=", Value: "true", BoolValue: "true", CaseSensitive: true}},
		{entry: "Timestamp|cased: text", valid: true, want: Condition{Field: "Timestamp", Operator: "=", Value: "text", CaseSensitive: true}},
		{entry: "Timestamp|fieldref|cased: Other", valid: true, want: Condition{Field: "Timestamp", Operator: "=", Value: "Other", ValueReference: "Other", CaseSensitive: true}},
	} {
		rule := modifierRule("  sel: {"+tc.entry+"}\n", "sel")
		ctx := context.Background()
		for api, result := range map[string]any{
			"extract": ExtractConditions(rule), "extract context": ExtractConditionsContext(ctx, rule),
			"semantic": AnalyzeQuery(rule), "semantic context": AnalyzeQueryContext(ctx, rule),
			"file": ExtractFile(rule), "file context": ExtractFileContext(ctx, rule),
			"file v2": ExtractFileV2(rule), "file v2 context": ExtractFileV2Context(ctx, rule),
		} {
			t.Run(tc.entry+"/"+api, func(t *testing.T) {
				check := func(value any) {
					raw, err := json.Marshal(value)
					if err != nil {
						t.Fatal(err)
					}
					var view modifierResultAPIView
					if err = json.Unmarshal(raw, &view); err != nil {
						t.Fatal(err)
					}
					if (len(view.Errors) == 0) != tc.valid {
						t.Fatalf("expected valid=%t, errors=%v", tc.valid, view.Errors)
					}
					if strings.HasPrefix(api, "file") {
						if len(view.Rules) != 1 || view.Rules[0] == nil {
							t.Fatalf("expected one owned detection rule: %s", raw)
						}
						view = *view.Rules[0]
					}
					hasExpression := len(view.Expression) != 0 && string(view.Expression) != "null"
					incomplete := view.ExpressionIncomplete || view.SemanticIncomplete
					if !tc.valid {
						if len(view.Errors) == 0 || !strings.Contains(strings.Join(view.Errors, " "), "modifier") || hasExpression || !incomplete || len(view.Conditions) != 0 {
							t.Fatalf("invalid numeric/case chain gained authoritative predicates: %s", raw)
						}
						return
					}
					if len(view.Errors) != 0 || !hasExpression || incomplete || len(view.Conditions) != 1 {
						t.Fatalf("valid control lost its predicate: %s", raw)
					}
					c := view.Conditions[0]
					if c.Field != tc.want.Field || c.Operator != tc.want.Operator || c.Value != tc.want.Value || c.NumberText != tc.want.NumberText || c.BoolValue != tc.want.BoolValue || c.ValueReference != tc.want.ValueReference || c.DatePart != tc.want.DatePart || c.CaseSensitive != tc.want.CaseSensitive {
						t.Fatalf("valid control metadata: got %+v, want %+v", c, tc.want)
					}
				}
				check(result)
				raw, err := json.Marshal(result)
				if err != nil {
					t.Fatal(err)
				}
				decoded := reflect.New(reflect.TypeOf(result).Elem()).Interface()
				if err = json.Unmarshal(raw, decoded); err != nil {
					t.Fatal(err)
				}
				check(decoded)
			})
		}
	}
}
