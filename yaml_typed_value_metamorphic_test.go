package sigma

import (
	"reflect"
	"testing"
)

type typedValueFingerprint struct {
	Field        string
	Operator     string
	Value        string
	NumberText   string
	BoolValue    string
	NullTest     bool
	Negated      bool
	Alternatives []string
}

type typedExpressionFingerprint struct {
	Kind      ExpressionKind
	Condition *typedValueFingerprint
	Threshold int
	Children  []typedExpressionFingerprint
}

type typedQueryFingerprint struct {
	Conditions []typedValueFingerprint
	Expression *typedExpressionFingerprint
}

func TestMixedTypedValuesAreStableAcrossYAMLRepresentations(t *testing.T) {
	fixtures := []struct {
		name string
		rule string
	}{
		{
			name: "flow sequence",
			rule: typedValueRule(`Flag: [42, true, '42', 'true']`),
		},
		{
			name: "block sequence",
			rule: typedValueRule("Flag:\n      - 42\n      - true\n      - '42'\n      - 'true'"),
		},
		{
			name: "scalar aliases and selection map merge",
			rule: `title: typed values
logsource: {category: test}
number: &number 42
boolean: &boolean true
number_text: &number_text '42'
boolean_text: &boolean_text 'true'
defaults: &defaults
  Flag: [*number, *boolean, *number_text, *boolean_text]
detection:
  selection:
    <<: *defaults
  condition: selection
`,
		},
	}

	var want typedQueryFingerprint
	for i, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			parsed := ExtractConditions(fixture.rule)
			if len(parsed.Errors) != 0 {
				t.Fatalf("ExtractConditions: %v", parsed.Errors)
			}
			assertMixedTypedConditions(t, "ExtractConditions", parsed.Conditions, parsed.Expression)
			parsedFingerprint := fingerprintTypedParse(parsed)

			semantic := AnalyzeQuery(fixture.rule)
			if len(semantic.Errors) != 0 || len(semantic.Detections) != 1 {
				t.Fatalf("AnalyzeQuery: %+v", semantic)
			}
			assertMixedTypedConditions(t, "AnalyzeQuery", semantic.Conditions, semanticModifierExpression(semantic.Expression))
			assertMixedTypedConditions(t, "AnalyzeQuery detection", semantic.Detections[0].Conditions, semanticModifierExpression(semantic.Expression))
			semanticFingerprint := fingerprintTypedSemantic(semantic)
			if !reflect.DeepEqual(parsedFingerprint, semanticFingerprint) {
				t.Fatalf("public API projections differ: ExtractConditions=%+v AnalyzeQuery=%+v", parsedFingerprint, semanticFingerprint)
			}
			if i == 0 {
				want = parsedFingerprint
				return
			}
			if !reflect.DeepEqual(parsedFingerprint, want) {
				t.Fatalf("YAML representation changed typed semantics: got=%+v want=%+v", parsedFingerprint, want)
			}
		})
	}
}

func TestMixedTypedValueFingerprintDetectsChangedScalarType(t *testing.T) {
	base := ExtractConditions(typedValueRule(`Flag: [42, true, '42', 'true']`))
	changed := ExtractConditions(typedValueRule(`Flag: [42, true, 42, 'true']`))
	if len(base.Errors) != 0 || len(changed.Errors) != 0 {
		t.Fatalf("negative control should parse: base=%v changed=%v", base.Errors, changed.Errors)
	}
	if reflect.DeepEqual(fingerprintTypedParse(base), fingerprintTypedParse(changed)) {
		t.Fatal("fingerprint failed to detect a quoted string changed to a numeric scalar")
	}
}

func typedValueRule(selection string) string {
	return "title: typed values\nlogsource: {category: test}\ndetection:\n  selection:\n    " + selection + "\n  condition: selection\n"
}

func assertMixedTypedConditions(t *testing.T, name string, conditions []Condition, expression *Expression) {
	t.Helper()
	want := []typedValueFingerprint{
		{Field: "Flag", Operator: "=", Value: "42", NumberText: "42"},
		{Field: "Flag", Operator: "=", Value: "true", BoolValue: "true"},
		{Field: "Flag", Operator: "=", Value: "42", Alternatives: []string{"42", "true"}},
	}
	if got := fingerprintTypedConditions(conditions); !reflect.DeepEqual(got, want) {
		t.Fatalf("%s lost scalar type or authored order: got=%+v want=%+v raw=%+v leaves=%+v", name, got, want, conditions, expressionLeaves(expression))
	}
	if expression == nil || expression.Kind != ExpressionOr || len(expression.Children) != len(want) {
		t.Fatalf("%s lost OR grouping: %+v", name, expression)
	}
	if got := fingerprintTypedExpression(expression); !reflect.DeepEqual(got, typedExpressionFingerprint{Kind: ExpressionOr, Children: []typedExpressionFingerprint{
		{Kind: ExpressionCondition, Condition: &want[0]},
		{Kind: ExpressionCondition, Condition: &want[1]},
		{Kind: ExpressionCondition, Condition: &want[2]},
	}}) {
		t.Fatalf("%s expression leaves changed: %+v", name, got)
	}
}

func fingerprintTypedConditions(conditions []Condition) []typedValueFingerprint {
	result := make([]typedValueFingerprint, len(conditions))
	for i, condition := range conditions {
		result[i] = fingerprintTypedCondition(condition)
	}
	return result
}

func fingerprintTypedCondition(condition Condition) typedValueFingerprint {
	return typedValueFingerprint{
		Field: condition.Field, Operator: condition.Operator, Value: condition.Value,
		NumberText: condition.NumberText, BoolValue: condition.BoolValue,
		NullTest: condition.NullTest, Negated: condition.Negated, Alternatives: condition.Alternatives,
	}
}

func fingerprintTypedExpression(expression *Expression) typedExpressionFingerprint {
	fingerprint := typedExpressionFingerprint{Kind: expression.Kind, Threshold: expression.Threshold}
	if expression.Condition != nil {
		condition := fingerprintTypedCondition(*expression.Condition)
		fingerprint.Condition = &condition
	}
	if len(expression.Children) == 0 {
		return fingerprint
	}
	fingerprint.Children = make([]typedExpressionFingerprint, len(expression.Children))
	for i, child := range expression.Children {
		fingerprint.Children[i] = fingerprintTypedExpression(child)
	}
	return fingerprint
}

func fingerprintTypedParse(parsed *ParseResult) typedQueryFingerprint {
	var expression *typedExpressionFingerprint
	if parsed.Expression != nil {
		value := fingerprintTypedExpression(parsed.Expression)
		expression = &value
	}
	return typedQueryFingerprint{Conditions: fingerprintTypedConditions(parsed.Conditions), Expression: expression}
}

func fingerprintTypedSemantic(semantic *SemanticQuery) typedQueryFingerprint {
	var expression *typedExpressionFingerprint
	if semantic.Expression != nil {
		value := fingerprintTypedSemanticExpression(semantic.Expression)
		expression = &value
	}
	return typedQueryFingerprint{Conditions: fingerprintTypedConditions(semantic.Conditions), Expression: expression}
}

func fingerprintTypedSemanticExpression(expression *SemanticExpression) typedExpressionFingerprint {
	fingerprint := typedExpressionFingerprint{Kind: expression.Kind, Threshold: expression.Threshold}
	if expression.Condition != nil {
		condition := fingerprintTypedCondition(*expression.Condition)
		fingerprint.Condition = &condition
	}
	if len(expression.Children) == 0 {
		return fingerprint
	}
	fingerprint.Children = make([]typedExpressionFingerprint, len(expression.Children))
	for i, child := range expression.Children {
		fingerprint.Children[i] = fingerprintTypedSemanticExpression(child)
	}
	return fingerprint
}
