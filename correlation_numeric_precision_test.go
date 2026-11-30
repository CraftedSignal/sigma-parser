package sigma

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCorrelationThresholdPreservesExactDecimal(t *testing.T) {
	const authored = "10000000000000001e-16"
	file := ExtractFile(`title: Average threshold
correlation:
    type: value_avg
    rules: [rule]
    timespan: 1h
    condition:
        field: amount
        gt: ` + authored + `
---
name: rule
detection:
    selection: {x: y}
    condition: selection
`)
	if len(file.Errors) != 0 || len(file.Correlations) != 1 {
		t.Fatalf("unexpected parse result: %+v", file)
	}
	condition := file.Correlations[0].Conditions[0]
	if condition.NumberText != authored {
		t.Fatalf("exact threshold = %q, want %q", condition.NumberText, authored)
	}
	if condition.Value != 1 {
		t.Fatalf("legacy float threshold = %.17g, want nearest float64 1", condition.Value)
	}
	if !strings.Contains(strings.Join(file.Warnings, " "), "differs from Value's decimal projection") {
		t.Fatalf("precision-changing decimal threshold did not warn legacy consumers: %v", file.Warnings)
	}
	encoded, err := json.Marshal(condition)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"number_text":"`+authored+`"`) {
		t.Fatalf("JSON omitted exact threshold: %s", encoded)
	}
}

func TestCorrelationThresholdNumericForms(t *testing.T) {
	for _, tc := range []struct {
		name, typ, text, want string
	}{
		{"integer", "event_count", "42", "42"},
		{"exponent", "value_sum", "1.25e2", "125"},
		{"non-decimal YAML integer", "value_avg", "0x10", "16"},
		{"temporal", "temporal", "1.5", "15e-1"},
		{"fractional spelling remains decimal", "value_avg", "9007199254740993.0", "9007199254740993"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			field := ""
			if strings.HasPrefix(tc.typ, "value_") {
				field = "        field: amount\n"
			}
			source := `title: Numeric threshold
correlation:
    type: ` + tc.typ + `
    rules: [rule]
    timespan: 1h
    condition:
` + field + `        gte: ` + tc.text + `
---
name: rule
detection:
    selection: {x: y}
    condition: selection
`
			file := ExtractFile(source)
			if len(file.Errors) != 0 || len(file.Correlations) != 1 || len(file.Correlations[0].Conditions) != 1 {
				t.Fatalf("unexpected parse result: %+v", file)
			}
			if got := file.Correlations[0].Conditions[0].NumberText; got != tc.want {
				t.Fatalf("exact threshold = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCorrelationThresholdAliasAndQuotedNumber(t *testing.T) {
	const tail = `
---
name: rule
detection:
    selection: {x: y}
    condition: selection
`
	aliased := ExtractFile(`title: Aliased threshold
correlation:
    type: value_avg
    rules: [rule]
    timespan: 1h
    condition:
        field: amount
        gt: &threshold 1.0000000000000001
        lte: *threshold
` + tail)
	if len(aliased.Errors) != 0 || len(aliased.Correlations) != 1 {
		t.Fatalf("aliased numeric thresholds rejected: %+v", aliased)
	}
	for _, condition := range aliased.Correlations[0].Conditions {
		if condition.NumberText != "10000000000000001e-16" {
			t.Errorf("alias exact threshold = %q", condition.NumberText)
		}
	}

	quoted := ExtractFile(`title: Quoted threshold
correlation:
    type: value_avg
    rules: [rule]
    timespan: 1h
    condition:
        field: amount
        gt: "1.25"
` + tail)
	if len(quoted.Errors) == 0 || len(quoted.Correlations) != 0 {
		t.Fatalf("quoted string threshold silently accepted: %+v", quoted)
	}
}

func TestCorrelationThresholdRejectsRepeatedComparison(t *testing.T) {
	file := ExtractFile(`title: Repeated threshold
correlation:
    type: value_avg
    rules: [rule]
    timespan: 1h
    condition:
        field: amount
        gt: 1
        gt: 2
---
name: rule
detection:
    selection: {x: y}
    condition: selection
`)
	if len(file.Errors) == 0 || len(file.Correlations) != 0 {
		t.Fatalf("repeated comparison silently accepted: %+v", file)
	}
}

func TestCorrelationThresholdRejectsNonFiniteNumbers(t *testing.T) {
	for _, value := range []string{".inf", "-.inf", ".nan", "1e9999"} {
		source := `title: Invalid threshold
correlation:
    type: value_avg
    rules: [rule]
    timespan: 1h
    condition:
        field: amount
        gt: ` + value + `
---
name: rule
detection:
    selection: {x: y}
    condition: selection
`
		file := ExtractFile(source)
		if len(file.Errors) == 0 || len(file.Correlations) != 0 {
			t.Errorf("non-finite threshold %q silently accepted: %+v", value, file)
		}
	}
}

func TestExplicitFloatTagPreservesFloatClassification(t *testing.T) {
	for _, value := range []string{"!!float '9007199254740993'", "!!float 9007199254740993"} {
		source := `title: Explicit float threshold
correlation:
    type: event_count
    rules: [rule]
    timespan: 1h
    condition:
        gte: ` + value + `
---
name: rule
detection:
    selection: {x: y}
    condition: selection
`
		file := ExtractFile(source)
		if len(file.Errors) != 0 || len(file.Correlations) != 1 {
			t.Errorf("explicit float %q was rejected: %+v", value, file)
			continue
		}
		condition := file.Correlations[0].Conditions[0]
		if condition.NumberText != "9007199254740993" || condition.Value != 9007199254740992 {
			t.Errorf("explicit float %q lost exact or compatibility value: %+v", value, condition)
		}
		if !strings.Contains(strings.Join(file.Warnings, " "), "decimal projection") {
			t.Errorf("explicit float %q omitted the precision warning: %v", value, file.Warnings)
		}
	}
}
