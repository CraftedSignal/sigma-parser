package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Independent authored-role expectations for the positive native fact:
//
//   - unquoted !!bool, !!int/!!float, and !!null detection selector keys are
//     rejected; their quoted string spellings are valid selector names.
//   - yaml.v3's unquoted yes/no/on/off selector keys remain strings.
//   - aliases inherit their anchor key tag; YAML merge inheritance and a
//     typed/string key collision preserve the typed rejection.
//   - typed field names, typed RHS values, and unrelated condition/parse
//     failures do not originate from the detection-selector-key branch.
//   - a rule collection's fact is the OR of rule-local facts, while File and
//     FileV2 expose the fact on each rule result.
//   - cancellation/resource aborts expose an atomic generic failure with the
//     positive fact false and omitted from JSON.
//
// Every positive check below first requires the old selector diagnostic and
// checks independently expected surviving conditions. Only then does it check
// the new public fact, so the baseline proves that its proposed producer is
// reachable without consulting candidate output as the expectation.

const detectionKeyFactJSONName = "detection_key_types_rejected"

func detectionKeyFactRule(selector, condition string) string {
	return "title: key type fact\n" +
		"logsource: {category: test}\n" +
		"detection:\n  " + selector + ": {Field: value}\n  condition: '" + condition + "'\n"
}

func detectionKeyFactAssert(t *testing.T, got any, want bool) {
	t.Helper()
	value := reflect.ValueOf(got)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		t.Fatalf("result is not a non-nil pointer: %T", got)
	}
	field := value.Elem().FieldByName("DetectionKeyTypesRejected")
	if !field.IsValid() {
		t.Errorf("%T does not expose DetectionKeyTypesRejected bool", got)
	} else if field.Kind() != reflect.Bool {
		t.Errorf("%T DetectionKeyTypesRejected kind=%s, want bool", got, field.Kind())
	} else if field.Bool() != want {
		t.Errorf("%T DetectionKeyTypesRejected=%v, want %v", got, field.Bool(), want)
	}

	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal %T: %v", got, err)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &object); err != nil {
		t.Fatalf("decode %T JSON %s: %v", got, encoded, err)
	}
	valueJSON, exists := object[detectionKeyFactJSONName]
	if want {
		var actual bool
		if !exists || json.Unmarshal(valueJSON, &actual) != nil || !actual {
			t.Errorf("%T JSON %s, want %s:true", got, encoded, detectionKeyFactJSONName)
		}
	} else if exists {
		t.Errorf("%T JSON %s, want %s omitted", got, encoded, detectionKeyFactJSONName)
	}
}

func detectionKeyFactAssertPositiveParse(t *testing.T, result *ParseResult, survivingConditions int) {
	t.Helper()
	if !strings.Contains(strings.Join(result.Errors, " "), "detection selector") {
		t.Fatalf("legacy selector rejection was not reached: errors=%q", result.Errors)
	}
	if len(result.Conditions) != survivingConditions {
		t.Fatalf("legacy surviving conditions=%+v, want %d", result.Conditions, survivingConditions)
	}
	detectionKeyFactAssert(t, result, true)
}

func detectionKeyFactAssertPositiveSemantic(t *testing.T, result *SemanticQuery, survivingConditions int) {
	t.Helper()
	if !strings.Contains(strings.Join(result.Errors, " "), "detection selector") {
		t.Fatalf("legacy selector rejection was not reached: errors=%q", result.Errors)
	}
	if len(result.Conditions) != survivingConditions {
		t.Fatalf("legacy surviving conditions=%+v, want %d", result.Conditions, survivingConditions)
	}
	detectionKeyFactAssert(t, result, true)
}

func detectionKeyFactAssertNegativeParse(t *testing.T, result *ParseResult) {
	t.Helper()
	if strings.Contains(strings.Join(result.Errors, " "), "detection selector") {
		t.Fatalf("unexpected detection-selector rejection: errors=%q", result.Errors)
	}
	detectionKeyFactAssert(t, result, false)
}

func detectionKeyFactAssertNegativeSemantic(t *testing.T, result *SemanticQuery) {
	t.Helper()
	if strings.Contains(strings.Join(result.Errors, " "), "detection selector") {
		t.Fatalf("unexpected detection-selector rejection: errors=%q", result.Errors)
	}
	detectionKeyFactAssert(t, result, false)
}

func TestDetectionKeyTypesRejectedFactDirectAliasesAndMerges(t *testing.T) {
	for _, tc := range []struct {
		name      string
		selector  string
		condition string
	}{
		{name: "implicit boolean true", selector: "true", condition: "true"},
		{name: "implicit boolean false", selector: "false", condition: "false"},
		{name: "implicit integer", selector: "1", condition: "1"},
		{name: "implicit float", selector: "1.5", condition: "1.5"},
		{name: "implicit null", selector: "null", condition: "null"},
		{name: "explicit boolean tag", selector: "!!bool false", condition: "false"},
		{name: "explicit integer tag", selector: "!!int 2", condition: "2"},
		{name: "explicit null tag", selector: "!!null null", condition: "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := ExtractConditions(detectionKeyFactRule(tc.selector, tc.condition))
			detectionKeyFactAssertPositiveParse(t, result, 0)
		})
	}

	for _, tc := range []struct {
		name, selector, condition string
	}{
		{name: "quoted boolean spelling", selector: "'true'", condition: "true"},
		{name: "quoted integer spelling", selector: "'1'", condition: "1"},
		{name: "quoted null spelling", selector: "'null'", condition: "null"},
		{name: "yaml 1.1 yes remains string", selector: "yes", condition: "yes"},
		{name: "yaml 1.1 no remains string", selector: "no", condition: "no"},
		{name: "yaml 1.1 on remains string", selector: "on", condition: "on"},
		{name: "yaml 1.1 off remains string", selector: "off", condition: "off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := ExtractConditions(detectionKeyFactRule(tc.selector, tc.condition))
			if len(result.Errors) != 0 || len(result.Conditions) != 1 || result.Conditions[0].Field != "Field" || result.Conditions[0].Value != "value" {
				t.Fatalf("authored string selector control changed: errors=%q conditions=%+v", result.Errors, result.Conditions)
			}
			detectionKeyFactAssertNegativeParse(t, result)
		})
	}

	aliasRule := "title: aliased typed selector\nlogsource: {category: test}\n" +
		"selector: &selector true\ndetection:\n  *selector: {Field: value}\n  condition: 'true'\n"
	alias := ExtractConditions(aliasRule)
	detectionKeyFactAssertPositiveParse(t, alias, 0)

	aliasStringRule := "title: aliased string selector\nlogsource: {category: test}\n" +
		"selector: &selector 'true'\ndetection:\n  *selector: {Field: value}\n  condition: 'true'\n"
	aliasString := ExtractConditions(aliasStringRule)
	if len(aliasString.Errors) != 0 || len(aliasString.Conditions) != 1 || aliasString.Conditions[0].Field != "Field" {
		t.Fatalf("string alias control changed: errors=%q conditions=%+v", aliasString.Errors, aliasString.Conditions)
	}
	detectionKeyFactAssertNegativeParse(t, aliasString)

	mergeTyped := "title: inherited typed selector\nlogsource: {category: test}\n" +
		"defaults: &defaults {true: {Field: value}}\ndetection:\n  <<: *defaults\n  condition: 'true'\n"
	merged := ExtractConditions(mergeTyped)
	detectionKeyFactAssertPositiveParse(t, merged, 0)

	mergeString := "title: inherited string selector\nlogsource: {category: test}\n" +
		"defaults: &defaults {'true': {Field: value}}\ndetection:\n  <<: *defaults\n  condition: 'true'\n"
	mergedString := ExtractConditions(mergeString)
	if len(mergedString.Errors) != 0 || len(mergedString.Conditions) != 1 || mergedString.Conditions[0].Field != "Field" {
		t.Fatalf("string merge control changed: errors=%q conditions=%+v", mergedString.Errors, mergedString.Conditions)
	}
	detectionKeyFactAssertNegativeParse(t, mergedString)

	mergeConflict := "title: inherited typed selector conflict\nlogsource: {category: test}\n" +
		"defaults: &defaults {true: {A: x}}\ndetection:\n  <<: *defaults\n  'true': {B: y}\n  condition: 'true'\n"
	conflicted := ExtractConditions(mergeConflict)
	detectionKeyFactAssertPositiveParse(t, conflicted, 0)
}

func TestDetectionKeyTypesRejectedFactOnlyTracksSelectorKeys(t *testing.T) {
	typedField := ExtractConditions("title: typed field\ndetection:\n  selection: {true: value}\n  condition: selection\n")
	if !strings.Contains(strings.Join(typedField.Errors, " "), "field name") || len(typedField.Conditions) != 0 {
		t.Fatalf("expected the unrelated typed-field failure, got errors=%q conditions=%+v", typedField.Errors, typedField.Conditions)
	}
	detectionKeyFactAssertNegativeParse(t, typedField)

	typedRHS := ExtractConditions("title: typed RHS\ndetection:\n  selection: {Field: true}\n  condition: selection\n")
	if len(typedRHS.Errors) != 0 || len(typedRHS.Conditions) != 1 || typedRHS.Conditions[0].BoolValue != "true" {
		t.Fatalf("typed RHS legacy behavior changed: errors=%q conditions=%+v", typedRHS.Errors, typedRHS.Conditions)
	}
	detectionKeyFactAssertNegativeParse(t, typedRHS)

	conditionError := ExtractConditions("title: unrelated condition error\ndetection:\n  selection: {Field: value}\n  condition: selection and\n")
	if len(conditionError.Errors) == 0 || strings.Contains(strings.Join(conditionError.Errors, " "), "detection selector") {
		t.Fatalf("expected only an unrelated condition error, got %q", conditionError.Errors)
	}
	detectionKeyFactAssertNegativeParse(t, conditionError)

	parseError := ExtractConditions("title: malformed YAML\ndetection: [\n")
	if len(parseError.Errors) == 0 || !parseError.ExpressionIncomplete {
		t.Fatalf("expected a generic YAML parse failure, got %+v", parseError)
	}
	detectionKeyFactAssertNegativeParse(t, parseError)
}

func TestDetectionKeyTypesRejectedFactAggregatesRulesAndFiles(t *testing.T) {
	bad := detectionKeyFactRule("true", "true")
	good := detectionKeyFactRule("selection", "selection")
	for _, tc := range []struct {
		name      string
		source    string
		invalidAt int
	}{
		{name: "invalid first", source: bad + "---\n" + good, invalidAt: 0},
		{name: "invalid later", source: good + "---\n" + bad, invalidAt: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed := ExtractConditions(tc.source)
			detectionKeyFactAssertPositiveParse(t, parsed, 1)
			semantic := AnalyzeQuery(tc.source)
			detectionKeyFactAssertPositiveSemantic(t, semantic, 1)

			file := ExtractFile(tc.source)
			if len(file.Rules) != 2 {
				t.Fatalf("legacy File rule ownership changed: errors=%q rules=%d", file.Errors, len(file.Rules))
			}
			for i, rule := range file.Rules {
				want := i == tc.invalidAt
				if want {
					detectionKeyFactAssertPositiveParse(t, rule, 0)
				} else {
					if len(rule.Errors) != 0 || len(rule.Conditions) != 1 {
						t.Fatalf("valid File rule changed: errors=%q conditions=%+v", rule.Errors, rule.Conditions)
					}
					detectionKeyFactAssertNegativeParse(t, rule)
				}
			}
			fileV2 := ExtractFileV2(tc.source)
			if len(fileV2.Rules) != 2 {
				t.Fatalf("legacy FileV2 rule ownership changed: errors=%q rules=%d", fileV2.Errors, len(fileV2.Rules))
			}
			for i, rule := range fileV2.Rules {
				want := i == tc.invalidAt
				if want {
					detectionKeyFactAssertPositiveParse(t, rule, 0)
				} else {
					if len(rule.Errors) != 0 || len(rule.Conditions) != 1 {
						t.Fatalf("valid FileV2 rule changed: errors=%q conditions=%+v", rule.Errors, rule.Conditions)
					}
					detectionKeyFactAssertNegativeParse(t, rule)
				}
			}
		})
	}
}

func TestDetectionKeyTypesRejectedFactContextAndAtomicFailures(t *testing.T) {
	positive := detectionKeyFactRule("true", "true")
	detectionKeyFactAssertPositiveParse(t, ExtractConditionsContext(context.Background(), positive), 0)
	detectionKeyFactAssertPositiveSemantic(t, AnalyzeQueryContext(context.Background(), positive), 0)
	file := ExtractFileContext(context.Background(), positive)
	if len(file.Rules) != 1 {
		t.Fatalf("legacy context File result changed: errors=%q rules=%d", file.Errors, len(file.Rules))
	}
	detectionKeyFactAssertPositiveParse(t, file.Rules[0], 0)
	fileV2 := ExtractFileV2Context(context.Background(), positive)
	if len(fileV2.Rules) != 1 {
		t.Fatalf("legacy context FileV2 result changed: errors=%q rules=%d", fileV2.Errors, len(fileV2.Rules))
	}
	detectionKeyFactAssertPositiveParse(t, fileV2.Rules[0], 0)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceledParse := ExtractConditionsContext(ctx, positive)
	if len(canceledParse.Errors) == 0 || !canceledParse.ExpressionIncomplete || len(canceledParse.Conditions) != 0 {
		t.Fatalf("canceled extraction was not atomic: %+v", canceledParse)
	}
	detectionKeyFactAssertNegativeParse(t, canceledParse)
	canceledSemantic := AnalyzeQueryContext(ctx, positive)
	if len(canceledSemantic.Errors) == 0 || !canceledSemantic.ExpressionIncomplete || len(canceledSemantic.Conditions) != 0 {
		t.Fatalf("canceled semantic extraction was not atomic: %+v", canceledSemantic)
	}
	detectionKeyFactAssertNegativeSemantic(t, canceledSemantic)
	canceledFile := ExtractFileContext(ctx, positive)
	if len(canceledFile.Errors) == 0 || len(canceledFile.Rules) != 0 {
		t.Fatalf("canceled File extraction was not atomic: %+v", canceledFile)
	}
	canceledFileV2 := ExtractFileV2Context(ctx, positive)
	if len(canceledFileV2.Errors) == 0 || len(canceledFileV2.Rules) != 0 {
		t.Fatalf("canceled FileV2 extraction was not atomic: %+v", canceledFileV2)
	}

	limits := defaultParseLimits()
	limits.work = 0
	budgetFailure := guardedWithLimits(context.Background(), positive, limits,
		func(b *parseBudget) *ParseResult { return extractConditionsInternal(positive, b) },
		func(message string) *ParseResult {
			return &ParseResult{ExpressionIncomplete: true, Errors: []string{message}}
		})
	if len(budgetFailure.Errors) == 0 || !budgetFailure.ExpressionIncomplete || len(budgetFailure.Conditions) != 0 {
		t.Fatalf("tiny-work-budget failure was not atomic: %+v", budgetFailure)
	}
	detectionKeyFactAssertNegativeParse(t, budgetFailure)
}
