package sigma_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	sigma "github.com/craftedsignal/sigma-parser"
)

const timeframeRulePrefix = "title: timeframe type\ndetection:\n  selection: {EventID: 1}\n"

func timeframeRule(value, condition string) string {
	return timeframeRulePrefix + "  timeframe: " + value + "\n  condition: " + condition + "\n"
}

func assertInvalidTimeframeAcrossPublicAPIs(t *testing.T, rule string) {
	t.Helper()
	check := func(name string, errors []string, timeframe string) {
		t.Helper()
		joined := strings.Join(errors, "; ")
		if !strings.Contains(joined, "detection.timeframe") || !strings.Contains(joined, "must be a string") {
			t.Errorf("%s errors = %q; want authored timeframe type error", name, errors)
		}
		if timeframe != "" {
			t.Errorf("%s timeframe = %q; want no consumable timeframe", name, timeframe)
		}
	}
	checkFile := func(name string, file *sigma.File) {
		t.Helper()
		check(name, file.Errors, "")
		if len(file.Rules) != 0 || len(file.Correlations) != 0 {
			t.Errorf("%s returned consumable rules or correlations: %+v", name, file)
		}
	}

	plain := sigma.ExtractConditions(rule)
	check("ExtractConditions", plain.Errors, plain.Timeframe)
	if !plain.ExpressionIncomplete || plain.Expression != nil || len(plain.Conditions) != 0 {
		t.Errorf("ExtractConditions leaked semantics: %+v", plain)
	}
	checkFile("ExtractFile", sigma.ExtractFile(rule))
	semantic := sigma.AnalyzeQuery(rule)
	check("AnalyzeQuery", semantic.Errors, semantic.Timeframe)
	if !semantic.ExpressionIncomplete || semantic.Expression != nil || len(semantic.Conditions) != 0 {
		t.Errorf("AnalyzeQuery leaked semantics: %+v", semantic)
	}
	ctx := context.Background()
	withContext := sigma.ExtractConditionsContext(ctx, rule)
	check("ExtractConditionsContext", withContext.Errors, withContext.Timeframe)
	checkFile("ExtractFileContext", sigma.ExtractFileContext(ctx, rule))
	semanticContext := sigma.AnalyzeQueryContext(ctx, rule)
	check("AnalyzeQueryContext", semanticContext.Errors, semanticContext.Timeframe)
}

func TestPublicAPIsRejectAuthoredNonStringTimeframes(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"integer", "60"},
		{"float", "1.5"},
		{"boolean", "true"},
		{"null", "null"},
		{"empty YAML value", ""},
		{"sequence", "[5m]"},
		{"mapping", "{duration: 5m}"},
		{"binary", "!!binary MWg="},
		{"custom", "!custom 1h"},
		{"timestamp", "2020-01-01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertInvalidTimeframeAcrossPublicAPIs(t, timeframeRule(tc.value, "selection"))
		})
	}
}

func TestPublicAPIsRejectNonStringTimeframeAcrossRoutes(t *testing.T) {
	for _, tc := range []struct{ name, rule string }{
		{"alias", "duration: &numeric 60\n" + timeframeRulePrefix + "  timeframe: *numeric\n  condition: selection\n"},
		{"global", "action: global\ndetection:\n  timeframe: 60\n---\n" + timeframeRulePrefix + "  condition: selection\n"},
		{"repeat", timeframeRule("5m", "selection") + "---\naction: repeat\ndetection:\n  timeframe: 60\n"},
		{"aggregation", timeframeRule("60", "selection | count() > 1")},
		{"near", "title: near\ndetection:\n  selection: {EventID: 1}\n  other: {EventID: 2}\n  timeframe: 60\n  condition: selection | near other\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertInvalidTimeframeAcrossPublicAPIs(t, tc.rule)
		})
	}
}

func TestTimeframeTypeErrorKeepsMissingConditionPrecedenceAndBoundsDiagnostic(t *testing.T) {
	missingCondition := timeframeRulePrefix + "  timeframe: 60\n"
	result := sigma.ExtractConditions(missingCondition)
	if len(result.Errors) != 1 || result.Errors[0] != "sigma rule missing 'detection.condition'" {
		t.Fatalf("missing condition error precedence changed: %q", result.Errors)
	}
	container := timeframeRule("!custom "+strings.Repeat("X", 8192), "selection")
	result = sigma.ExtractConditions(container)
	if len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "detection.timeframe") || len(result.Errors[0]) > 200 || result.Timeframe != "" {
		t.Fatalf("invalid container leaked into diagnostic or timeframe: errors=%q timeframe=%q", result.Errors, result.Timeframe)
	}
}

func TestPublicAPIsPreserveStringTimeframesAndAbsence(t *testing.T) {
	for _, tc := range []struct{ name, value, want string }{
		{"seconds", "15s", "15s"},
		{"minutes", "30m", "30m"},
		{"hours", "12h", "12h"},
		{"days", "7d", "7d"},
		{"months", "3M", "3M"},
		{"quoted", `"5m"`, "5m"},
		{"explicit string tag", "!!str 60s", "60s"},
		{"whitespace", "' 1h '", " 1h "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := timeframeRule(tc.value, "selection")
			plain := sigma.ExtractConditions(rule)
			file := sigma.ExtractFile(rule)
			semantic := sigma.AnalyzeQuery(rule)
			ctx := context.Background()
			plainContext := sigma.ExtractConditionsContext(ctx, rule)
			fileContext := sigma.ExtractFileContext(ctx, rule)
			semanticContext := sigma.AnalyzeQueryContext(ctx, rule)
			if len(plain.Errors) != 0 || plain.Timeframe != tc.want || len(file.Errors) != 0 || len(file.Rules) != 1 || file.Rules[0].Timeframe != tc.want || len(semantic.Errors) != 0 || semantic.Timeframe != tc.want ||
				len(plainContext.Errors) != 0 || plainContext.Timeframe != tc.want || len(fileContext.Errors) != 0 || len(fileContext.Rules) != 1 || fileContext.Rules[0].Timeframe != tc.want || len(semanticContext.Errors) != 0 || semanticContext.Timeframe != tc.want {
				t.Fatalf("string timeframe %q changed: extraction=%+v file=%+v semantic=%+v extraction context=%+v file context=%+v semantic context=%+v", tc.value, plain, file, semantic, plainContext, fileContext, semanticContext)
			}
		})
	}
	without := timeframeRulePrefix + "  condition: selection\n"
	plain := sigma.ExtractConditions(without)
	file := sigma.ExtractFile(without)
	semantic := sigma.AnalyzeQuery(without)
	ctx := context.Background()
	plainContext := sigma.ExtractConditionsContext(ctx, without)
	fileContext := sigma.ExtractFileContext(ctx, without)
	semanticContext := sigma.AnalyzeQueryContext(ctx, without)
	if len(plain.Errors) != 0 || plain.Timeframe != "" || len(file.Errors) != 0 || len(file.Rules) != 1 || file.Rules[0].Timeframe != "" || len(semantic.Errors) != 0 || semantic.Timeframe != "" ||
		len(plainContext.Errors) != 0 || plainContext.Timeframe != "" || len(fileContext.Errors) != 0 || len(fileContext.Rules) != 1 || fileContext.Rules[0].Timeframe != "" || len(semanticContext.Errors) != 0 || semanticContext.Timeframe != "" {
		t.Fatalf("absent timeframe changed: extraction=%+v file=%+v semantic=%+v extraction context=%+v file context=%+v semantic context=%+v", plain, file, semantic, plainContext, fileContext, semanticContext)
	}
}

func TestValidAggregationAndNearTimeframesRemainUsable(t *testing.T) {
	for _, value := range []string{"", "5m"} {
		var rule string
		if value == "" {
			rule = timeframeRulePrefix + "  condition: selection | count() > 1\n"
		} else {
			rule = timeframeRule(value, "selection | count() > 1")
		}
		result := sigma.ExtractConditions(rule)
		if len(result.Errors) != 0 || result.Timeframe != value || len(result.Commands) != 1 || result.Commands[0] != "count" {
			t.Fatalf("aggregation timeframe %q changed: %+v", value, result)
		}
	}
	near := "title: near\ndetection:\n  selection: {EventID: 1}\n  other: {EventID: 2}\n  timeframe: 30s\n  condition: selection | near other\n"
	file := sigma.ExtractFile(near)
	if len(file.Errors) != 0 || len(file.Correlations) != 1 || file.Correlations[0].Timespan != "30s" {
		t.Fatalf("valid near timeframe changed: %+v", file)
	}
}

func TestCanceledContextAPIsKeepCancellationError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rule := timeframeRule("60", "selection")
	for name, errors := range map[string][]string{
		"ExtractConditionsContext":        sigma.ExtractConditionsContext(ctx, rule).Errors,
		"ExtractFileContext":              sigma.ExtractFileContext(ctx, rule).Errors,
		"AnalyzeQueryContext":             sigma.AnalyzeQueryContext(ctx, rule).Errors,
		"ExtractFileV2Context":            sigma.ExtractFileV2Context(ctx, rule).Errors,
		"ExtractFileV2ContextWithOptions": sigma.ExtractFileV2ContextWithOptions(ctx, rule, sigma.FileV2Options{GlobalFilterConditionMode: sigma.GlobalFilterConditionModePySigma}).Errors,
	} {
		if len(errors) != 1 || errors[0] != context.Canceled.Error() {
			t.Errorf("%s errors = %q; want context canceled", name, errors)
		}
	}
}

func TestNearRejectsBinaryTimeframeSource(t *testing.T) {
	rule := "title: near\ndetection:\n  selection: {EventID: 1}\n  other: {EventID: 2}\n  timeframe: !!binary MWg=\n  condition: selection | near other\n"
	assertInvalidTimeframeAcrossPublicAPIs(t, rule)
}

func TestTimeframeSourceKeysAliasesAndMergeWinners(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, entry string
		valid               bool
	}{
		{"binary key", "", "!!binary dGltZWZyYW1l: 1h", false},
		{"custom key", "", "!custom timeframe: 1h", false},
		{"text key alias", "key: &k timeframe\n", "*k: 1h", true},
		{"binary key alias", "key: &k !!binary dGltZWZyYW1l\n", "*k: 1h", false},
		{"custom key alias", "key: &k !custom timeframe\n", "*k: 1h", false},
		{"text value alias", "value: &v '1h'\n", "timeframe: *v", true},
		{"binary value alias", "value: &v !!binary MWg=\n", "timeframe: *v", false},
		{"custom value alias", "value: &v !custom 1h\n", "timeframe: *v", false},
		{"merged bad value", "defaults: &d {timeframe: !!binary MWg=}\n", "<<: *d", false},
		{"good before bad value", "defaults: &d {timeframe: !!binary MWg=}\n", "timeframe: 1h\n  <<: *d", true},
		{"good after bad value", "defaults: &d {timeframe: !!binary MWg=}\n", "<<: *d\n  timeframe: 1h", true},
		{"bad before good value", "defaults: &d {timeframe: 1h}\n", "timeframe: !!binary MWg=\n  <<: *d", false},
		{"bad after good value", "defaults: &d {timeframe: 1h}\n", "<<: *d\n  timeframe: !!binary MWg=", false},
		{"merged bad key", "defaults: &d {!!binary dGltZWZyYW1l: 1h}\n", "<<: *d", false},
		{"good before bad key", "defaults: &d {!!binary dGltZWZyYW1l: 1h}\n", "timeframe: 1h\n  <<: *d", true},
		{"good after bad key", "defaults: &d {!!binary dGltZWZyYW1l: 1h}\n", "<<: *d\n  timeframe: 1h", true},
		{"bad before good key", "defaults: &d {timeframe: 1h}\n", "!!binary dGltZWZyYW1l: 1h\n  <<: *d", false},
		{"bad after good key", "defaults: &d {timeframe: 1h}\n", "<<: *d\n  !!binary dGltZWZyYW1l: 1h", false},
		{"good first merge", "good: &g {timeframe: 1h}\nbad: &b {timeframe: !!binary MWg=}\n", "<<: [*g, *b]", true},
		{"bad first merge", "good: &g {timeframe: 1h}\nbad: &b {timeframe: !!binary MWg=}\n", "<<: [*b, *g]", false},
		{"good first key merge", "good: &g {timeframe: 1h}\nbad: &b {!!binary dGltZWZyYW1l: 1h}\n", "<<: [*g, *b]", true},
		{"bad first key merge", "good: &g {timeframe: 1h}\nbad: &b {!!binary dGltZWZyYW1l: 1h}\n", "<<: [*b, *g]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := tc.prefix + timeframeRulePrefix + "  " + tc.entry + "\n  condition: selection\n"
			if !tc.valid {
				assertInvalidTimeframeAcrossPublicAPIs(t, rule)
				return
			}
			r := sigma.ExtractConditions(rule)
			if len(r.Errors) != 0 || r.Timeframe != "1h" {
				t.Fatalf("result: %+v", r)
			}
		})
	}
}

func TestNearTimeframeAcrossV2AndJSON(t *testing.T) {
	near := "title: near\ndetection:\n  selection: {EventID: 1}\n  other: {EventID: 2}\n  timeframe: %s\n  condition: selection | near other\n"
	for _, tc := range []struct {
		value string
		valid bool
	}{{"!!binary MWg=", false}, {"'1h'", true}} {
		rule := fmt.Sprintf(near, tc.value)
		for name, file := range map[string]*sigma.FileV2{
			"V2": sigma.ExtractFileV2(rule), "context": sigma.ExtractFileV2Context(context.Background(), rule),
			"legacy option":  sigma.ExtractFileV2WithOptions(rule, sigma.FileV2Options{GlobalFilterConditionMode: sigma.GlobalFilterConditionModeLegacy}),
			"pysigma option": sigma.ExtractFileV2ContextWithOptions(context.Background(), rule, sigma.FileV2Options{GlobalFilterConditionMode: sigma.GlobalFilterConditionModePySigma}),
		} {
			encoded, err := json.Marshal(file)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.valid {
				if len(file.Errors) == 0 || len(file.Rules) != 0 || len(file.Correlations) != 0 || len(file.Filters) != 0 || strings.Contains(string(encoded), `"Timespan":"1h"`) {
					t.Fatalf("%s: %s", name, encoded)
				}
				continue
			}
			if len(file.Errors) != 0 || len(file.Correlations) != 1 || file.Correlations[0].Timespan != "1h" || len(file.Correlations[0].Rules) != 2 {
				t.Fatalf("%s: %s", name, encoded)
			}
			for _, child := range file.Correlations[0].Rules {
				if child.Rule == nil || child.Rule.Timeframe != "" || len(child.Rule.Conditions) != 1 {
					t.Fatalf("%s child: %+v", name, child)
				}
			}
		}
	}
}

func TestTimeframeCollectionOverlayAndAtomicity(t *testing.T) {
	global := "action: global\ndetection:\n  timeframe: !!binary MWg=\n---\n"
	valid := timeframeRule("'1h'", "selection")
	for _, tc := range []struct {
		name, rule string
		valid      bool
	}{
		{"inherited bad", global + timeframeRulePrefix + "  condition: selection\n", false},
		{"valid replacement", global + valid, true},
		{"reset", global + "action: reset\n---\n" + timeframeRulePrefix + "  condition: selection\n", true},
		{"invalid repeat", valid + "---\naction: repeat\ndetection:\n  timeframe: !!binary MWg=\n", false},
		{"valid then invalid", valid + "---\n" + timeframeRule("!!binary MWg=", "selection"), false},
		{"detection alias", "det: &d {selection: {EventID: 1}, timeframe: !!binary MWg=, condition: selection}\ntitle: alias\ndetection: *d\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.valid {
				assertInvalidTimeframeAcrossPublicAPIs(t, tc.rule)
				return
			}
			file := sigma.ExtractFile(tc.rule)
			if len(file.Errors) != 0 || len(file.Rules) != 1 {
				t.Fatalf("file: %+v", file)
			}
		})
	}
}

func TestNearWithoutTimeframeAndUnrelatedTaggedMetadata(t *testing.T) {
	rule := "title: !custom near\ndetection:\n  selection: {EventID: 1}\n  other: {EventID: 2}\n  condition: selection | near other\n"
	file := sigma.ExtractFile(rule)
	if len(file.Errors) != 0 || len(file.Correlations) != 1 || file.Correlations[0].Timespan != "" {
		t.Fatalf("file: %+v", file)
	}
}

func TestTimeframeInvalidClearsV2Filters(t *testing.T) {
	filter := "title: filter\nfilter:\n  rules: any\n  selection: {User: alice}\n  condition: selection\n"
	file := sigma.ExtractFileV2(filter + "---\n" + timeframeRule("!!binary MWg=", "selection"))
	if len(file.Errors) == 0 || len(file.Filters) != 0 || len(file.Rules) != 0 || len(file.Correlations) != 0 {
		t.Fatalf("file: %+v", file)
	}
}

func TestTimeframeKeyDiagnosticPrecedesValue(t *testing.T) {
	rule := timeframeRulePrefix + "  !!binary dGltZWZyYW1l: !!binary MWg=\n  condition: selection\n"
	result := sigma.ExtractConditions(rule)
	if len(result.Errors) != 1 || result.Errors[0] != "sigma rule 'detection.timeframe' key must be a string" {
		t.Fatalf("errors: %q", result.Errors)
	}
}
