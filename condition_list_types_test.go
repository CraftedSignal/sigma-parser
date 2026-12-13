package sigma

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type conditionAPIResult struct {
	errors         []string
	hasExpression  bool
	conditionCount int
	conditions     []Condition
}

func conditionAPIResults(rule string) map[string]conditionAPIResult {
	result := make(map[string]conditionAPIResult)
	parsed := ExtractConditions(rule)
	result["ExtractConditions"] = conditionAPIResult{parsed.Errors, parsed.Expression != nil, len(parsed.Conditions), parsed.Conditions}
	parsed = ExtractConditionsContext(context.Background(), rule)
	result["ExtractConditionsContext"] = conditionAPIResult{parsed.Errors, parsed.Expression != nil, len(parsed.Conditions), parsed.Conditions}
	semantic := AnalyzeQuery(rule)
	result["AnalyzeQuery"] = conditionAPIResult{semantic.Errors, semantic.Expression != nil, len(semantic.Conditions), semantic.Conditions}
	semantic = AnalyzeQueryContext(context.Background(), rule)
	result["AnalyzeQueryContext"] = conditionAPIResult{semantic.Errors, semantic.Expression != nil, len(semantic.Conditions), semantic.Conditions}
	return result
}

func TestConditionListRequiresStringItemsAcrossPublicAPIs(t *testing.T) {
	cases := []struct {
		name, selection, condition string
	}{
		{name: "integer resolving as selector", selection: "'1': {A: x}", condition: "[1]"},
		{name: "boolean resolving as selector", selection: "true: {A: x}", condition: "[true]"},
		{name: "null", selection: "selector: {A: x}", condition: "[null]"},
		{name: "float", selection: "selector: {A: x}", condition: "[1.5]"},
		{name: "mapping", selection: "selector: {A: x}", condition: "[{selector: true}]"},
		{name: "nested sequence", selection: "selector: {A: x}", condition: "[[selector]]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := "title: typed condition list\nlogsource: {category: test}\ndetection:\n  " + tc.selection + "\n  condition: " + tc.condition + "\n"
			for api, result := range conditionAPIResults(rule) {
				if len(result.errors) == 0 || !strings.Contains(strings.Join(result.errors, " "), "condition list item") {
					t.Errorf("%s errors = %q; want a condition-list item type error", api, result.errors)
				}
				if result.hasExpression || result.conditionCount != 0 {
					t.Errorf("%s invented a condition from invalid item: expression=%t conditions=%v", api, result.hasExpression, result.conditions)
				}
			}
		})
	}
}

func TestConditionListKeepsStringItemsBestEffortAcrossPublicAPIs(t *testing.T) {
	rule := "title: mixed condition list\nlogsource: {category: test}\ndetection:\n  selector: {A: x}\n  condition: [selector, 1]\n"
	for api, result := range conditionAPIResults(rule) {
		if !result.hasExpression || result.conditionCount != 1 || len(result.errors) == 0 || !strings.Contains(strings.Join(result.errors, " "), "condition list item") {
			t.Errorf("%s errors=%q expression=%t conditions=%d; want type diagnostic plus best-effort valid selector", api, result.errors, result.hasExpression, result.conditionCount)
		} else if result.conditions[0].Field != "A" || result.conditions[0].Value != "x" {
			t.Errorf("%s retained wrong condition: %+v", api, result.conditions[0])
		}
	}
}

func TestQuotedNumericConditionSelectorRemainsValid(t *testing.T) {
	rule := "title: numeric selector\nlogsource: {category: test}\ndetection:\n  '1': {A: x}\n  condition: ['1']\n"
	for api, result := range conditionAPIResults(rule) {
		if len(result.errors) != 0 || !result.hasExpression || result.conditionCount != 1 {
			t.Errorf("%s errors=%q expression=%t conditions=%d; quoted numeric selector is a string and should remain valid", api, result.errors, result.hasExpression, result.conditionCount)
		}
	}
}

func TestStandaloneNonStringConditionKeepsExistingDiagnostic(t *testing.T) {
	rule := "title: typed condition\nlogsource: {category: test}\ndetection:\n  selector: {A: x}\n  condition: 1\n"
	for api, result := range conditionAPIResults(rule) {
		if len(result.errors) == 0 || !strings.Contains(strings.Join(result.errors, " "), "unsupported condition expression type int") {
			t.Errorf("%s errors = %q; want existing unsupported type diagnostic", api, result.errors)
		}
	}
}

func TestDetectionConditionSourcePublicRegression(t *testing.T) {
	for _, tc := range []struct {
		name, detectionKey, conditionKey, value string
		valid                                   bool
		count                                   int
	}{
		{"scalar binary", "detection", "condition", "!!binary c2VsZWN0aW9u", false, 0},
		{"list binary", "detection", "condition", "[other, !!binary c2VsZWN0aW9u]", false, 0},
		{"detection key binary", "!!binary ZGV0ZWN0aW9u", "condition", "selection", false, 0},
		{"condition key binary", "detection", "!!binary Y29uZGl0aW9u", "selection", false, 0},
		{"scalar text", "detection", "condition", "'selection'", true, 1},
		{"list text", "detection", "condition", "[other, 'selection']", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := "title: source\n" + tc.detectionKey + ":\n  selection: {A: x}\n  other: {B: y}\n  " + tc.conditionKey + ": " + tc.value + "\n"
			for api, result := range conditionAPIResults(rule) {
				if !tc.valid {
					if len(result.errors) == 0 || result.hasExpression || result.conditionCount != 0 {
						t.Errorf("%s accepted source: %+v", api, result)
					}
					continue
				}
				if len(result.errors) != 0 || !result.hasExpression || result.conditionCount != tc.count {
					t.Errorf("%s rejected control: %+v", api, result)
					continue
				}
				found := map[string]string{}
				for _, c := range result.conditions {
					found[c.Field] = c.Value
				}
				if found["A"] != "x" || (tc.count == 2 && found["B"] != "y") {
					t.Errorf("%s wrong conditions: %+v", api, result.conditions)
				}
			}
			file := ExtractFile(rule)
			if !tc.valid && (len(file.Errors) == 0 || len(file.Rules) != 0 || len(file.Correlations) != 0) {
				t.Errorf("file accepted source: %+v", file)
			}
		})
	}
}

func TestDetectionConditionSourceFiniteValues(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, key, value, want string
		valid                          bool
	}{
		{"custom detection key", "", "!custom detection", "selection", "'detection' key", false},
		{"text detection key", "", "!!str detection", "selection", "", true},
		{"custom scalar", "", "detection", "!custom selection", "must be a YAML string", false},
		{"timestamp scalar", "", "detection", "2020-01-01", "must be a YAML string", false},
		{"plain scalar", "", "detection", "selection", "", true},
		{"explicit scalar", "", "detection", "!!str selection", "", true},
		{"binary item", "", "detection", "[!!binary c2VsZWN0aW9u]", "list item 1", false},
		{"custom item", "", "detection", "[!custom selection]", "list item 1", false},
		{"timestamp item", "", "detection", "[2020-01-01]", "list item 1", false},
		{"custom sequence", "", "detection", "!custom [selection]", "list must be a YAML sequence", false},
		{"explicit sequence", "", "detection", "!!seq [!!str selection]", "", true},
		{"scalar alias binary", "v: &v !!binary c2VsZWN0aW9u\n", "detection", "*v", "must be a YAML string", false},
		{"scalar alias text", "v: &v 'selection'\n", "detection", "*v", "", true},
		{"item alias binary", "v: &v !!binary c2VsZWN0aW9u\n", "detection", "[*v]", "list item 1", false},
		{"list alias bad", "v: &v [!!binary c2VsZWN0aW9u]\n", "detection", "*v", "list item 1", false},
		{"list alias good", "v: &v [selection]\n", "detection", "*v", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := tc.prefix + "title: test\n" + tc.key + ":\n  selection: {A: x}\n  condition: " + tc.value + "\n"
			r := ExtractConditions(rule)
			if tc.valid {
				if len(r.Errors) != 0 || len(r.Conditions) != 1 || r.Conditions[0].Field != "A" || r.Conditions[0].Value != "x" {
					t.Fatalf("valid: %+v", r)
				}
				return
			}
			if len(r.Errors) != 1 || !strings.Contains(r.Errors[0], tc.want) || len(r.Conditions) != 0 || r.Expression != nil || !r.ExpressionIncomplete {
				t.Fatalf("invalid: %+v", r)
			}
		})
	}
}

func TestConditionSourceMergeWinnersAndAliases(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, entries string
		valid                 bool
	}{
		{"condition key custom", "", "!custom condition: selection", false},
		{"condition key alias good", "k: &k condition\n", "*k: selection", true},
		{"condition key alias binary", "k: &k !!binary Y29uZGl0aW9u\n", "*k: selection", false},
		{"condition key alias custom", "k: &k !custom condition\n", "*k: selection", false},
		{"inherited bad scalar", "d: &d {condition: !!binary c2VsZWN0aW9u}\n", "<<: *d", false},
		{"good before bad scalar", "d: &d {condition: !!binary c2VsZWN0aW9u}\n", "condition: selection\n  <<: *d", true},
		{"good after bad scalar", "d: &d {condition: !!binary c2VsZWN0aW9u}\n", "<<: *d\n  condition: selection", true},
		{"bad before good scalar", "d: &d {condition: selection}\n", "condition: !!binary c2VsZWN0aW9u\n  <<: *d", false},
		{"bad after good scalar", "d: &d {condition: selection}\n", "<<: *d\n  condition: !!binary c2VsZWN0aW9u", false},
		{"inherited bad key", "d: &d {!!binary Y29uZGl0aW9u: selection}\n", "<<: *d", false},
		{"good before bad key", "d: &d {!!binary Y29uZGl0aW9u: selection}\n", "condition: selection\n  <<: *d", true},
		{"good after bad key", "d: &d {!!binary Y29uZGl0aW9u: selection}\n", "<<: *d\n  condition: selection", true},
		{"bad before good key", "d: &d {condition: selection}\n", "!!binary Y29uZGl0aW9u: selection\n  <<: *d", false},
		{"bad after good key", "d: &d {condition: selection}\n", "<<: *d\n  !!binary Y29uZGl0aW9u: selection", false},
		{"inherited bad list", "d: &d {condition: [!!binary c2VsZWN0aW9u]}\n", "<<: *d", false},
		{"good before bad list", "d: &d {condition: [!!binary c2VsZWN0aW9u]}\n", "condition: [selection]\n  <<: *d", true},
		{"bad before good list", "d: &d {condition: [selection]}\n", "condition: [!!binary c2VsZWN0aW9u]\n  <<: *d", false},
		{"good replaces bad list", "d: &d {condition: [!!binary c2VsZWN0aW9u]}\n", "<<: *d\n  condition: [selection]", true},
		{"bad replaces good list", "d: &d {condition: [selection]}\n", "<<: *d\n  condition: [!!binary c2VsZWN0aW9u]", false},
		{"good first", "g: &g {condition: selection}\nb: &b {condition: !!binary c2VsZWN0aW9u}\n", "<<: [*g, *b]", true},
		{"bad first", "g: &g {condition: selection}\nb: &b {condition: !!binary c2VsZWN0aW9u}\n", "<<: [*b, *g]", false},
		{"good key first", "g: &g {condition: selection}\nb: &b {!!binary Y29uZGl0aW9u: selection}\n", "<<: [*g, *b]", true},
		{"bad key first", "g: &g {condition: selection}\nb: &b {!!binary Y29uZGl0aW9u: selection}\n", "<<: [*b, *g]", false},
		{"good list first", "g: &g {condition: [selection]}\nb: &b {condition: [!!binary c2VsZWN0aW9u]}\n", "<<: [*g, *b]", true},
		{"bad list first", "g: &g {condition: [selection]}\nb: &b {condition: [!!binary c2VsZWN0aW9u]}\n", "<<: [*b, *g]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := tc.prefix + "title: test\ndetection:\n  selection: {A: x}\n  " + tc.entries + "\n"
			r := ExtractConditions(rule)
			if tc.valid {
				if len(r.Errors) != 0 || len(r.Conditions) != 1 {
					t.Fatalf("valid: %+v", r)
				}
			} else if len(r.Errors) == 0 || len(r.Conditions) != 0 || r.Expression != nil {
				t.Fatalf("invalid: %+v", r)
			}
		})
	}
}

func TestDetectionRootKeyWinnersAndAliases(t *testing.T) {
	for _, tc := range []struct {
		name, rule string
		valid      bool
	}{
		{"text alias", "k: &k detection\n*k: {selection: {A: x}, condition: selection}\n", true},
		{"binary alias", "k: &k !!binary ZGV0ZWN0aW9u\n*k: {selection: {A: x}, condition: selection}\n", false},
		{"custom alias", "k: &k !custom detection\n*k: {selection: {A: x}, condition: selection}\n", false},
		{"detection mapping alias", "d: &d {selection: {A: x}, condition: !!binary c2VsZWN0aW9u}\ndetection: *d\n", false},
		{"inherited bad", "d: &d {!!binary ZGV0ZWN0aW9u: {selection: {A: x}, condition: selection}}\n<<: *d\n", false},
		{"good before bad", "d: &d {!!binary ZGV0ZWN0aW9u: {selection: {A: x}, condition: selection}}\ndetection: {selection: {A: x}, condition: selection}\n<<: *d\n", true},
		{"good after bad", "d: &d {!!binary ZGV0ZWN0aW9u: {selection: {A: x}, condition: selection}}\n<<: *d\ndetection: {selection: {A: x}, condition: selection}\n", true},
		{"bad before good", "d: &d {detection: {selection: {A: x}, condition: selection}}\n!!binary ZGV0ZWN0aW9u: {selection: {A: x}, condition: selection}\n<<: *d\n", false},
		{"bad after good", "d: &d {detection: {selection: {A: x}, condition: selection}}\n<<: *d\n!!binary ZGV0ZWN0aW9u: {selection: {A: x}, condition: selection}\n", false},
		{"good first", "g: &g {detection: {selection: {A: x}, condition: selection}}\nb: &b {!!binary ZGV0ZWN0aW9u: {selection: {A: x}, condition: selection}}\n<<: [*g, *b]\n", true},
		{"bad first", "g: &g {detection: {selection: {A: x}, condition: selection}}\nb: &b {!!binary ZGV0ZWN0aW9u: {selection: {A: x}, condition: selection}}\n<<: [*b, *g]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := ExtractConditions(tc.rule)
			if tc.valid {
				if len(r.Errors) != 0 || len(r.Conditions) != 1 {
					t.Fatalf("valid: %+v", r)
				}
			} else if len(r.Errors) == 0 || len(r.Conditions) != 0 || r.Expression != nil {
				t.Fatalf("invalid: %+v", r)
			}
		})
	}
}

func TestConditionSourceCollectionAndLegacyCompatibility(t *testing.T) {
	valid := "title: test\ndetection:\n  selection: {A: x}\n  condition: selection\n"
	global := "action: global\ndetection:\n  condition: !!binary c2VsZWN0aW9u\n---\n"
	for _, tc := range []struct {
		name, rule string
		valid      bool
	}{
		{"inherited", global + "title: test\ndetection:\n  selection: {A: x}\n", false},
		{"replacement", global + valid, true},
		{"reset", global + "action: reset\n---\n" + valid, true},
		{"repeat", valid + "---\naction: repeat\ndetection:\n  condition: !!binary c2VsZWN0aW9u\n", false},
		{"mixed collection", valid + "---\n" + strings.Replace(valid, "condition: selection", "condition: !!binary c2VsZWN0aW9u", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := ExtractFile(tc.rule)
			if tc.valid {
				if len(f.Errors) != 0 || len(f.Rules) != 1 {
					t.Fatalf("valid: %+v", f)
				}
			} else if len(f.Errors) == 0 || len(f.Rules) != 0 || len(f.Correlations) != 0 {
				t.Fatalf("invalid: %+v", f)
			}
		})
	}
	mixed := ExtractFile(strings.Replace(valid, "condition: selection", "condition: [selection, 1]", 1))
	if len(mixed.Errors) == 0 || len(mixed.Rules) != 1 || len(mixed.Rules[0].Conditions) != 1 || mixed.Rules[0].Conditions[0].Field != "A" {
		t.Fatalf("best effort changed: %+v", mixed)
	}
	for _, v := range []string{"!!binary YWJj", "!custom abc"} {
		r := ExtractConditions("title: !custom metadata\ndetection:\n  selection: {condition: " + v + "}\n  condition: selection\n")
		if len(r.Errors) != 0 || len(r.Conditions) != 1 || r.Conditions[0].Field != "condition" || r.Conditions[0].Value != "abc" {
			t.Fatalf("literal %s: %+v", v, r)
		}
	}
}

func TestConditionSourcePublicFileRoutesAndJSON(t *testing.T) {
	for _, tc := range []struct {
		value string
		valid bool
		count int
	}{{"!!binary c2VsZWN0aW9u", false, 0}, {"[other, !!binary c2VsZWN0aW9u]", false, 0}, {"'selection'", true, 1}, {"[other, 'selection']", true, 2}} {
		rule := "title: test\ndetection:\n  selection: {A: x}\n  other: {B: y}\n  condition: " + tc.value + "\n"
		for name, file := range map[string]*FileV2{"v2": ExtractFileV2(rule), "context": ExtractFileV2Context(context.Background(), rule), "legacy": ExtractFileV2WithOptions(rule, FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModeLegacy}), "pysigma": ExtractFileV2ContextWithOptions(context.Background(), rule, FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModePySigma})} {
			data, err := json.Marshal(file)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.valid {
				if len(file.Errors) == 0 || len(file.Rules) != 0 || len(file.Correlations) != 0 || len(file.Filters) != 0 {
					t.Fatalf("%s invalid: %s", name, data)
				}
				continue
			}
			if len(file.Errors) != 0 || len(file.Rules) != 1 || len(file.Rules[0].Conditions) != tc.count {
				t.Fatalf("%s valid: %s", name, data)
			}
			fields := map[string]string{}
			for _, c := range file.Rules[0].Conditions {
				fields[c.Field] = c.Value
			}
			if fields["A"] != "x" || (tc.count == 2 && fields["B"] != "y") {
				t.Fatalf("%s conditions: %s", name, data)
			}
		}
	}
}

func TestConditionSourceNearSingletonAndEmptyList(t *testing.T) {
	near := "title: near\ndetection:\n  selection: {A: x}\n  other: {B: y}\n  timeframe: 1h\n  condition: ['selection | near other']\n"
	f := ExtractFile(near)
	if len(f.Errors) != 0 || len(f.Correlations) != 1 || f.Correlations[0].Timespan != "1h" || len(f.Correlations[0].Rules) != 2 {
		t.Fatalf("near: %+v", f)
	}
	for _, child := range f.Correlations[0].Rules {
		if child.Rule == nil || child.Rule.Timeframe != "" || len(child.Rule.Conditions) != 1 {
			t.Fatalf("child: %+v", child)
		}
	}
	r := ExtractConditions("title: empty\ndetection:\n  selection: {A: x}\n  condition: []\n")
	if len(r.Errors) == 0 || strings.Contains(strings.Join(r.Errors, " "), "YAML sequence") {
		t.Fatalf("empty list changed: %+v", r)
	}
}

func TestConditionSourceFailurePrecedenceAndV2FilterAtomicity(t *testing.T) {
	for _, tc := range []struct{ rule, want string }{
		{"detection:\n  timeframe: !!binary MWg=\n", "sigma rule missing 'detection.condition'"},
		{"detection:\n  timeframe: !!binary MWg=\n  condition: !!binary c2VsZWN0aW9u\n", "sigma rule 'detection.timeframe' must be a string"},
		{"!!binary ZGV0ZWN0aW9u:\n  condition: !!binary c2VsZWN0aW9u\n", "sigma rule 'detection' key must be a string"},
	} {
		r := ExtractConditions(tc.rule)
		if len(r.Errors) != 1 || r.Errors[0] != tc.want {
			t.Fatalf("precedence: %+v", r)
		}
	}
	filter := "title: filter\nfilter:\n  rules: any\n  selection: {User: alice}\n  condition: selection\n"
	rule := "title: bad\ndetection:\n  selection: {A: x}\n  condition: !!binary c2VsZWN0aW9u\n"
	f := ExtractFileV2(filter + "---\n" + rule)
	if len(f.Errors) == 0 || len(f.Filters) != 0 || len(f.Rules) != 0 || len(f.Correlations) != 0 {
		t.Fatalf("atomic: %+v", f)
	}
	for _, r := range []*ParseResult{ExtractConditions(rule), ExtractConditionsContext(context.Background(), rule)} {
		if !r.ExpressionIncomplete || r.Expression != nil || len(r.Conditions) != 0 {
			t.Fatalf("parse: %+v", r)
		}
	}
	for _, r := range []*SemanticQuery{AnalyzeQuery(rule), AnalyzeQueryContext(context.Background(), rule)} {
		if !r.ExpressionIncomplete || r.Expression != nil || len(r.Conditions) != 0 {
			t.Fatalf("semantic: %+v", r)
		}
	}
}
