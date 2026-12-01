package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const globalFilterFixture = `title: Synthetic tuning
logsource:
  product: windows
filter:
  rules: any
  exclude_these_matches:
    User|startswith: adm_
  condition: not exclude_these_matches
`

func TestGlobalFilterV2OptIn(t *testing.T) {
	f := ExtractFileV2(globalFilterFixture)
	if len(f.Errors) > 0 || len(f.Rules) > 0 || len(f.Correlations) > 0 {
		t.Fatalf("filter-only file: %+v", f)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err = json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	var filters []any
	if err = json.Unmarshal(wire["Filters"], &filters); err != nil || len(filters) != 1 {
		t.Fatalf("missing distinct filters: %s (%v)", raw, err)
	}
}

func TestGlobalFilterLegacyRejectsAtomically(t *testing.T) {
	base := `title: Synthetic base
logsource: {product: windows}
detection:
  selection: {Image: tool.exe}
  condition: selection
`
	for _, doc := range []string{globalFilterFixture, base + "---\n" + globalFilterFixture, globalFilterFixture + "---\n" + base} {
		a, b := ExtractConditions(doc), AnalyzeQuery(doc)
		f := ExtractFile(doc)
		if len(a.Conditions)+len(b.Conditions) > 0 || a.Expression != nil || b.Expression != nil || len(f.Rules)+len(f.Correlations) > 0 {
			t.Fatal("legacy filter file leaked partial semantics")
		}
		for _, errs := range [][]string{a.Errors, b.Errors, f.Errors} {
			if !strings.Contains(strings.Join(errs, "; "), "global filter") {
				t.Fatalf("missing explicit unsupported diagnostic: %v", errs)
			}
		}
	}
}

func TestGlobalFilterV2MetadataAndPolarity(t *testing.T) {
	doc := `title: Unicode 調整
id: local-filter-id
description: "説明"
date: 2025-01-02
modified: '2025-02-03'
taxonomy: custom
logsource: {product: windows, definition: "定義", extra: "1"}
filter:
  rules: [outside_rule, '11111111-1111-4111-8111-111111111111', any]
  exclude_these_matches: {User|startswith: adm_}
  include_more: {Count: 9007199254740993}
  condition: ' include_more and not exclude_these_matches '
`
	f := ExtractFileV2(doc)
	if len(f.Errors) > 0 || len(f.Filters) != 1 {
		t.Fatalf("filter: %+v", f)
	}
	v := f.Filters[0]
	if v.AnyRule || !reflect.DeepEqual(v.Rules, []string{"outside_rule", "11111111-1111-4111-8111-111111111111", "any"}) || v.Condition != " include_more and not exclude_these_matches " || v.ID != "local-filter-id" || v.Date != "2025-01-02" || v.Modified != "2025-02-03" || v.Taxonomy != "custom" || v.LogSource["definition"] != "定義" || len(v.Selections) != 2 || v.Selections[0].Name != "exclude_these_matches" || v.Selections[1].Name != "include_more" || v.Selections[1].Expression.Condition.NumberText != "9007199254740993" || v.Expression.Kind != ExpressionAnd {
		t.Fatalf("metadata/provenance: %+v", v)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var round FileV2
	if err = json.Unmarshal(raw, &round); err != nil || !reflect.DeepEqual(f, &round) {
		t.Fatalf("JSON roundtrip: %v", err)
	}
	positive := strings.Replace(globalFilterFixture, "not exclude_these_matches", "exclude_these_matches", 1)
	p := ExtractFileV2(positive)
	if len(p.Errors) > 0 || p.Filters[0].Expression.Kind != ExpressionCondition || !p.Filters[0].AnyRule || p.Filters[0].Rules != nil {
		t.Fatal("positive condition was negated or any became a list")
	}
	keywords := strings.Replace(globalFilterFixture, "    User|startswith: adm_", "    - alpha\n    - beta", 1)
	if k := ExtractFileV2(keywords); len(k.Errors) > 0 || k.Filters[0].Selections[0].Expression == nil {
		t.Fatalf("keyword selection list: %+v", k)
	}
}

func TestGlobalFilterV2InterleavedAndOwnership(t *testing.T) {
	base := `title: Base
name: base_rule
logsource: {product: windows}
detection:
  selection: {Image: tool.exe}
  condition: selection
`
	corr := `title: Count
correlation:
  type: event_count
  rules: [base_rule]
  group-by: [User]
  timespan: 5m
  condition: {gte: 2}
`
	plain := ExtractFileV2(base + "---\n" + corr)
	for _, doc := range []string{globalFilterFixture + "---\n" + base + "---\n" + corr, base + "---\n" + globalFilterFixture + "---\n" + corr, base + "---\n" + corr + "---\n" + globalFilterFixture} {
		f := ExtractFileV2(doc)
		if len(f.Errors) > 0 || len(f.Filters) != 1 || len(f.DetectionRules()) != 1 {
			t.Fatalf("interleaved: %+v", f)
		}
		filters := f.Filters
		f.Filters = nil
		if !reflect.DeepEqual(f, plain) {
			t.Fatal("filter changed rule/correlation graph")
		}
		f.Filters = filters
		if f.Filters[0].Expression.Kind != ExpressionNot {
			t.Fatal("authored condition polarity lost")
		}
	}
	alias := `title: Aliases
logsource: {product: windows}
filter:
  rules: [external]
  first: &selection {F: 'x*y'}
  second: *selection
  condition: first and second
`
	a, b := ExtractFileV2(alias), ExtractFileV2(alias)
	if len(a.Errors)+len(b.Errors) > 0 {
		t.Fatalf("aliases: %+v %+v", a, b)
	}
	x, y := a.Filters[0], b.Filters[0]
	x.Selections[0].Expression.Condition.WildcardValue.Tokens[0].Value = "changed"
	x.LogSource["product"] = "changed"
	x.Rules[0] = "changed"
	if x.Selections[1].Expression.Condition.WildcardValue.Tokens[0].Value == "changed" || x.Expression.Children[0].Condition.WildcardValue.Tokens[0].Value == "changed" || y.Selections[0].Expression.Condition.WildcardValue.Tokens[0].Value == "changed" || y.LogSource["product"] != "windows" || y.Rules[0] != "external" {
		t.Fatal("filter trees or API results share mutable ownership")
	}
}

func TestGlobalFilterV2RejectsMalformedAtomically(t *testing.T) {
	for _, doc := range []string{
		strings.Replace(globalFilterFixture, "rules: any", "rules: []", 1),
		strings.Replace(globalFilterFixture, "rules: any", "rules: [same, same]", 1),
		strings.Replace(globalFilterFixture, "rules: any", "rules: [1]", 1),
		strings.Replace(globalFilterFixture, "rules: any", "rules: Any", 1),
		strings.Replace(globalFilterFixture, "rules: any", "rules: other_rule", 1),
		strings.Replace(globalFilterFixture, "rules: any", "rules: [' ']", 1),
		strings.Replace(globalFilterFixture, "rules: any", "rules: any\n  rules: any", 1),
		strings.Replace(globalFilterFixture, "condition: not exclude_these_matches", "condition: [exclude_these_matches]", 1),
		strings.Replace(globalFilterFixture, "condition: not exclude_these_matches", "condition: unknown", 1),
		strings.Replace(globalFilterFixture, "condition: not exclude_these_matches", "condition: exclude_these_matches | count() > 2", 1),
		strings.Replace(globalFilterFixture, "    User|startswith: adm_", "    scalar", 1),
		strings.Replace(globalFilterFixture, "exclude_these_matches:\n    User|startswith: adm_", "exclude_these_matches: []", 1),
		strings.Replace(globalFilterFixture, "    User|startswith: adm_", "    F|unsupported: value", 1),
		strings.Replace(globalFilterFixture, "title: Synthetic tuning", "title: 42", 1),
		"status: stable\n" + globalFilterFixture,
		"detection: {selection: {F: x}, condition: selection}\n" + globalFilterFixture,
		strings.Replace(globalFilterFixture, "product: windows", "product: [windows]", 1),
		strings.Replace(globalFilterFixture, "filter:", "filter: !!str", 1),
		strings.Replace(globalFilterFixture, "exclude_these_matches:", "exclude_these_matches: !!str", 1),
	} {
		f := ExtractFileV2(globalFilterFixture + "---\n" + doc)
		if len(f.Errors) == 0 || len(f.Filters)+len(f.Rules)+len(f.Correlations) > 0 {
			t.Fatalf("malformed filter leaked output: %+v", f)
		}
	}
}

func TestGlobalFilterV2LimitsAndCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := ExtractFileV2Context(ctx, globalFilterFixture)
	if len(f.Errors) == 0 || len(f.Filters)+len(f.Rules)+len(f.Correlations) > 0 {
		t.Fatal("cancellation leaked output")
	}
	used := newParseBudget(context.Background(), defaultParseLimits())
	if got := extractFileV2(globalFilterFixture, used); len(got.Errors) > 0 {
		t.Fatalf("baseline: %+v", got)
	}
	for _, tc := range []struct {
		name string
		set  func(*parseLimits)
	}{
		{"work", func(l *parseLimits) { l.work = used.work - 1 }},
		{"nodes", func(l *parseLimits) { l.nodes = used.nodes - 1 }},
		{"conditions", func(l *parseLimits) { l.conditions = used.conditions - 1 }},
		{"output bytes", func(l *parseLimits) { l.outputBytes = used.outputBytes - 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := defaultParseLimits()
			tc.set(&l)
			f := guardedWithLimits(context.Background(), globalFilterFixture, l, func(b *parseBudget) *FileV2 { return extractFileV2(globalFilterFixture, b) }, func(message string) *FileV2 { return &FileV2{Errors: []string{message}} })
			if len(f.Errors) == 0 || len(f.Filters)+len(f.Rules)+len(f.Correlations) > 0 {
				t.Fatalf("limit leaked output: %+v", f)
			}
		})
	}
}
