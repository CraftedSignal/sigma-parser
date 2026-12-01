package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestGlobalFilterV2CommonMetadataPreservesStringsOrderAliasesAndJSON(t *testing.T) {
	doc := `title: Metadata filter
license: MIT
references: &common_metadata [alpha, beta]
tags: *common_metadata
logsource: {product: windows}
filter:
  rules: any
  selection: {Image: tool.exe}
  condition: selection
`
	f := ExtractFileV2(doc)
	if len(f.Errors) > 0 || len(f.Filters) != 1 {
		t.Fatalf("filter: %+v", f)
	}
	got := f.Filters[0]
	wantList := []string{"alpha", "beta"}
	if got.License == nil || *got.License != "MIT" || !reflect.DeepEqual(got.References, wantList) || !reflect.DeepEqual(got.Tags, wantList) {
		t.Fatalf("common metadata was not preserved: %+v", got)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var round FileV2
	if err := json.Unmarshal(raw, &round); err != nil || !reflect.DeepEqual(f, &round) {
		t.Fatalf("metadata JSON roundtrip: %v", err)
	}
}

func TestGlobalFilterV2CommonMetadataPreservesMergedValues(t *testing.T) {
	doc := `<<: &shared_metadata
  references: [alpha, beta]
  tags: [attack.t1234]
  license: MIT
title: Metadata filter
logsource: {product: windows}
filter:
  rules: any
  selection: {Image: tool.exe}
  condition: selection
`
	f := ExtractFileV2(doc)
	if len(f.Errors) > 0 || len(f.Filters) != 1 {
		t.Fatalf("merged filter metadata: %+v", f)
	}
	got := f.Filters[0]
	if got.License == nil || *got.License != "MIT" || !reflect.DeepEqual(got.References, []string{"alpha", "beta"}) || !reflect.DeepEqual(got.Tags, []string{"attack.t1234"}) {
		t.Fatalf("merged metadata was not preserved: %+v", got)
	}
}

func TestGlobalFilterV2CommonMetadataTypeAndDuplicateValidation(t *testing.T) {
	for _, tc := range []struct{ name, metadata string }{
		{"reference scalar", "references: https://example.test/a\n"},
		{"reference numeric element", "references: [123]\n"},
		{"reference timestamp element", "references: [2025-01-02]\n"},
		{"tags mapping", "tags: {attack: t1234}\n"},
		{"tag numeric element", "tags: [123]\n"},
		{"license numeric", "license: 123\n"},
		{"duplicate references", "references: [first]\nreferences: [second]\n"},
		{"duplicate tags", "tags: [first]\ntags: [second]\n"},
		{"custom metadata remains unsupported", "custom_meta: {owner: team}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := "title: Metadata filter\n" + tc.metadata + "logsource: {product: windows}\nfilter:\n  rules: any\n  selection: {Image: tool.exe}\n  condition: selection\n"
			f := ExtractFileV2(doc)
			if len(f.Errors) == 0 || len(f.Filters) != 0 {
				t.Fatalf("invalid metadata was not rejected atomically: %+v", f)
			}
			if tc.name == "custom metadata remains unsupported" && !strings.Contains(strings.Join(f.Errors, " "), "unsupported metadata field custom_meta") {
				t.Fatalf("custom metadata error was not explicit: %v", f.Errors)
			}
		})
	}
}

func TestGlobalFilterV2CommonMetadataEmptyAndAbsentListsRemainDistinct(t *testing.T) {
	base := "title: Metadata filter\nlogsource: {product: windows}\nfilter:\n  rules: any\n  selection: {Image: tool.exe}\n  condition: selection\n"
	empty := ExtractFileV2(strings.Replace(base, "title: Metadata filter", "title: Metadata filter\nreferences: []\ntags: []", 1))
	absent := ExtractFileV2(base)
	if len(empty.Errors)+len(absent.Errors) > 0 || len(empty.Filters) != 1 || len(absent.Filters) != 1 {
		t.Fatalf("filters: empty=%+v absent=%+v", empty, absent)
	}
	if empty.Filters[0].References == nil || empty.Filters[0].Tags == nil || absent.Filters[0].References != nil || absent.Filters[0].Tags != nil {
		t.Fatal("authored empty lists were collapsed into absent metadata")
	}
	raw, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	var round FileV2
	if err := json.Unmarshal(raw, &round); err != nil || !reflect.DeepEqual(empty, &round) {
		t.Fatalf("empty metadata JSON roundtrip: %v", err)
	}
}

func TestGlobalFilterV2CommonMetadataSharesBudgetAndCancellation(t *testing.T) {
	doc := `title: Metadata filter
license: MIT
references: [alpha, beta]
tags: [one, two]
logsource: {product: windows}
filter:
  rules: any
  selection: {Image: tool.exe}
  condition: selection
`
	used := newParseBudget(context.Background(), defaultParseLimits())
	if got := extractFileV2(doc, used); len(got.Errors) > 0 {
		t.Fatalf("baseline: %+v", got)
	}
	for _, tc := range []struct {
		name string
		set  func(*parseLimits)
	}{
		{"work", func(l *parseLimits) { l.work = used.work - 1 }},
		{"nodes", func(l *parseLimits) { l.nodes = used.nodes - 1 }},
		{"output bytes", func(l *parseLimits) { l.outputBytes = used.outputBytes - 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := defaultParseLimits()
			tc.set(&limits)
			got := guardedWithLimits(context.Background(), doc, limits, func(b *parseBudget) *FileV2 { return extractFileV2(doc, b) }, func(message string) *FileV2 { return &FileV2{Errors: []string{message}} })
			if len(got.Errors) == 0 || len(got.Filters) != 0 {
				t.Fatalf("limited parse exposed partial filter: %+v", got)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := ExtractFileV2Context(ctx, doc)
	if len(got.Errors) == 0 || len(got.Filters) != 0 {
		t.Fatalf("canceled parse exposed metadata: %+v", got)
	}
}

func TestOrdinaryRuleTagListsDoNotUseFilterMetadataTagInventory(t *testing.T) {
	const itemCount = 33000
	var source strings.Builder
	source.WriteString("title: Large ordinary metadata list\ntags:\n")
	source.WriteString(strings.Repeat("  - ordinary\n", itemCount))
	source.WriteString("logsource: {product: windows}\ndetection:\n  selection: {Image: tool.exe}\n  condition: selection\n")
	result := ExtractConditions(source.String())
	if len(result.Errors) > 0 || len(result.Conditions) != 1 {
		t.Fatalf("ordinary rule metadata was charged as filter metadata: errors=%v conditions=%d", result.Errors, len(result.Conditions))
	}
}
