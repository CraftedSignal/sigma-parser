package sigma

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

const scopeRule = `title: Scoped rule
scope:
  - server
  - workstation
detection:
  selection: {Image: cmd.exe}
  condition: selection
`

func TestScopeMetadataIsPreservedAcrossPublicAPIs(t *testing.T) {
	want := []string{"server", "workstation"}
	for name, got := range map[string][]string{
		"conditions":         ExtractConditions(scopeRule).Scope,
		"context conditions": ExtractConditionsContext(context.Background(), scopeRule).Scope,
		"semantic":           AnalyzeQuery(scopeRule).Scope,
		"context semantic":   AnalyzeQueryContext(context.Background(), scopeRule).Scope,
		"file":               ExtractFile(scopeRule).Rules[0].Scope,
		"context file":       ExtractFileContext(context.Background(), scopeRule).Rules[0].Scope,
		"file v2":            ExtractFileV2(scopeRule).Rules[0].Scope,
		"context file v2":    ExtractFileV2Context(context.Background(), scopeRule).Rules[0].Scope,
	} {
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s scope = %#v, want %#v", name, got, want)
		}
	}
}

func TestScopeMetadataOptionalAndPreservesEmptyList(t *testing.T) {
	for name, tc := range map[string]struct {
		source string
		want   []string
	}{
		"absent":     {"title: t\ndetection: {sel: {A: b}, condition: sel}\n", nil},
		"empty list": {"title: t\nscope: []\ndetection: {sel: {A: b}, condition: sel}\n", []string{}},
	} {
		got := ExtractFile(tc.source)
		if len(got.Errors) != 0 || len(got.Rules) != 1 || !reflect.DeepEqual(got.Rules[0].Scope, tc.want) {
			t.Errorf("%s: file=%+v", name, got)
		}
	}
}

func TestScopeMetadataFlowsThroughCollectionsAndIsCopiedToSemantic(t *testing.T) {
	collection := `action: global
scope: [server]
---
title: Scoped collection rule
detection:
  selection: {A: one}
  condition: selection
---
action: repeat
scope: [workstation]
detection:
  selection: {B: two}
  condition: selection
`
	file := ExtractFile(collection)
	if len(file.Errors) != 0 || len(file.Rules) != 2 || !reflect.DeepEqual(file.Rules[0].Scope, []string{"server"}) || !reflect.DeepEqual(file.Rules[1].Scope, []string{"workstation"}) {
		t.Fatalf("collection scopes not preserved: %+v", file)
	}
	source := &ParseResult{Scope: []string{"server"}}
	semantic := semanticFromExtraction(source)
	source.Scope[0] = "mutated"
	if !reflect.DeepEqual(semantic.Scope, []string{"server"}) {
		t.Fatalf("semantic scope aliases extraction result: %v", semantic.Scope)
	}
}

func TestScopeRequiresASequenceOfStringsWithAtLeastTwoUnicodeCharacters(t *testing.T) {
	for _, tc := range []struct {
		name  string
		scope string
		valid bool
	}{
		{name: "plain list", scope: "[server, workstation]", valid: true},
		{name: "explicit sequence and strings", scope: "!!seq [!!str 42, !!str αβ]", valid: true},
		{name: "two unicode characters", scope: "[éβ]", valid: true},
		{name: "scalar string", scope: "server"},
		{name: "null", scope: "null"},
		{name: "number list item", scope: "[12]"},
		{name: "short string", scope: "[x]"},
		{name: "one unicode character", scope: "[é]"},
		{name: "mapping", scope: "{name: server}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "title: t\nscope: " + tc.scope + "\ndetection: {sel: {A: b}, condition: sel}\n"
			file := ExtractFile(source)
			parsed := ExtractConditions(source)
			if tc.valid {
				if len(file.Errors) != 0 || len(file.Rules) != 1 || len(parsed.Errors) != 0 {
					t.Fatalf("valid scope rejected: file=%+v parsed=%+v", file, parsed)
				}
				return
			}
			if len(file.Errors) == 0 || len(file.Rules) != 0 || len(parsed.Errors) == 0 || !strings.Contains(strings.Join(file.Errors, " "), "scope") {
				t.Fatalf("invalid scope was accepted or not diagnosed: file=%+v parsed=%+v", file, parsed)
			}
		})
	}
}

func TestScopeYAMLTagProvenanceSurvivesAliases(t *testing.T) {
	for _, tc := range []struct {
		name  string
		items string
		valid bool
	}{
		{name: "explicit strings through alias", items: "[!!str server, !!str workstation]", valid: true},
		{name: "numeric tag through alias", items: "[12]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "title: t\n_scope_values: &scope_values " + tc.items + "\nscope: *scope_values\ndetection: {sel: {A: b}, condition: sel}\n"
			file := ExtractFile(source)
			if tc.valid && (len(file.Errors) != 0 || len(file.Rules) != 1) {
				t.Fatalf("valid aliased scope rejected: %+v", file)
			}
			if !tc.valid && (len(file.Errors) == 0 || len(file.Rules) != 0) {
				t.Fatalf("invalid aliased scope accepted: %+v", file)
			}
		})
	}

	taggedScalar := ExtractFile("title: t\nscope: !!str [server]\ndetection: {sel: {A: b}, condition: sel}\n")
	if len(taggedScalar.Errors) == 0 || len(taggedScalar.Rules) != 0 {
		t.Fatalf("scalar explicitly tagged as string was accepted as a scope list: %+v", taggedScalar)
	}
}

func TestScopeRequiresAuthoredStringKeyWithoutMergeTagConflict(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source string
		valid  bool
	}{
		{
			name: "explicit string key",
			source: `title: t
!!str scope: [server]
detection: {sel: {A: b}, condition: sel}
`,
			valid: true,
		},
		{
			name: "custom tagged key",
			source: `title: t
!foo scope: [server]
detection: {sel: {A: b}, condition: sel}
`,
		},
		{
			name: "merged key tag conflict",
			source: `title: t
_scope_a: &scope_a
  scope: [server]
_scope_b: &scope_b
  !foo scope: [server]
<<: [*scope_a, *scope_b]
detection: {sel: {A: b}, condition: sel}
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := ExtractFile(tc.source)
			if tc.valid {
				if len(file.Errors) != 0 || len(file.Rules) != 1 || !reflect.DeepEqual(file.Rules[0].Scope, []string{"server"}) {
					t.Fatalf("valid scope key provenance was rejected: %+v", file)
				}
				return
			}
			if len(file.Errors) == 0 || len(file.Rules) != 0 || !strings.Contains(strings.Join(file.Errors, " "), "scope") {
				t.Fatalf("invalid scope key provenance was accepted: %+v", file)
			}
		})
	}
}
