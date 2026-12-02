package sigma

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestCorrelationRequiresAuthoredStringProvenance(t *testing.T) {
	baseRule := "title: Event\nname: event_rule\ndetection:\n  sel: {event: ok}\n  condition: sel\n"
	baseCorr := "---\ntitle: Count\nname: count\ncorrelation:\n  type: value_count\n  rules: [event_rule]\n  timespan: 1h\n  group-by: [Host]\n  condition: {field: User, gte: 2}\n"
	cases := []struct {
		name, source string
		valid        bool
	}{
		{"date group by", strings.Replace(baseCorr, "[Host]", "[2024-01-02]", 1), false},
		{"explicit string date", strings.Replace(baseCorr, "[Host]", "[!!str 2024-01-02]", 1), true},
		{"boolean rules", strings.Replace(baseCorr, "[event_rule]", "[true]", 1), false},
		{"incompatible rules sequence tag", strings.Replace(baseCorr, "[event_rule]", "!!str [event_rule]", 1), false},
		{"explicit sequence tag", strings.Replace(baseCorr, "[event_rule]", "!!seq [event_rule]", 1), true},
		{"incompatible group-by sequence tag", strings.Replace(baseCorr, "[Host]", "!!str [Host]", 1), false},
		{"incompatible condition mapping tag", strings.Replace(baseCorr, "condition: {field:", "condition: !!str {field:", 1), false},
		{"incompatible correlation mapping tag", strings.Replace(baseCorr, "correlation:\n", "correlation: !!str\n", 1), false},
		{"integer field", strings.Replace(baseCorr, "field: User", "field: 12", 1), false},
		{"timestamp field", strings.Replace(baseCorr, "field: User", "field: 2024-01-02", 1), false},
		{"integer alias key", strings.Replace(baseCorr, "group-by: [Host]", "group-by: [Host]\n  aliases: {1: {event_rule: Host}}", 1), false},
		{"timestamp alias value", strings.Replace(baseCorr, "group-by: [Host]", "group-by: [peer]\n  aliases: {peer: {event_rule: 2024-01-02}}", 1), false},
		{"string alias", strings.Replace(baseCorr, "group-by: [Host]", "group-by: &fields [!!str 2024-01-02]", 1), true},
		{"string shorthand", strings.Replace(baseCorr, "rules: [event_rule]", "rules: event_rule", 1), true},
		{"alias string", strings.Replace(baseCorr, "group-by: [Host]", "group-by: &fields [!!str Host]", 1), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			source := baseRule + tc.source
			for api, file := range map[string]*File{"file": ExtractFile(source), "context": ExtractFileContext(context.Background(), source)} {
				if tc.valid && len(file.Errors) != 0 {
					t.Errorf("%s rejected valid document: %+v", api, file)
				}
				if !tc.valid && len(file.Errors) == 0 {
					t.Errorf("%s accepted invalid scalar provenance", api)
				}
				if !tc.valid && (len(file.Rules) != 0 || len(file.Correlations) != 0) {
					t.Errorf("%s returned partial output: %+v", api, file)
				}
				if _, err := json.Marshal(file); err != nil {
					t.Errorf("%s JSON marshal: %v", api, err)
				}
			}
		})
	}
}

func TestCorrelationLookupIdentityUsesAuthoredStringTag(t *testing.T) {
	for _, replacement := range []struct{ old, new string }{
		{"name: event_rule", "name: 2024-01-02"},
		{"name: count", "name: true"},
	} {
		source := "title: Event\nname: event_rule\ndetection: {sel: {event: ok}, condition: sel}\n---\ntitle: Count\nname: count\ncorrelation: {type: event_count, rules: [event_rule], timespan: 1h, condition: {gte: 2}}\n"
		if replacement.old == "title: Count" {
			source = strings.Replace(source, "name: count\n", "", 1)
		}
		file := ExtractFile(strings.Replace(source, replacement.old, replacement.new, 1))
		if len(file.Errors) == 0 || len(file.Rules) != 0 || len(file.Correlations) != 0 {
			t.Errorf("identity %q accepted invalid provenance: %+v", replacement.new, file)
		}
	}
}

func TestCorrelationStringProvenanceSurvivesMergeAndOverlay(t *testing.T) {
	source := `title: Event
name: event_rule
detection: {sel: {event: ok}, condition: sel}
---
title: Count
name: count
correlation: &corr
  type: value_count
  rules: [event_rule]
  timespan: 1h
  group-by: [!!str 2024-01-02]
  condition: {field: User, gte: 2}
---
title: Override
name: override
correlation:
  <<: *corr
`
	file := ExtractFile(source)
	if len(file.Errors) != 0 {
		t.Fatalf("explicit string provenance was lost through merge: %+v", file)
	}
	if got := ExtractFileContext(context.Background(), strings.Replace(source, "[!!str 2024-01-02]", "[2024-01-02]", 1)); len(got.Errors) == 0 {
		t.Fatalf("timestamp provenance was lost through YAML merge")
	}
}

func TestTimestampDecodeKeepsDetectionValueAndRecordsTag(t *testing.T) {
	documents, err := yamlDocuments("title: Event\ndetection: {sel: {Created: 2024-01-02}, condition: sel}\n")
	if err != nil {
		t.Fatal(err)
	}
	detectionValue, _ := documents[0].get("detection")
	detection, _ := detectionValue.(orderedMap)
	selectionValue, _ := detection.get("sel")
	selection, _ := selectionValue.(orderedMap)
	entry, ok := selection.entry("Created")
	if !ok || entry.value != "2024-01-02" || entry.valueTag != "!!timestamp" {
		t.Fatalf("decoded timestamp value/provenance = %#v, want source string and !!timestamp", entry)
	}
}

func TestLargeOrdinaryDetectionArrayDoesNotConsumeCorrelationTagBudget(t *testing.T) {
	const count = 34000
	var source strings.Builder
	source.Grow(count * 12)
	source.WriteString("title: Large rule\nfalsepositives: [")
	for i := 0; i < count; i++ {
		if i > 0 {
			source.WriteByte(',')
		}
		source.WriteString("ordinary")
	}
	source.WriteString("]\ndetection: {selection: {event: ok}, condition: selection}\n")
	for api, errs := range map[string][]string{
		"ExtractConditions": ExtractConditions(source.String()).Errors,
		"AnalyzeQuery":      AnalyzeQuery(source.String()).Errors,
	} {
		if len(errs) != 0 {
			t.Errorf("%s rejected ordinary detection list: %v", api, errs)
		}
	}
}

func TestCollectionOverlayPreservesIdentityTagProvenance(t *testing.T) {
	base := `action: global
level: medium
---
title: Event
detection: {sel: {event: ok}, condition: sel}
---
action: repeat
name: true
---
title: Referenced
name: event_rule
detection: {sel: {event: ok}, condition: sel}
---
title: Count
name: count
correlation: {type: event_count, rules: [event_rule], timespan: 1h, condition: {gte: 2}}
`
	if file := ExtractFile(base); len(file.Errors) == 0 || len(file.Rules) != 0 || len(file.Correlations) != 0 {
		t.Fatalf("boolean name override was accepted as a lookup identity: %+v", file)
	}
	valid := strings.Replace(base, "name: true", "name: !!str true", 1)
	if file := ExtractFile(valid); len(file.Errors) != 0 || len(file.Rules) != 2 || len(file.Correlations) != 1 {
		t.Fatalf("explicit string title was lost in collection overlay: %+v", file)
	}
}

func TestRecursiveDocumentOverlayCannotLaunderAliasKeyTag(t *testing.T) {
	for _, key := range []struct{ source, text string }{
		{"true", "true"},
		{"1", "1"},
		{"2024-01-02", "2024-01-02"},
	} {
		base := "title: Event\nname: event_rule\ndetection: {sel: {event: ok}, condition: sel}\n---\naction: global\ncorrelation:\n  aliases: {" + key.source + ": {event_rule: Host}}\n---\ntitle: Count\nname: count\ncorrelation:\n  type: event_count\n  rules: [event_rule]\n  timespan: 1h\n  group-by: [\"" + key.text + "\"]\n  condition: {gte: 2}\n  aliases: {\"" + key.text + "\": {}}\n"
		partial := extractCorrelationOverlayForProvenance(base)
		if len(partial.Errors) == 0 || len(partial.Correlations) != 0 {
			t.Errorf("partial overlay laundered %q alias key: %+v", key.source, partial)
		}
		completeSource := strings.Replace(base, "{\""+key.text+"\": {}}", "{\""+key.text+"\": {event_rule: Host}}", 1)
		complete := extractCorrelationOverlayForProvenance(completeSource)
		if len(complete.Errors) != 0 || len(complete.Correlations) != 1 {
			t.Errorf("complete string override of %q alias key failed: %+v", key.source, complete)
		}
	}
}

func TestDocumentOverlayRetainsBothConflictingAliasKeyTags(t *testing.T) {
	for _, pair := range []struct{ global, local string }{
		{"\"true\"", "true"},
		{"true", "\"true\""},
	} {
		source := "title: Event\nname: event_rule\ndetection: {sel: {event: ok}, condition: sel}\n---\naction: global\ncorrelation:\n  aliases: {" + pair.global + ": {event_rule: Host}}\n---\ntitle: Count\nname: count\ncorrelation:\n  type: event_count\n  rules: [event_rule]\n  timespan: 1h\n  group-by: [\"true\"]\n  condition: {gte: 2}\n  aliases: {" + pair.local + ": {another_rule: OtherHost}}\n"
		file := extractCorrelationOverlayForProvenance(source)
		if len(file.Errors) == 0 || len(file.Correlations) != 0 {
			t.Errorf("partial overlay lost conflicting key tags %s -> %s: %+v", pair.global, pair.local, file)
		}
	}
}

func TestCorrelationMergedAliasKeysRejectTypedConflicts(t *testing.T) {
	for _, aliases := range []string{
		"{<<: *defaults, \"true\": {event_rule: OtherHost}}",
		"{\"true\": {event_rule: OtherHost}, <<: *defaults}",
		"{<<: [*defaults, *more]}",
	} {
		defaults := "defaults: &defaults {true: {event_rule: Host}}"
		if strings.Contains(aliases, "*more") {
			defaults += "\n        more: &more {\"true\": {event_rule: OtherHost}}"
		}
		source := "title: Event\nname: event_rule\ndetection: {sel: {event: ok}, condition: sel}\n---\ntitle: Count\nname: count\ncorrelation:\n  type: event_count\n  rules: [event_rule]\n  timespan: 1h\n  " + defaults + "\n  aliases: " + aliases + "\n  condition: {gte: 2}\n"
		file := ExtractFile(source)
		if len(file.Errors) == 0 || len(file.Correlations) != 0 {
			t.Errorf("typed merge collision accepted for aliases %s: %+v", aliases, file)
		}
	}
	valid := `title: Event
name: event_rule
detection: {sel: {event: ok}, condition: sel}
---
title: Count
name: count
correlation:
  type: event_count
  rules: [event_rule]
  timespan: 1h
  group-by: [peer]
  condition: {gte: 2}
  peerDefaults: &defaults {peer: {event_rule: Host}}
  aliases: {<<: *defaults, peer: {event_rule: OtherHost}}
`
	if file := ExtractFile(valid); len(file.Errors) != 0 || len(file.Correlations) != 1 {
		t.Fatalf("same-tag explicit merge override rejected: %+v", file)
	}
}

func TestCorrelationAliasMappingsRequireMappingTags(t *testing.T) {
	source := strings.Replace(correlationFieldListDocument("User"), "condition:\n", "aliases: {peer: {event_rule: Host}}\n    condition:\n", 1)
	for _, invalid := range []string{
		strings.Replace(source, "aliases: {peer:", "aliases: !!str {peer:", 1),
		strings.Replace(source, "peer: {event_rule:", "peer: !!str {event_rule:", 1),
	} {
		for api, file := range map[string]*File{"file": ExtractFile(invalid), "context": ExtractFileContext(context.Background(), invalid)} {
			if len(file.Errors) == 0 || len(file.Correlations) != 0 {
				t.Errorf("%s accepted incompatible alias mapping tag: %+v", api, file)
			}
		}
	}
}

func TestCorrelationMergeSourcesRequireMappingTags(t *testing.T) {
	for _, source := range []string{
		`defaults: &defaults !!str {type: event_count, rules: [event_rule], timespan: 1h}
title: Count
name: count
correlation:
  <<: *defaults
  condition: {gte: 2}
`,
		`title: Count
name: count
correlation:
  type: event_count
  rules: [event_rule]
  timespan: 1h
  group-by: [peer]
  condition: {gte: 2}
  defaults: &defaults !!str {peer: {event_rule: Host}}
  aliases: {<<: *defaults}
`,
		`title: Count
name: count
correlation:
  type: event_count
  rules: [event_rule]
  timespan: 1h
  condition: {gte: 2}
  defaults: &defaults !!str {peer: {event_rule: Host}}
  other: &other {peer: {event_rule: Host}}
  aliases: {<<: [*other, *defaults]}
`,
	} {
		for api, file := range map[string]*File{"file": ExtractFile(source), "context": ExtractFileContext(context.Background(), source)} {
			if len(file.Errors) == 0 || len(file.Correlations) != 0 {
				t.Errorf("%s accepted incompatible merge-source mapping tag: %+v", api, file)
			}
		}
	}
	valid := `title: Event
name: event_rule
detection: {sel: {event: ok}, condition: sel}
---
defaults: &defaults !!map {type: event_count, rules: [event_rule], timespan: 1h}
title: Count
name: count
correlation:
  <<: *defaults
  condition: {gte: 2}
`
	for api, file := range map[string]*File{"file": ExtractFile(valid), "context": ExtractFileContext(context.Background(), valid)} {
		if len(file.Errors) != 0 || len(file.Correlations) != 1 {
			t.Errorf("%s rejected valid !!map merge source: %+v", api, file)
		}
	}
}

func TestRootMergeMappingTagsAreCheckedOnlyForContributingCorrelations(t *testing.T) {
	invalid := `defaults: &defaults !!str {correlation: {type: event_count, rules: [event_rule], timespan: 1h, condition: {gte: 1}}}
<<: *defaults
title: Count
name: count
`
	invalidSequence := `defaults: &defaults !!str {correlation: {type: event_count, rules: [event_rule], timespan: 1h, condition: {gte: 1}}}
<<: [*defaults]
title: Count
name: count
`
	for _, source := range []string{invalid, invalidSequence} {
		for api, file := range map[string]*File{"file": ExtractFile(source), "context": ExtractFileContext(context.Background(), source)} {
			if len(file.Errors) == 0 || len(file.Correlations) != 0 {
				t.Errorf("%s accepted incompatible contributing root merge tag: %+v", api, file)
			}
		}
	}
	ordinary := `defaults: &defaults !!str {title: Ordinary, detection: {selection: {event: ok}, condition: selection}}
<<: *defaults
`
	for api, errs := range map[string][]string{
		"ExtractConditions": ExtractConditions(ordinary).Errors,
		"AnalyzeQuery":      AnalyzeQuery(ordinary).Errors,
	} {
		if len(errs) != 0 {
			t.Errorf("%s rejected ordinary tagged root merge: %v", api, errs)
		}
	}
	overridden := `title: Event
name: event_rule
detection: {sel: {event: ok}, condition: sel}
---
defaults: &defaults !!str {correlation: {type: event_count, rules: [event_rule], timespan: 1h, condition: {gte: 1}}}
<<: *defaults
title: Count
name: count
correlation: {type: event_count, rules: [event_rule], timespan: 1h, condition: {gte: 2}}
`
	if file := ExtractFile(overridden); len(file.Errors) != 0 || len(file.Correlations) != 1 {
		t.Fatalf("incompatible root merge source that is fully overridden rejected: %+v", file)
	}
}

func TestDocumentOverlaysRetainMappingTagProvenance(t *testing.T) {
	const rule = `title: Event
name: event_rule
detection: {sel: {event: ok}, condition: sel}
---
action: global
`
	base := func(correlation string) string {
		return rule + "---\naction: global\ncorrelation: " + correlation + "\n"
	}
	partialAndComplete := []struct {
		name, global, local string
		valid               bool
	}{
		{"correlation map", `!!str {type: event_count, rules: [event_rule], timespan: 1h}`, `  condition: {gte: 2}`, false},
		{"correlation complete map", `!!str {type: event_count, rules: [event_rule], timespan: 1h}`, `  type: event_count\n  rules: [event_rule]\n  timespan: 1h\n  condition: {gte: 2}`, true},
		{"condition map", `{type: event_count, rules: [event_rule], timespan: 1h, condition: !!str {gte: 1, lte: 5}}`, `  condition: {gte: 2}`, false},
		{"condition complete map", `{type: event_count, rules: [event_rule], timespan: 1h, condition: !!str {gte: 1, lte: 5}}`, `  condition: {gte: 2, lte: 5}`, true},
		{"aliases map", `{type: event_count, rules: [event_rule], timespan: 1h, group-by: [peer], condition: {gte: 2}, aliases: !!str {peer: {event_rule: Host}}}`, `  aliases: {}`, false},
		{"aliases complete map", `{type: event_count, rules: [event_rule], timespan: 1h, group-by: [peer], condition: {gte: 2}, aliases: !!str {peer: {event_rule: Host}}}`, `  aliases: {peer: {event_rule: OtherHost}}`, true},
		{"nested alias map", `{type: event_count, rules: [event_rule], timespan: 1h, group-by: [peer], condition: {gte: 2}, aliases: {peer: !!str {event_rule: Host}}}`, `  aliases: {peer: {}}`, false},
		{"nested alias complete map", `{type: event_count, rules: [event_rule], timespan: 1h, group-by: [peer], condition: {gte: 2}, aliases: {peer: !!str {event_rule: Host}}}`, `  aliases: {peer: {event_rule: OtherHost}}`, true},
	}
	for _, tc := range partialAndComplete {
		t.Run(tc.name, func(t *testing.T) {
			global := base(tc.global)
			update := "---\ntitle: Count\nname: count\ncorrelation:\n" + strings.ReplaceAll(tc.local, `\n`, "\n") + "\n"
			source := global + update
			file := extractCorrelationOverlayForProvenance(source)
			if tc.valid && (len(file.Errors) != 0 || len(file.Correlations) != 1) {
				t.Errorf("complete mapping override rejected: %+v", file)
			}
			if !tc.valid && (len(file.Errors) == 0 || len(file.Correlations) != 0) {
				t.Errorf("partial mapping override laundered inherited tag: %+v", file)
			}
		})
	}
}

func TestCorrelationStringListsRequireSequenceNodeTag(t *testing.T) {
	for _, source := range []string{
		strings.Replace(correlationFieldListDocument("[User]"), "[User]", "!!str [User]", 1),
		strings.Replace(correlationFieldListDocument("[User]"), "[User]", "!!map [User]", 1),
		strings.Replace(correlationFieldListDocument("[User]"), "[User]", "!custom [User]", 1),
	} {
		for api, file := range map[string]*File{"file": ExtractFile(source), "context": ExtractFileContext(context.Background(), source)} {
			if len(file.Errors) == 0 || len(file.Correlations) != 0 {
				t.Errorf("%s accepted incompatible condition.field sequence tag: %+v", api, file)
			}
		}
	}
	valid := strings.Replace(correlationFieldListDocument("[User]"), "[User]", "!!seq [User]", 1)
	if file := ExtractFile(valid); len(file.Errors) != 0 || len(file.Correlations) != 1 {
		t.Fatalf("explicit !!seq list tag rejected: %+v", file)
	}
}

// Exercise the recursive overlay primitive directly. Authored meta documents
// intentionally bypass collection globals; these checks still protect the
// tag provenance mechanism used by detection global/repeat and YAML overlays.
func extractCorrelationOverlayForProvenance(source string) *File {
	b := budgetFrom(nil)
	documents, err := yamlDocuments(source, b)
	if err != nil {
		return &File{Errors: []string{err.Error()}}
	}
	var merged orderedMap
	for _, document := range documents {
		if isCorrelationDocument(document) {
			merged = mergeDocuments(merged, document, b)
		}
	}
	c, _, errs := parseCorrelation(merged, b)
	if len(errs) != 0 {
		return &File{Errors: errs}
	}
	return &File{Correlations: []*Correlation{c}}
}
