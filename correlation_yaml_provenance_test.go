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
		{"title: Count", "title: 2024-01-02"},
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

func TestCollectionOverlayPreservesIdentityTagProvenance(t *testing.T) {
	base := `action: global
level: medium
---
title: Event
detection: {sel: {event: ok}, condition: sel}
---
action: repeat
title: 2024-01-02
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
		t.Fatalf("timestamp title override was accepted as a lookup identity: %+v", file)
	}
	valid := strings.Replace(base, "title: 2024-01-02", "title: !!str 2024-01-02", 1)
	if file := ExtractFile(valid); len(file.Errors) != 0 || len(file.Rules) != 2 || len(file.Correlations) != 1 {
		t.Fatalf("explicit string title was lost in collection overlay: %+v", file)
	}
}
