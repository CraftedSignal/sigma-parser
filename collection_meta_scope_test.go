package sigma

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

const collectionMetaGlobal = `action: global
id: 122929f4-2d8d-401d-bdc9-89a02e602f62
logsource: {product: windows}
detection:
  inherited: {Inherited: yes}
  condition: inherited
---
title: Event
name: event_rule
`

const collectionMetaCorrelation = `title: Correlation
name: correlation_rule
correlation:
  type: temporal
  rules: [122929f4-2d8d-401d-bdc9-89a02e602f62]
  timespan: 1h
`

const collectionMetaFilter = `title: Filter
logsource: {category: test}
filter:
  rules: any
  selection: {Excluded: yes}
  condition: selection
`

// Collection actions describe detection-rule inheritance. Dedicated meta rules
// retain their authored identity and logsource, and do not become repeat bases.
// Pinned pySigma collection.py dispatches both before its global/repeat merge.
func TestCollectionMetaDocumentsDoNotInheritGlobals(t *testing.T) {
	input := collectionMetaGlobal + "---\n" + collectionMetaCorrelation
	for name, file := range map[string]*File{
		"file": ExtractFile(input), "context": ExtractFileContext(context.Background(), input),
	} {
		if len(file.Errors) != 0 || len(file.Correlations) != 1 || len(file.Rules) != 0 {
			t.Fatalf("%s: global identity contaminated correlation: %+v", name, file)
		}
		c := file.Correlations[0]
		if c.ID != "" || len(c.Rules) != 1 || c.Rules[0].Rule.ID != "122929f4-2d8d-401d-bdc9-89a02e602f62" {
			t.Fatalf("%s: authored correlation identity/reference lost: %+v", name, c)
		}
	}
	input = collectionMetaGlobal + "---\n" + collectionMetaFilter
	for name, file := range map[string]*FileV2{
		"v2": ExtractFileV2(input), "context": ExtractFileV2Context(context.Background(), input),
		"options":         ExtractFileV2WithOptions(input, FileV2Options{}),
		"context options": ExtractFileV2ContextWithOptions(context.Background(), input, FileV2Options{}),
	} {
		if len(file.Errors) != 0 || len(file.Rules) != 1 || len(file.Filters) != 1 {
			t.Fatalf("%s: global detection contaminated filter: %+v", name, file)
		}
		filter := file.Filters[0]
		if filter.ID != "" || !reflect.DeepEqual(filter.LogSource, map[string]string{"category": "test"}) || len(filter.Selections) != 1 || filter.Selections[0].Name != "selection" {
			t.Fatalf("%s: filter inherited detection metadata: %+v", name, filter)
		}
	}
}

func TestCollectionMetaExplicitAliasesAndReset(t *testing.T) {
	correlation := strings.Replace(collectionMetaCorrelation, "  timespan: 1h", "  timespan: 1h\n  group-by: [peer]\n  aliases: {peer: {event_rule: Host}}", 1)
	file := ExtractFileV2(collectionMetaGlobal + "---\n" + correlation + "---\n" + collectionMetaFilter + `---
action: reset
---
title: Independent
name: independent
logsource: {category: test}
detection:
  sel: {Own: yes}
  condition: sel
`)
	if len(file.Errors) != 0 || len(file.Correlations) != 1 || len(file.Filters) != 1 || len(file.Rules) != 1 {
		t.Fatalf("mixed meta/reset sequence: %+v", file)
	}
	if !reflect.DeepEqual(file.Correlations[0].GroupByFor("event_rule"), []string{"Host"}) || file.Rules[0].ID != "" || len(file.Rules[0].Conditions) != 1 || file.Rules[0].Conditions[0].Field != "Own" || file.Rules[0].LogSource.Product != "" {
		t.Fatalf("explicit aliases or reset changed: %+v", file)
	}
}

func TestCollectionMetaDocumentsPreserveRepeatPredecessor(t *testing.T) {
	for _, meta := range []string{collectionMetaCorrelation, collectionMetaFilter} {
		// Use a named reference so the intentionally shared detection IDs do not
		// make this independent repeat control ambiguous.
		if meta == collectionMetaCorrelation {
			meta = "title: Correlation\nname: correlation_rule\ncorrelation: {type: temporal, rules: [event_rule], timespan: 1h, generate: true}\n"
		}
		file := ExtractFileV2(collectionMetaGlobal + "---\n" + meta + "---\naction: repeat\nname: repeated\ntitle: Repeated\n")
		if len(file.Errors) != 0 || len(file.Rules) != 2 || file.Rules[1].Name != "repeated" || len(file.Rules[1].Conditions) != 1 || file.Rules[1].Conditions[0].Field != "Inherited" {
			t.Fatalf("meta rule replaced prior detection for repeat: %+v", file)
		}
	}
}
