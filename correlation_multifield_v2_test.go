package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// This helper will use the new opt-in extraction API once implemented.
func multiFieldResult(source string) ([]string, []string) {
	f := ExtractFileV2(source)
	if len(f.Correlations) == 0 {
		return nil, f.Errors
	}
	return f.Correlations[0].MetricFields, f.Errors
}

func TestMultiFieldValueCountOptIn(t *testing.T) {
	got, errs := multiFieldResult(correlationFieldListDocument("[User, Workstation, User]"))
	if len(errs) != 0 || !reflect.DeepEqual(got, []string{"User", "Workstation", "User"}) {
		t.Fatalf("want all authored fields in order; got %q errors %v", got, errs)
	}
}

func TestMultiFieldValueCountV2PublicAPIs(t *testing.T) {
	source := strings.Replace(correlationFieldListDocument("[User, 'user', User]"), "    group-by: [Host]", "    group-by: [peer]\n    aliases:\n        peer:\n            event_rule: Host", 1)
	source += `---
title: Outer
correlation:
    type: temporal
    rules: [counted]
    group-by: [Host]
    timespan: 1h
`
	for name, run := range map[string]func(string) *FileV2{"default": ExtractFileV2, "context": func(s string) *FileV2 { return ExtractFileV2Context(context.Background(), s) }} {
		t.Run(name, func(t *testing.T) {
			f := run(source)
			if len(f.Errors) != 0 || len(f.Correlations) != 1 || len(f.Correlations[0].Rules) != 1 {
				t.Fatalf("bad file: %+v", f)
			}
			child := f.Correlations[0].Rules[0].Correlation
			if child == nil || !reflect.DeepEqual(child.MetricFields, []string{"User", "user", "User"}) || len(child.Rules) != 1 || child.Rules[0].Rule == nil || child.Aliases["peer"]["event_rule"] != "Host" || len(child.Conditions) != 1 || child.Conditions[0].NumberText != "2" {
				t.Fatalf("lost metric or linked rule: %+v", child)
			}
			encoded, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			var decoded FileV2
			if err = json.Unmarshal(encoded, &decoded); err != nil {
				t.Fatal(err)
			}
			got := decoded.Correlations[0].Rules[0].Correlation
			if !reflect.DeepEqual(got.MetricFields, child.MetricFields) || got.Aliases["peer"]["event_rule"] != "Host" {
				t.Fatalf("JSON lost metric: %s", encoded)
			}
			childJSON, _ := json.Marshal(child)
			var object map[string]json.RawMessage
			if err := json.Unmarshal(childJSON, &object); err != nil {
				t.Fatal(err)
			}
			if _, exists := object["Field"]; exists {
				t.Fatalf("V2 exposed a singular projection: %s", childJSON)
			}
		})
	}
	legacy := ExtractFile(source)
	if len(legacy.Errors) == 0 || len(legacy.Correlations) != 0 || len(legacy.Rules) != 0 {
		t.Fatalf("legacy must reject atomically: %+v", legacy)
	}
}

func TestMultiFieldValueCountV2ValidationAndScalars(t *testing.T) {
	for _, field := range []string{"[]", "[User, null]", "[User, 123]", "[User, '']", "[[User]]", "!!str [User, Host]"} {
		t.Run(field, func(t *testing.T) {
			f := ExtractFileV2(correlationFieldListDocument(field))
			if len(f.Errors) == 0 || len(f.Rules) != 0 || len(f.Correlations) != 0 {
				t.Fatalf("malformed field accepted: %+v", f)
			}
		})
	}
	for _, field := range []string{"User", "[User]"} {
		f := ExtractFileV2(correlationFieldListDocument(field))
		if len(f.Errors) != 0 || len(f.Correlations) != 1 || !reflect.DeepEqual(f.Correlations[0].MetricFields, []string{"User"}) {
			t.Fatalf("scalar lost: %+v", f)
		}
	}
	for _, typ := range []string{"value_sum", "value_avg", "event_count"} {
		f := ExtractFileV2(strings.Replace(correlationFieldListDocument("[User, Host]"), "type: value_count", "type: "+typ, 1))
		if len(f.Errors) == 0 || len(f.Correlations) != 0 {
			t.Fatalf("%s list accepted: %+v", typ, f)
		}
	}
	src := strings.Replace(correlationFieldListDocument("[User, Host]"), "        gte: 2", "        field: User\n        gte: 2", 1)
	if f := ExtractFileV2(src); len(f.Errors) == 0 || len(f.Correlations) != 0 {
		t.Fatalf("duplicate field accepted: %+v", f)
	}
}

func TestMultiFieldValueCountV2LimitsAndCancellation(t *testing.T) {
	source := correlationFieldListDocument("[User, Host]")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if f := ExtractFileV2Context(ctx, source); len(f.Errors) == 0 || len(f.Correlations) != 0 {
		t.Fatalf("cancellation: %+v", f)
	}
	limits := defaultParseLimits()
	limits.outputBytes = 32
	f := guardedWithLimits(context.Background(), source, limits, func(b *parseBudget) *FileV2 {
		b.metricFields = make(map[*Correlation][]string)
		return fileToV2(extractFile(source, b), b)
	}, func(s string) *FileV2 { return &FileV2{Errors: []string{s}} })
	if len(f.Errors) == 0 || len(f.Correlations) != 0 || !strings.Contains(strings.Join(f.Errors, " "), "resource limit") {
		t.Fatalf("limit not atomic: %+v", f)
	}
}

func TestMultiFieldValueCountV2SharedReferencesAndIsolation(t *testing.T) {
	leaf := &Correlation{Type: CorrelationValueCount, GroupBy: []string{"alias"}, Aliases: map[string]map[string]string{"alias": {"r": "Host"}}}
	outer := &Correlation{Rules: []CorrelationRule{{Name: "a", Correlation: leaf}, {Name: "b", Correlation: leaf}}}
	original := []string{"User", "Workstation"}
	b := newParseBudget(context.Background(), defaultParseLimits())
	b.metricFields = map[*Correlation][]string{leaf: original}
	result := fileToV2(&File{Correlations: []*Correlation{outer}}, b)
	a, bref := result.Correlations[0].Rules[0].Correlation, result.Correlations[0].Rules[1].Correlation
	if a != bref || !reflect.DeepEqual(a.GroupByFor("r"), []string{"Host"}) {
		t.Fatalf("references/alias lost: %+v %+v", a, bref)
	}
	a.MetricFields[0] = "Changed"
	a.GroupBy[0] = "Other"
	a.Aliases["alias"]["r"] = "Other"
	if original[0] != "User" || leaf.GroupBy[0] != "alias" || leaf.Aliases["alias"]["r"] != "Host" {
		t.Fatal("converted metadata aliases internal mutable storage")
	}
}

func TestMultiFieldValueCountV2CountsSharedFieldsAtEveryOutput(t *testing.T) {
	leaf := &Correlation{Type: CorrelationValueCount}
	outer := &Correlation{Rules: []CorrelationRule{{Correlation: leaf}, {Correlation: leaf}}}
	limits := defaultParseLimits()
	limits.outputBytes = 9
	result := guardedWithLimits(context.Background(), "", limits, func(b *parseBudget) *FileV2 {
		b.metricFields = map[*Correlation][]string{leaf: {"one", "two"}}
		file := &File{Correlations: []*Correlation{outer}}
		b.checkFileOutput(file)
		return fileToV2(file, b)
	}, func(message string) *FileV2 { return &FileV2{Errors: []string{message}} })
	if len(result.Errors) == 0 || len(result.Correlations) != 0 {
		t.Fatalf("shared child field output escaped budget: %+v", result)
	}
}

func TestMultiFieldValueCountV2AliasAndConditions(t *testing.T) {
	source := strings.Replace(correlationFieldListDocument("*fields"), "group-by: [Host]", "group-by: &fields [User, 'user']", 1)
	source = strings.Replace(source, "        gte: 2", "        gte: 2\n        lte: 7", 1)
	file := ExtractFileV2(source)
	if len(file.Errors) > 0 || len(file.Correlations) != 1 || !reflect.DeepEqual(file.Correlations[0].MetricFields, []string{"User", "user"}) || len(file.Correlations[0].Conditions) != 2 {
		t.Fatalf("YAML alias or range lost: %+v", file)
	}
	if got := file.DetectionRules(); len(got) != 1 || got[0].Name != "event_rule" {
		t.Fatalf("detection rules lost: %+v", got)
	}
	file.Correlations[0].MetricFields[0] = "changed"
	if file.Correlations[0].GroupBy[0] != "User" {
		t.Fatal("metric fields alias group-by storage")
	}
}
