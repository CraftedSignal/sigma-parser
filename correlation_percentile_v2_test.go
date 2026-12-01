package sigma

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func percentileOptionSource(option string) string {
	return strings.Replace(strings.Replace(correlationFieldListDocument("Duration"), "type: value_count", "type: value_percentile", 1), "        gte: 2", "        percentile: "+option+"\n        gte: 2", 1)
}

func TestPercentileOptionV2(t *testing.T) {
	got := ExtractFileV2(percentileOptionSource("95"))
	if len(got.Errors) != 0 || len(got.Correlations) != 1 {
		t.Fatalf("V2 must preserve explicit percentile option: %+v", got)
	}
}

func TestPercentileOptionExactAndLegacy(t *testing.T) {
	for _, tc := range []struct{ source, want string }{
		{"0", "0"}, {"95", "95"}, {"0x5f", "95"}, {"-1", "-1"}, {"101", "101"},
		{"9007199254740993", "9007199254740993"},
	} {
		t.Run(tc.source, func(t *testing.T) {
			source := percentileOptionSource(tc.source)
			for name, run := range map[string]func(string) *FileV2{"default": ExtractFileV2, "context": func(s string) *FileV2 { return ExtractFileV2Context(context.Background(), s) }} {
				f := run(source)
				if len(f.Errors) != 0 || len(f.Correlations) != 1 || f.Correlations[0].Percentile == nil || *f.Correlations[0].Percentile != tc.want || len(f.Correlations[0].Conditions) != 1 || f.Correlations[0].Conditions[0].NumberText != "2" {
					t.Fatalf("%s: wrong metadata: %+v", name, f)
				}
				encoded, err := json.Marshal(f)
				if err != nil {
					t.Fatal(err)
				}
				var decoded FileV2
				if err = json.Unmarshal(encoded, &decoded); err != nil {
					t.Fatal(err)
				}
				if decoded.Correlations[0].Percentile == nil || *decoded.Correlations[0].Percentile != tc.want {
					t.Fatalf("%s: JSON lost option: %s", name, encoded)
				}
			}
			for name, f := range map[string]*File{"default": ExtractFile(source), "context": ExtractFileContext(context.Background(), source)} {
				if len(f.Errors) == 0 || len(f.Correlations) != 0 || len(f.Rules) != 0 {
					t.Fatalf("%s: legacy accepted option: %+v", name, f)
				}
			}
		})
	}
	source := strings.Replace(correlationFieldListDocument("Duration"), "type: value_count", "type: value_percentile", 1)
	f := ExtractFileV2(source)
	if len(f.Errors) > 0 || f.Correlations[0].Percentile != nil {
		t.Fatalf("optionless form changed: %+v", f)
	}
	encoded, err := json.Marshal(f.Correlations[0])
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]json.RawMessage
	if err = json.Unmarshal(encoded, &object); err != nil {
		t.Fatal(err)
	}
	if _, ok := object["percentile"]; ok {
		t.Fatalf("optionless JSON changed: %s", encoded)
	}
}

func TestPercentileOptionUnsupportedAndMalformed(t *testing.T) {
	for _, value := range []string{"'95'", "95.0", "1e2", "true", "null", ".inf", "[95]", "{a: 95}", "!!float 95"} {
		t.Run(value, func(t *testing.T) {
			f := ExtractFileV2(percentileOptionSource(value))
			if len(f.Errors) == 0 || len(f.Correlations) != 0 || len(f.Rules) != 0 {
				t.Fatalf("unexpected result: %+v", f)
			}
		})
	}
	for _, typ := range []string{"value_avg", "event_count", "value_count"} {
		source := strings.Replace(percentileOptionSource("95"), "type: value_percentile", "type: "+typ, 1)
		f := ExtractFileV2(source)
		if len(f.Errors) == 0 || len(f.Correlations) != 0 {
			t.Fatalf("%s accepted option: %+v", typ, f)
		}
	}
	duplicate := strings.Replace(percentileOptionSource("95"), "        gte: 2", "        percentile: 50\n        gte: 2", 1)
	if f := ExtractFileV2(duplicate); len(f.Errors) == 0 || len(f.Correlations) != 0 {
		t.Fatalf("duplicate accepted: %+v", f)
	}
}

func TestPercentileOptionNestedAliasesAndLimits(t *testing.T) {
	source := strings.Replace(percentileOptionSource("*p"), "        percentile: *p\n        gte: 2", "        gte: &p 95\n        percentile: *p", 1)
	source += `---
title: Outer
correlation:
    type: temporal
    rules: [counted]
    group-by: [Host]
    timespan: 1h
`
	f := ExtractFileV2(source)
	if len(f.Errors) != 0 || len(f.Correlations) != 1 || len(f.Correlations[0].Rules) != 1 || f.Correlations[0].Rules[0].Correlation == nil {
		t.Fatalf("nested parse: %+v", f)
	}
	child := f.Correlations[0].Rules[0].Correlation
	if child.Percentile == nil || *child.Percentile != "95" || f.Correlations[0].Percentile != nil {
		t.Fatalf("wrong option owner: parent=%+v child=%+v", f.Correlations[0], child)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if f := ExtractFileV2Context(ctx, source); len(f.Errors) == 0 || len(f.Correlations) != 0 {
		t.Fatalf("cancel: %+v", f)
	}
	leaf := &Correlation{Type: CorrelationValuePercentile}
	outer := &Correlation{Rules: []CorrelationRule{{Correlation: leaf}, {Correlation: leaf}}}
	limits := defaultParseLimits()
	limits.outputBytes = 3
	result := guardedWithLimits(context.Background(), "", limits, func(b *parseBudget) *FileV2 {
		b.percentiles = map[*Correlation]string{leaf: "95"}
		file := &File{Correlations: []*Correlation{outer}}
		b.checkFileOutput(file)
		return fileToV2(file, b)
	}, func(msg string) *FileV2 { return &FileV2{Errors: []string{msg}} })
	if len(result.Errors) == 0 || len(result.Correlations) != 0 {
		t.Fatalf("repeated serialization was not charged: %+v", result)
	}
}
