package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// pySigma accepts scalar references and empty target lists in addition to the
// formal schema's nonempty list; preserve which form the author supplied.
func TestGlobalFilterV2TargetForms(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, scalar string
		isScalar, any      bool
		refs               []string
	}{
		{"lower any", "any", "any", true, true, nil},
		{"mixed any", "AnY", "AnY", true, true, nil},
		{"single reference", "'外部 rule'", "外部 rule", true, false, []string{"外部 rule"}},
		{"empty list", "[]", "", false, true, []string{}},
		{"literal any list", "[any]", "", false, false, []string{"any"}},
		{"reference list", "[one, two]", "", false, false, []string{"one", "two"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain := ExtractFileV2(strings.Replace(globalFilterFixture, "rules: any", "rules: "+tc.yaml, 1))
			if len(plain.Errors) > 0 {
				t.Errorf("target support: %v", plain.Errors)
			}
			doc := "name: 調整名\nauthor: 'A & B'\n" + strings.Replace(globalFilterFixture, "rules: any", "rules: "+tc.yaml, 1)
			for _, parse := range []func(string) *FileV2{ExtractFileV2, func(s string) *FileV2 { return ExtractFileV2Context(context.Background(), s) }} {
				f := parse(doc)
				if len(f.Errors) > 0 || len(f.Filters) != 1 {
					t.Fatalf("valid target form: %+v", f)
				}
				g := f.Filters[0]
				if g.AnyRule != tc.any || !reflect.DeepEqual(g.Rules, tc.refs) {
					t.Fatalf("target summary: %+v", g)
				}
				raw, err := json.Marshal(f)
				if err != nil {
					t.Fatal(err)
				}
				var round FileV2
				if err = json.Unmarshal(raw, &round); err != nil || !reflect.DeepEqual(f, &round) {
					t.Fatalf("roundtrip: %v", err)
				}
				var wire struct {
					Filters []struct {
						Name, Author string
						RulesScalar  *string
					}
				}
				if err = json.Unmarshal(raw, &wire); err != nil {
					t.Fatal(err)
				}
				w := wire.Filters[0]
				if w.Name != "調整名" || w.Author != "A & B" || (w.RulesScalar != nil) != tc.isScalar || tc.isScalar && *w.RulesScalar != tc.scalar {
					t.Fatalf("authored metadata missing: %s", raw)
				}
				legacy := ExtractFile(doc)
				if len(legacy.Errors) == 0 || len(legacy.Rules)+len(legacy.Correlations) > 0 {
					t.Fatal("legacy filter accepted")
				}
			}
		})
	}
}

func TestGlobalFilterV2TargetFormsRejectTypes(t *testing.T) {
	for _, replacement := range []string{"rules: null", "rules: true", "rules: 42", "rules: {}", "rules: [[]]", "rules: [null]", "rules: !!int '42'", "rules: !!str []", "rules: ''", "rules: ' '", "rules: [x, x]", "rules: any\n  rules: []"} {
		doc := strings.Replace(globalFilterFixture, "rules: any", replacement, 1)
		for _, parse := range []func(string) *FileV2{ExtractFileV2, func(s string) *FileV2 { return ExtractFileV2Context(context.Background(), s) }} {
			f := parse(globalFilterFixture + "---\n" + doc)
			if len(f.Errors) == 0 || len(f.Filters)+len(f.Rules)+len(f.Correlations) > 0 {
				t.Fatalf("invalid targets leaked: %+v", f)
			}
		}
	}
	for _, metadata := range []string{"name: 42", "name: []", "name: null", "author: true", "author: {}", "author: !!int '42'", "name: first\nname: second"} {
		f := ExtractFileV2(metadata + "\n" + globalFilterFixture)
		if len(f.Errors) == 0 || len(f.Filters)+len(f.Rules)+len(f.Correlations) > 0 {
			t.Fatalf("invalid metadata leaked: %+v", f)
		}
	}
}

func TestGlobalFilterV2TargetFormsOwnershipAndLimits(t *testing.T) {
	doc := "name: &reference '外部 rule'\nauthor: Example\n" + strings.Replace(globalFilterFixture, "rules: any", "rules: *reference", 1)
	a, b := ExtractFileV2(doc+"---\n"+doc), ExtractFileV2(doc)
	if len(a.Errors)+len(b.Errors) > 0 || len(a.Filters) != 2 {
		t.Fatalf("scalar alias: %+v %+v", a, b)
	}
	*a.Filters[0].RulesScalar = "changed"
	a.Filters[0].Rules[0] = "changed"
	if *a.Filters[1].RulesScalar != "外部 rule" || *b.Filters[0].RulesScalar != "外部 rule" || a.Filters[1].Rules[0] != "外部 rule" || b.Filters[0].Rules[0] != "外部 rule" {
		t.Fatal("scalar targets share mutable ownership")
	}
	for _, targets := range []string{"AnY", "'外部 rule'", "[]", "[any]"} {
		input := "name: Name\nauthor: Author\n" + strings.Replace(globalFilterFixture, "rules: any", "rules: "+targets, 1)
		used := newParseBudget(context.Background(), defaultParseLimits())
		if f := extractFileV2(input, used); len(f.Errors) > 0 {
			t.Fatal(f.Errors)
		}
		for _, tc := range []struct {
			name string
			set  func(*parseLimits)
		}{
			{"work", func(l *parseLimits) { l.work = used.work - 1 }},
			{"nodes", func(l *parseLimits) { l.nodes = used.nodes - 1 }},
			{"output", func(l *parseLimits) { l.outputBytes = used.outputBytes - 1 }},
		} {
			t.Run(targets+"/"+tc.name, func(t *testing.T) {
				limits := defaultParseLimits()
				tc.set(&limits)
				f := guardedWithLimits(context.Background(), input, limits, func(b *parseBudget) *FileV2 { return extractFileV2(input, b) }, func(message string) *FileV2 { return &FileV2{Errors: []string{message}} })
				if len(f.Errors) == 0 || len(f.Filters)+len(f.Rules)+len(f.Correlations) > 0 {
					t.Fatalf("limit leaked: %+v", f)
				}
			})
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if f := ExtractFileV2Context(ctx, input); len(f.Errors) == 0 || len(f.Filters) > 0 {
			t.Fatal("canceled filter returned output")
		}
	}
}
