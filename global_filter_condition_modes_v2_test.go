package sigma

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const globalFilterPrivateThem = `title: Private selector probe
logsource: {category: test}
filter:
  rules: any
  _private: {A: yes}
  public: {B: yes}
  condition: 1 of them
`

func TestGlobalFilterThemSemanticsAreExplicit(t *testing.T) {
	for _, parse := range []struct {
		name string
		run  func(string) *FileV2
	}{
		{name: "default", run: ExtractFileV2},
		{name: "context", run: func(s string) *FileV2 { return ExtractFileV2Context(context.Background(), s) }},
	} {
		t.Run(parse.name, func(t *testing.T) {
			// Default behavior preserves the parser's legacy selector behavior.
			file := parse.run(globalFilterPrivateThem)
			if len(file.Errors) != 0 || len(file.Filters) != 1 {
				t.Fatalf("default parse: errors=%v filters=%d", file.Errors, len(file.Filters))
			}
			filter := file.Filters[0]
			if filter.ConditionMode != GlobalFilterConditionModeLegacy || filter.Expression == nil {
				t.Fatalf("default mode/result: mode=%q expression=%+v", filter.ConditionMode, filter.Expression)
			}
			if !hasStringContaining(file.Warnings, "legacy and pySigma") {
				t.Fatalf("default mode omitted dialect divergence warning: %v", file.Warnings)
			}
			if got := truthMatches(t, filter.Expression, map[string]string{"A": "YES", "B": "no"}); got {
				t.Fatal("legacy `1 of them` unexpectedly included the private selection")
			}
			if got := truthMatches(t, filter.Expression, map[string]string{"A": "no", "B": "YES"}); !got {
				t.Fatal("legacy `1 of them` omitted the public selection")
			}

			// The opt-in explicitly selects pySigma's filter-only expansion.
			pySigma := ExtractFileV2WithOptions(globalFilterPrivateThem, FileV2Options{
				GlobalFilterConditionMode: GlobalFilterConditionModePySigma,
			})
			if len(pySigma.Errors) != 0 || len(pySigma.Filters) != 1 {
				t.Fatalf("pySigma parse: errors=%v filters=%d", pySigma.Errors, len(pySigma.Filters))
			}
			gotFilter := pySigma.Filters[0]
			if gotFilter.ConditionMode != GlobalFilterConditionModePySigma || gotFilter.Expression == nil {
				t.Fatalf("pySigma mode/result: mode=%q expression=%+v", gotFilter.ConditionMode, gotFilter.Expression)
			}
			if !hasStringContaining(pySigma.Warnings, "legacy and pySigma") {
				t.Fatalf("pySigma mode omitted divergence warning: %v", pySigma.Warnings)
			}
			if got := truthMatches(t, gotFilter.Expression, map[string]string{"A": "YES", "B": "no"}); !got {
				t.Fatal("pySigma `1 of them` did not include the private selection")
			}

			raw, err := json.Marshal(pySigma)
			if err != nil {
				t.Fatal(err)
			}
			var decoded FileV2
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Filters[0].ConditionMode != GlobalFilterConditionModePySigma ||
				!hasStringContaining(decoded.Warnings, "legacy and pySigma") ||
				!truthMatches(t, decoded.Filters[0].Expression, map[string]string{"A": "YES", "B": "no"}) {
				t.Fatalf("JSON lost selected semantics or diagnostic: %s", raw)
			}
		})
	}
}

func TestGlobalFilterPySigmaAllOfThemIncludesPrivateAndPublic(t *testing.T) {
	doc := strings.Replace(globalFilterPrivateThem, "condition: 1 of them", "condition: all of them", 1)
	for name, file := range map[string]*FileV2{
		"legacy":  ExtractFileV2(doc),
		"pySigma": ExtractFileV2WithOptions(doc, FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModePySigma}),
	} {
		if len(file.Errors) != 0 || len(file.Filters) != 1 {
			t.Fatalf("%s: errors=%v filters=%d", name, file.Errors, len(file.Filters))
		}
		expression := file.Filters[0].Expression
		both := map[string]string{"A": "YES", "B": "YES"}
		publicOnly := map[string]string{"A": "no", "B": "YES"}
		if !truthMatches(t, expression, both) {
			t.Fatalf("%s all-of expression rejected matching selections", name)
		}
		if got := truthMatches(t, expression, publicOnly); got != (name == "legacy") {
			t.Fatalf("%s all-of private treatment=%t, want %t", name, got, name == "legacy")
		}
	}
}

func TestGlobalFilterPySigmaThemPrivateOnlyAndNested(t *testing.T) {
	privateOnly := strings.Replace(globalFilterPrivateThem,
		"  public: {B: yes}\n", "", 1)
	for _, condition := range []string{"1 of them", "all of them", "not (1 of them)"} {
		doc := strings.Replace(privateOnly, "condition: 1 of them", "condition: "+condition, 1)
		for name, parse := range map[string]func(string) *FileV2{
			"option": func(s string) *FileV2 {
				return ExtractFileV2WithOptions(s, FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModePySigma})
			},
			"context": func(s string) *FileV2 {
				return ExtractFileV2ContextWithOptions(context.Background(), s, FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModePySigma})
			},
		} {
			file := parse(doc)
			if len(file.Errors) != 0 || len(file.Filters) != 1 || file.Filters[0].Expression == nil {
				t.Fatalf("%s %q: errors=%v filters=%d", name, condition, file.Errors, len(file.Filters))
			}
			if condition == "not (1 of them)" {
				if truthMatches(t, file.Filters[0].Expression, map[string]string{"A": "YES"}) {
					t.Fatal("nested NOT did not negate the private selection")
				}
			} else if !truthMatches(t, file.Filters[0].Expression, map[string]string{"A": "YES"}) {
				t.Fatalf("%s did not resolve private-only `them`", condition)
			}
		}
	}
	// The unchanged default contract still rejects a quantifier with no
	// public Sigma identifiers, and does not return a partial filter.
	if file := ExtractFileV2(privateOnly); len(file.Errors) == 0 || len(file.Filters) != 0 {
		t.Fatalf("default private-only parse changed fail-closed behavior: %+v", file)
	}
}

func TestGlobalFilterPySigmaThemWildcardAndRuleIsolation(t *testing.T) {
	doc := strings.Replace(globalFilterPrivateThem, "condition: 1 of them", "condition: 1 of *", 1)
	legacy := ExtractFileV2(doc)
	pySigma := ExtractFileV2WithOptions(doc, FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModePySigma})
	for name, file := range map[string]*FileV2{"legacy": legacy, "pySigma": pySigma} {
		if len(file.Errors) != 0 || len(file.Filters) != 1 {
			t.Fatalf("%s wildcard control: errors=%v filters=%d", name, file.Errors, len(file.Filters))
		}
		gotPrivate := truthMatches(t, file.Filters[0].Expression, map[string]string{"A": "YES", "B": "no"})
		if gotPrivate != (name == "pySigma") {
			t.Fatalf("%s `*` private selection match=%t, want %t", name, gotPrivate, name == "pySigma")
		}
	}
	if !hasStringContaining(legacy.Warnings, "legacy and pySigma") || !hasStringContaining(pySigma.Warnings, "legacy and pySigma") {
		t.Fatalf("wildcard divergence warning missing: legacy=%v pySigma=%v", legacy.Warnings, pySigma.Warnings)
	}

	underscore := strings.Replace(globalFilterPrivateThem, "condition: 1 of them", "condition: 1 of _*", 1)
	for name, file := range map[string]*FileV2{
		"legacy":  ExtractFileV2(underscore),
		"pySigma": ExtractFileV2WithOptions(underscore, FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModePySigma}),
	} {
		if len(file.Errors) != 0 || len(file.Filters) != 1 || !truthMatches(t, file.Filters[0].Expression, map[string]string{"A": "YES", "B": "no"}) {
			t.Fatalf("%s explicit underscore wildcard control: %+v", name, file)
		}
		if hasStringContaining(file.Warnings, "legacy and pySigma") {
			t.Fatalf("%s warned despite identical underscore wildcard behavior: %v", name, file.Warnings)
		}
	}

	ordinary := `title: Ordinary
logsource: {category: test}
detection:
  _private: {A: yes}
  public: {B: yes}
  condition: 1 of them
`
	for name, parse := range map[string]func(string) *FileV2{
		"default": ExtractFileV2,
		"pySigma-option": func(s string) *FileV2 {
			return ExtractFileV2WithOptions(s, FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModePySigma})
		},
	} {
		file := parse(ordinary)
		if len(file.Errors) != 0 || len(file.Rules) != 1 || file.Rules[0].Expression == nil {
			t.Fatalf("%s ordinary rule changed: %+v", name, file)
		}
		if truthMatches(t, file.Rules[0].Expression, map[string]string{"A": "YES", "B": "no"}) {
			t.Fatalf("%s applied filter-only pySigma semantics to an ordinary rule", name)
		}
	}
}

func TestGlobalFilterLegacyModePreservesExplicitPrivatePattern(t *testing.T) {
	doc := strings.Replace(globalFilterPrivateThem, "condition: 1 of them", "condition: 1 of _private", 1)
	legacy := ExtractFileV2(doc)
	pySigma := ExtractFileV2WithOptions(doc, FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModePySigma})
	for name, file := range map[string]*FileV2{"legacy": legacy, "pySigma": pySigma} {
		if len(file.Errors) != 0 || len(file.Filters) != 1 || file.Filters[0].Expression == nil {
			t.Fatalf("%s explicit-private pattern: %+v", name, file)
		}
		if !truthMatches(t, file.Filters[0].Expression, map[string]string{"A": "YES"}) {
			t.Fatalf("%s lost the explicit private selector", name)
		}
		if hasStringContaining(file.Warnings, "legacy and pySigma") {
			t.Fatalf("%s warned despite identical explicit-private pattern behavior: %v", name, file.Warnings)
		}
	}
	if got := string(legacy.Filters[0].ConditionMode); got != "legacy" {
		t.Fatalf("default mode = %q, want parser legacy mode", got)
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"ConditionMode":"legacy"`) {
		t.Fatalf("serialized default mode is not explicitly legacy: %s", raw)
	}
}

func TestGlobalFilterPySigmaModeSharesBudgetsAndCancellation(t *testing.T) {
	options := FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModePySigma}
	used := newParseBudget(context.Background(), defaultParseLimits())
	if got := extractFileV2WithOptions(globalFilterPrivateThem, used, options); len(got.Errors) != 0 {
		t.Fatalf("baseline: %+v", got)
	}
	limits := defaultParseLimits()
	limits.work = used.work - 100
	limited := guardedWithLimits(context.Background(), globalFilterPrivateThem, limits,
		func(b *parseBudget) *FileV2 { return extractFileV2WithOptions(globalFilterPrivateThem, b, options) },
		func(message string) *FileV2 { return &FileV2{Errors: []string{message}} })
	if len(limited.Errors) == 0 || len(limited.Filters) != 0 {
		t.Fatalf("pySigma mode bypassed shared work budget: %+v", limited)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceled := ExtractFileV2ContextWithOptions(ctx, globalFilterPrivateThem, options)
	if len(canceled.Errors) == 0 || len(canceled.Filters) != 0 {
		t.Fatalf("pySigma mode ignored cancellation or leaked output: %+v", canceled)
	}
}

func TestGlobalFilterConditionModeUnknownAndMalformedRemainAtomic(t *testing.T) {
	if file := ExtractFileV2WithOptions(globalFilterPrivateThem, FileV2Options{GlobalFilterConditionMode: "guess"}); len(file.Errors) == 0 || len(file.Filters) != 0 {
		t.Fatalf("unknown mode did not fail closed: %+v", file)
	}
	bad := strings.Replace(globalFilterPrivateThem, "condition: 1 of them", "condition: 1 of missing*", 1)
	if file := ExtractFileV2WithOptions(bad, FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModePySigma}); len(file.Errors) == 0 || len(file.Filters) != 0 {
		t.Fatalf("unmatched selector did not fail closed: %+v", file)
	}
}

func hasStringContaining(values []string, fragment string) bool {
	for _, value := range values {
		if strings.Contains(value, fragment) {
			return true
		}
	}
	return false
}
