package sigma

import (
	"slices"
	"testing"
)

// ExtractFile reports a correlation's alias errors in the same order on every
// run. They used to follow the random iteration order of the Aliases map.
func TestExtractFileReportsAliasErrorsInAStableOrder(t *testing.T) {
	const file = "title: a\nname: rule_a\ndetection:\n  sel: {A: 1}\n  condition: sel\n---\n" +
		"title: c\nname: c\ncorrelation:\n  type: temporal\n  rules: [rule_a]\n  timespan: 1h\n  group-by: [a1]\n" +
		"  aliases:\n    a1: {zzz: f}\n    a2: {yyy: f}\n    a3: {xxx: f}\n    a4: {www: f}\n"
	want := []string{
		`correlation "c": alias "a1" maps rule "zzz", which the correlation does not reference`,
		`correlation "c": alias "a2" maps rule "yyy", which the correlation does not reference`,
		`correlation "c": alias "a3" maps rule "xxx", which the correlation does not reference`,
		`correlation "c": alias "a4" maps rule "www", which the correlation does not reference`,
	}
	for run := 0; run < 100; run++ {
		if errors := ExtractFile(file).Errors; !slices.Equal(errors, want) {
			t.Fatalf("run %d: errors %q, want %q", run, errors, want)
		}
	}
}

// Aliases use the explicit name attribute, even when rules references use IDs.
func TestCorrelationAliasesRequireExplicitRuleName(t *testing.T) {
	for _, correlationRule := range []bool{false, true} {
		for _, tc := range []struct {
			name, alias string
			valid       bool
		}{
			{"", "base-id", false},
			{"base", "base", true},
			{"base", "base-id", false},
			{"base", "Base", false},
			{"base-id", "base-id", true},
		} {
			name := tc.name
			kind := "detection:\n  sel: {A: 1}\n  condition: sel\n"
			prefix := ""
			if correlationRule {
				prefix = "title: leaf\nname: leaf\ndetection:\n  sel: {A: 1}\n  condition: sel\n---\n"
				kind = "correlation:\n  type: event_count\n  rules: [leaf]\n  timespan: 1m\n  condition: {gte: 1}\n"
			}
			nameLine := ""
			alias := tc.alias
			if name != "" {
				nameLine = "name: " + name + "\n"
			}
			file := prefix + "title: base\nid: base-id\n" + nameLine + kind + "---\ntitle: outer\ncorrelation:\n  type: temporal\n  rules: [base-id]\n  timespan: 1h\n  group-by: [ip]\n  aliases:\n    ip: {" + alias + ": SourceIp}\n"
			result := ExtractFile(file)
			if !tc.valid {
				if len(result.Errors) == 0 {
					t.Errorf("correlation=%v: accepted alias %q for name %q", correlationRule, alias, name)
				}
			} else if len(result.Errors) != 0 {
				t.Errorf("correlation=%v: rejected named alias referenced by ID: %v", correlationRule, result.Errors)
			}
		}
	}
}
