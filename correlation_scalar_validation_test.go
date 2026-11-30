package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func correlationWithGroupByValue(value string) string {
	return strings.Replace(correlationFieldListDocument("User"), "group-by: [Host]", "group-by: "+value, 1)
}

func correlationWithAliasValue(value string) string {
	input := strings.Replace(correlationFieldListDocument("User"), "group-by: [Host]", "group-by: [peer]\n    aliases:\n        peer:\n            event_rule: "+value, 1)
	return input
}

func TestCorrelationGroupByRejectsNonStringValues(t *testing.T) {
	for _, value := range []string{"[null]", "[42]", "[true]", "[[Host]]", "[{name: Host}]"} {
		t.Run(value, func(t *testing.T) {
			assertCorrelationRejectedAtomically(t, correlationWithGroupByValue(value), "group-by")
		})
	}
}

func TestCorrelationAliasesRejectNonStringValues(t *testing.T) {
	for _, value := range []string{"null", "[src, dst]", "{source: src}", "42", "true"} {
		t.Run(value, func(t *testing.T) {
			assertCorrelationRejectedAtomically(t, correlationWithAliasValue(value), "alias")
		})
	}
}

func TestCorrelationReferencesRejectNonStringValues(t *testing.T) {
	for _, value := range []string{"[42]", "[true]", "[null]", "[[event_rule]]", "[{name: event_rule}]", `["event_rule", 42]`} {
		t.Run(value, func(t *testing.T) {
			input := strings.Replace(correlationFieldListDocument("User"), "rules: [event_rule]", "rules: "+value, 1)
			assertCorrelationRejectedAtomically(t, input, "rules")
		})
	}
}

func TestCorrelationReferencesPreserveStringShorthandAndAliases(t *testing.T) {
	for _, reference := range []string{"event_rule", "[event_rule]", "&refs [event_rule]"} {
		input := strings.Replace(correlationFieldListDocument("User"), "rules: [event_rule]", "rules: "+reference, 1)
		got := ExtractFile(input)
		if len(got.Errors) != 0 || len(got.Correlations) != 1 || len(got.Correlations[0].Rules) != 1 || got.Correlations[0].Rules[0].Name != "event_rule" {
			t.Fatalf("valid string reference form %q changed: %+v", reference, got)
		}
	}
	anchoredName := strings.Replace(correlationFieldListDocument("User"), "name: event_rule", "name: &rule event_rule", 1)
	anchoredName = strings.Replace(anchoredName, "rules: [event_rule]", "rules: [*rule]", 1)
	if got := ExtractFile(anchoredName); len(got.Errors) != 0 || len(got.Correlations) != 1 || got.Correlations[0].Rules[0].Name != "event_rule" {
		t.Fatalf("YAML alias reference changed: %+v", got)
	}
	quotedName := strings.Replace(correlationFieldListDocument("User"), "name: event_rule", "name: '42'", 1)
	quotedName = strings.Replace(quotedName, "rules: [event_rule]", "rules: ['42']", 1)
	got := ExtractFile(quotedName)
	if len(got.Errors) != 0 || len(got.Correlations) != 1 || got.Correlations[0].Rules[0].Name != "42" {
		t.Fatalf("quoted numeric-like name no longer resolves: %+v", got)
	}
	optionalName := strings.Replace(correlationFieldListDocument("User"), "name: event_rule\n", "", 1)
	optionalName = strings.Replace(optionalName, "rules: [event_rule]", "rules: [122929f4-2d8d-401d-bdc9-89a02e602f62]", 1)
	got = ExtractFile(optionalName)
	if len(got.Errors) != 0 || len(got.Correlations) != 1 || got.Correlations[0].Rules[0].Name != "122929f4-2d8d-401d-bdc9-89a02e602f62" {
		t.Fatalf("optional name or ID reference behavior changed: %+v", got)
	}
}

func TestDetectionRuleNameMustBeAStringForFileResolution(t *testing.T) {
	input := strings.Replace(correlationFieldListDocument("User"), "name: event_rule", "name: 42", 1)
	for name, parse := range map[string]func() *File{
		"ExtractFile":        func() *File { return ExtractFile(input) },
		"ExtractFileContext": func() *File { return ExtractFileContext(context.Background(), input) },
	} {
		t.Run(name, func(t *testing.T) {
			got := parse()
			if !strings.Contains(strings.Join(got.Errors, " "), `correlation identity field "name" must be a string`) || len(got.Rules) != 0 || len(got.Correlations) != 0 {
				t.Fatalf("malformed rule identity was indexed or published: %+v", got)
			}
		})
	}
	// Files without correlations retain their existing detection-rule parsing.
	ordinary := strings.Replace(correlationFieldListRule, "name: event_rule", "name: 42", 1)
	if got := ExtractFile(ordinary); len(got.Errors) != 0 || len(got.Rules) != 1 || got.Rules[0].Name != "42" {
		t.Fatalf("ordinary detection-file behavior changed: %+v", got)
	}
}

func TestCorrelationIdentityFieldsMustBeStringsBeforeResolution(t *testing.T) {
	base := correlationFieldListDocument("User")
	for _, tc := range []struct{ field, value string }{
		{"name", "null"}, {"name", "42"}, {"name", "true"}, {"name", "[outer]"}, {"name", "{nested: outer}"},
		{"id", "null"}, {"id", "42"}, {"id", "true"}, {"id", "[outer]"}, {"id", "{nested: outer}"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			input := base
			if tc.field == "name" {
				input = strings.Replace(input, "name: counted", "name: "+tc.value, 1)
			} else {
				input = strings.Replace(input, "title: Correlation\n", "title: Correlation\n"+tc.field+": "+tc.value+"\n", 1)
			}
			for name, parse := range map[string]func() *File{
				"ExtractFile":        func() *File { return ExtractFile(input) },
				"ExtractFileContext": func() *File { return ExtractFileContext(context.Background(), input) },
			} {
				t.Run(name, func(t *testing.T) {
					got := parse()
					if !strings.Contains(strings.Join(got.Errors, " "), `correlation identity field "`+tc.field+`" must be a string`) || len(got.Rules) != 0 || len(got.Correlations) != 0 {
						t.Fatalf("malformed correlation identity was indexed or published: %+v", got)
					}
				})
			}
		})
	}
}

func TestCorrelationStringValidationUsesSharedBudgetsAndCancellation(t *testing.T) {
	input := strings.Replace(correlationFieldListDocument("User"), "name: event_rule", "name: &rule event_rule", 1)
	input = strings.Replace(input, "rules: [event_rule]", "rules: [*rule]", 1)
	input = strings.Replace(input, "group-by: [Host]", "group-by: [peer]\n    aliases:\n        peer:\n            event_rule: &field Host\n        duplicate:\n            event_rule: *field", 1)
	var work, output int
	run := func(limits parseLimits) *File {
		return guardedWithLimits(context.Background(), input, limits, func(b *parseBudget) *File {
			file := extractFile(input, b)
			work, output = b.work, b.outputBytes
			return file
		}, func(message string) *File { return &File{Errors: []string{message}} })
	}
	want := run(defaultParseLimits())
	if len(want.Errors) != 0 || len(want.Correlations) != 1 || work == 0 || output == 0 {
		t.Fatalf("valid string references and aliases failed: %+v (work/output %d/%d)", want, work, output)
	}
	for _, resource := range []string{"work", "output bytes"} {
		limits := defaultParseLimits()
		if resource == "work" {
			limits.work = work
		} else {
			limits.outputBytes = output
		}
		if got := run(limits); !reflect.DeepEqual(got, want) {
			t.Fatalf("exact %s budget changed output: got %+v want %+v", resource, got, want)
		}
		if resource == "work" {
			limits.work--
		} else {
			limits.outputBytes--
		}
		got := run(limits)
		if len(got.Rules) != 0 || len(got.Correlations) != 0 || !strings.Contains(strings.Join(got.Errors, " "), "resource limit exceeded: "+resource) {
			t.Fatalf("one-short %s budget leaked correlation output: %+v", resource, got)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := ExtractFileContext(ctx, input); len(got.Rules) != 0 || len(got.Correlations) != 0 || !strings.Contains(strings.Join(got.Errors, " "), "context canceled") {
		t.Fatalf("cancellation leaked correlation output: %+v", got)
	}
}

func TestCorrelationStringFieldsAndYAMLReferencesRemainValid(t *testing.T) {
	quoted := ExtractFile(correlationWithGroupByValue(`["Host", 'Computer']`))
	if len(quoted.Errors) != 0 || len(quoted.Correlations) != 1 || strings.Join(quoted.Correlations[0].GroupBy, ",") != "Host,Computer" {
		t.Fatalf("quoted string group-by values rejected: %+v", quoted)
	}

	alias := strings.Replace(correlationFieldListDocument("User"), "group-by: [Host]", "group-by: [peer]\n    aliases:\n        peer:\n            event_rule: &field Host\n        duplicate:\n            event_rule: *field", 1)
	got := ExtractFile(alias)
	if len(got.Errors) != 0 || len(got.Correlations) != 1 || strings.Join(got.Correlations[0].GroupByFor("event_rule"), ",") != "Host" {
		t.Fatalf("valid quoted alias/reference behavior changed: %+v", got)
	}
}

func assertCorrelationRejectedAtomically(t *testing.T, input, diagnostic string) {
	t.Helper()
	for name, parse := range map[string]func() *File{
		"ExtractFile":        func() *File { return ExtractFile(input) },
		"ExtractFileContext": func() *File { return ExtractFileContext(context.Background(), input) },
	} {
		t.Run(name, func(t *testing.T) {
			file := parse()
			if len(file.Errors) == 0 || !strings.Contains(strings.Join(file.Errors, " "), diagnostic) || len(file.Rules) != 0 || len(file.Correlations) != 0 {
				t.Fatalf("invalid correlation did not fail closed: %+v", file)
			}
			encoded, err := json.Marshal(file)
			if err != nil {
				t.Fatal(err)
			}
			var decoded map[string]json.RawMessage
			if err := json.Unmarshal(encoded, &decoded); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"Rules", "Correlations"} {
				raw, exists := decoded[key]
				if !exists {
					t.Fatalf("JSON omitted %s: %s", key, encoded)
				}
				var items []json.RawMessage
				if err := json.Unmarshal(raw, &items); err != nil {
					t.Fatalf("JSON %s is not a collection: %s: %v", key, encoded, err)
				}
				if len(items) != 0 {
					t.Fatalf("invalid correlation leaked into JSON %s: %s", key, encoded)
				}
			}
		})
	}
}
