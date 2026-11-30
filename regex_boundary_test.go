package sigma

import (
	"encoding/json"
	"fmt"
	"regexp"
	"testing"
)

func regexBoundaryRule(modifiers, pattern string) string {
	return fmt.Sprintf("title: Regex boundary\ndetection:\n  sel:\n    Payload|%s: '%s'\n  condition: sel\n", modifiers, pattern)
}

func compileConditionRegex(t *testing.T, condition Condition) *regexp.Regexp {
	t.Helper()
	flags := ""
	if !condition.CaseSensitive {
		flags += "i"
	}
	if condition.Multiline {
		flags += "m"
	}
	if condition.DotAll {
		flags += "s"
	}
	pattern := condition.Value
	if flags != "" {
		pattern = "(?" + flags + ")" + pattern
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("compile exported regex %q: %v", pattern, err)
	}
	return compiled
}

func TestRegexPositionModifiersKeepWholeFieldBoundaries(t *testing.T) {
	tests := []struct {
		name, modifiers, authored, wantPattern string
		matches                                []string
		rejects                                []string
		caseSensitive, multiline, dotAll       bool
	}{
		{
			name:      "multiline startswith is anchored to the field start",
			modifiers: "re|m|startswith", authored: "foo|bar", wantPattern: `\A(?:foo|bar)`,
			matches: []string{"foo", "bar", "foo\nnext", "bar\nnext"}, rejects: []string{"prefix\nfoo", "prefix\nbar"},
			caseSensitive: true, multiline: true,
		},
		{
			name:      "multiline endswith is anchored to the field end",
			modifiers: "re|m|endswith", authored: "foo|bar", wantPattern: `(?:foo|bar)\z`,
			matches: []string{"foo", "bar", "previous\nfoo", "previous\nbar"}, rejects: []string{"foo\nnext", "bar\nnext", "foo\n"},
			caseSensitive: true, multiline: true,
		},
		{
			name:      "startswith without multiline still preserves alternatives",
			modifiers: "re|startswith", authored: "foo|bar", wantPattern: `\A(?:foo|bar)`,
			matches: []string{"foo\nnext"}, rejects: []string{"prefix\nfoo"},
			caseSensitive: true,
		},
		{
			name:      "endswith without multiline rejects a final newline",
			modifiers: "re|endswith", authored: "foo|bar", wantPattern: `(?:foo|bar)\z`,
			matches: []string{"previous\nbar"}, rejects: []string{"bar\nnext", "foo\n"},
			caseSensitive: true,
		},
		{
			name:      "authored branches, flags, and dot matching survive boundary wrapping",
			modifiers: "re|i|m|s|startswith", authored: `foo.*bar|baz`, wantPattern: `\A(?:foo.*bar|baz)`,
			matches: []string{"FOO\nBAR", "FOO\nBARsuffix", "BAZ\nnext"}, rejects: []string{"prefix\nBAZ"},
			multiline: true, dotAll: true,
		},
		{
			name:      "multiline remains available inside an unpositioned authored regex",
			modifiers: "re|m", authored: `^foo$`, wantPattern: `^foo$`,
			matches: []string{"previous\nfoo\nnext"}, rejects: []string{"previous\nbar\nnext"},
			caseSensitive: true, multiline: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rule := regexBoundaryRule(tc.modifiers, tc.authored)
			extracted := ExtractConditions(rule)
			semantic := AnalyzeQuery(rule)
			if len(extracted.Errors) != 0 || len(semantic.Errors) != 0 {
				t.Fatalf("parse errors: extract=%v semantic=%v", extracted.Errors, semantic.Errors)
			}
			for api, conditions := range map[string][]Condition{
				"extract":  extracted.Conditions,
				"semantic": semantic.Conditions,
			} {
				if len(conditions) != 1 {
					t.Fatalf("%s returned %d conditions: %+v", api, len(conditions), conditions)
				}
				condition := conditions[0]
				if condition.Operator != "matches" || condition.Value != tc.wantPattern {
					t.Errorf("%s regex = (%q, %q), want (matches, %q)", api, condition.Operator, condition.Value, tc.wantPattern)
				}
				if condition.CaseSensitive != tc.caseSensitive || condition.Multiline != tc.multiline || condition.DotAll != tc.dotAll {
					t.Errorf("%s flags = (case-sensitive %t, multiline %t, dot-all %t), want (%t, %t, %t)", api, condition.CaseSensitive, condition.Multiline, condition.DotAll, tc.caseSensitive, tc.multiline, tc.dotAll)
				}
				compiled := compileConditionRegex(t, condition)
				for _, value := range tc.matches {
					if !compiled.MatchString(value) {
						t.Errorf("%s regex %q should match %q", api, condition.Value, value)
					}
				}
				for _, value := range tc.rejects {
					if compiled.MatchString(value) {
						t.Errorf("%s regex %q must reject %q", api, condition.Value, value)
					}
				}

				encoded, err := json.Marshal(condition)
				if err != nil {
					t.Fatalf("marshal %s condition: %v", api, err)
				}
				var restored Condition
				if err := json.Unmarshal(encoded, &restored); err != nil {
					t.Fatalf("unmarshal %s condition: %v", api, err)
				}
				restoredRegex := compileConditionRegex(t, restored)
				for _, value := range tc.matches {
					if !restoredRegex.MatchString(value) {
						t.Errorf("JSON %s regex %q should match %q", api, restored.Value, value)
					}
				}
				for _, value := range tc.rejects {
					if restoredRegex.MatchString(value) {
						t.Errorf("JSON %s regex %q must reject %q", api, restored.Value, value)
					}
				}
			}
		})
	}
}
