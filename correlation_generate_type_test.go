package sigma

import (
	"context"
	"strings"
	"testing"
)

// Generate controls whether referenced detection rules are also emitted as
// independent rules. The Sigma correlation schema requires a Boolean; pySigma
// enforces that type in its correlation-local spelling too.
func generateTypeDocument(top, local string) string {
	doc := correlationFieldListRule + "---\ntitle: Count\n"
	if top != "" {
		doc += "generate: " + top + "\n"
	}
	doc += "correlation:\n    type: event_count\n    rules: [event_rule]\n    timespan: 1h\n    group-by: [Host]\n    condition: {gte: 2}\n"
	if local != "" {
		doc += "    generate: " + local + "\n"
	}
	return doc
}

func TestCorrelationGenerateRejectsNonBooleans(t *testing.T) {
	for _, value := range []string{`'true'`, `'false'`, `''`, `1`, `0`, `1.5`, `[]`, `[true]`, `{enabled: true}`} {
		for _, placement := range []struct{ top, local string }{{value, ""}, {"", value}, {value, "true"}, {"true", value}} {
			input := generateTypeDocument(placement.top, placement.local)
			for name, file := range map[string]*File{"file": ExtractFile(input), "context": ExtractFileContext(context.Background(), input)} {
				if !strings.Contains(strings.Join(file.Errors, "; "), "generate must be a Boolean") || len(file.Rules) != 0 || len(file.Correlations) != 0 {
					t.Errorf("%s silently accepted generate top=%q local=%q: %+v", name, placement.top, placement.local, file)
				}
			}
		}
	}
}

func TestCorrelationGenerateBooleanOutput(t *testing.T) {
	for _, tc := range []struct {
		top, local string
		want       bool
	}{{"", "", false}, {"false", "", false}, {"", "false", false}, {"true", "", true}, {"", "true", true}, {"false", "true", true}, {"true", "false", true}, {"null", "", false}, {"", "null", false}} {
		for name, file := range map[string]*File{"file": ExtractFile(generateTypeDocument(tc.top, tc.local)), "context": ExtractFileContext(context.Background(), generateTypeDocument(tc.top, tc.local))} {
			wantRules := 0
			if tc.want {
				wantRules = 1
			}
			if len(file.Errors) > 0 || len(file.Correlations) != 1 || len(file.Rules) != wantRules {
				t.Fatalf("%s top=%q local=%q: %+v", name, tc.top, tc.local, file)
			}
			c := file.Correlations[0]
			if c.Generate != tc.want || len(c.Rules) != 1 || c.Rules[0].Rule == nil || len(c.Rules[0].Rule.Conditions) != 1 || c.Rules[0].Rule.Conditions[0].NumberText != "1" {
				t.Fatalf("lost referenced rule: %+v", c)
			}
			if tc.want && file.Rules[0] != c.Rules[0].Rule {
				t.Fatal("standalone rule should retain reference identity")
			}
		}
	}
}
