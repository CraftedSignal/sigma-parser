package sigma

import (
	"context"
	"strings"
	"testing"
)

func TestCorrelationConditionRejectsDuplicateFieldEntries(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		wantExtra    string
	}{
		{"different values", "field: User\n        field: Host", ""},
		{"reversed values", "field: Host\n        field: User", ""},
		{"identical values", "field: User\n        field: User", ""},
		{"malformed duplicate list", "field: [User, Workstation]\n        field: [null]", "multi-field value_count condition.field is unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.Replace(correlationFieldListDocument("User"), "        field: User", "        "+tc.fields, 1)
			for name, parse := range map[string]func() *File{
				"ExtractFile":        func() *File { return ExtractFile(input) },
				"ExtractFileContext": func() *File { return ExtractFileContext(context.Background(), input) },
			} {
				t.Run(name, func(t *testing.T) {
					got := parse()
					joined := strings.Join(got.Errors, " ")
					if !strings.Contains(joined, "condition has duplicate field entries") || len(got.Rules) != 0 || len(got.Correlations) != 0 {
						t.Fatalf("duplicate field entries did not fail atomically: %+v", got)
					}
					if tc.wantExtra != "" && !strings.Contains(joined, tc.wantExtra) {
						t.Fatalf("duplicate did not preserve value validation: %+v", got)
					}
				})
			}
		})
	}
}

func TestCorrelationConditionAcceptsSingleFieldEntry(t *testing.T) {
	for name, parse := range map[string]func() *File{
		"ExtractFile":        func() *File { return ExtractFile(correlationFieldListDocument("User")) },
		"ExtractFileContext": func() *File { return ExtractFileContext(context.Background(), correlationFieldListDocument("User")) },
	} {
		t.Run(name, func(t *testing.T) {
			got := parse()
			if len(got.Errors) != 0 || len(got.Correlations) != 1 || got.Correlations[0].Field != "User" {
				t.Fatalf("single field entry changed: %+v", got)
			}
		})
	}
}
