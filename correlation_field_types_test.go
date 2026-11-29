package sigma

import (
	"context"
	"strings"
	"testing"
)

// The correlation schema requires an authored string field; formatting other
// YAML types invents a different aggregation field instead of rejecting input.
func TestCorrelationFieldRejectsNonStringTargets(t *testing.T) {
	for _, typ := range []string{"value_count", "value_sum", "value_avg", "value_percentile"} {
		for _, field := range []string{"123", "true", "null", "{}", "{name: BytesOut}", "[[BytesOut]]"} {
			source := strings.Replace(correlationFieldListDocument(field), "type: value_count", "type: "+typ, 1)
			for name, file := range map[string]*File{"file": ExtractFile(source), "context": ExtractFileContext(context.Background(), source)} {
				if len(file.Errors) == 0 || len(file.Rules) != 0 || len(file.Correlations) != 0 || !strings.Contains(strings.Join(file.Errors, " "), "condition.field") {
					t.Errorf("%s %s field %s silently accepted: %+v", name, typ, field, file)
				}
			}
		}
	}
	for _, typ := range []string{"value_sum", "value_avg", "value_percentile"} {
		for _, field := range []string{"[]", "[BytesOut]", "[BytesOut, BytesIn]"} {
			source := strings.Replace(correlationFieldListDocument(field), "type: value_count", "type: "+typ, 1)
			if file := ExtractFile(source); len(file.Errors) == 0 || len(file.Correlations) != 0 {
				t.Errorf("%s field %s silently accepted: %+v", typ, field, file)
			}
		}
	}
}

func TestCorrelationFieldTypesCannotBeHiddenByOtherPlacement(t *testing.T) {
	for _, source := range []string{
		strings.Replace(correlationFieldListDocument("User"), "    condition:\n", "    field: {name: BytesOut}\n    condition:\n", 1),
		strings.Replace(correlationFieldListDocument("{name: BytesOut}"), "    condition:\n", "    field: User\n    condition:\n", 1),
	} {
		if file := ExtractFile(source); len(file.Errors) == 0 || len(file.Rules) != 0 || len(file.Correlations) != 0 {
			t.Fatalf("invalid field target hidden by other placement: %+v", file)
		}
	}
}

func TestCorrelationAuthoredStringFieldControls(t *testing.T) {
	for _, field := range []string{"User", "'123'", "'true'", "'[BytesOut, BytesIn]'"} {
		for _, typ := range []string{"value_count", "value_sum", "value_avg", "value_percentile"} {
			source := strings.Replace(correlationFieldListDocument(field), "type: value_count", "type: "+typ, 1)
			file := ExtractFile(source)
			if len(file.Errors) != 0 || len(file.Correlations) != 1 || file.Correlations[0].Field != strings.Trim(field, "'") {
				t.Fatalf("authored string field lost: %+v", file)
			}
		}
	}
}
