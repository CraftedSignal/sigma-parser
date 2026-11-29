package sigma

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestDatePartValidationBudget(t *testing.T) {
	limits := defaultParseLimits()
	limits.work = 200_000
	b := newParseBudget(context.Background(), limits)
	// Repeated leaves must not spend their budget re-normalizing every possible
	// date-part candidate. The previous loop exhausted this budget before 60 leaves.
	for i := 0; i < 1000; i++ {
		expression, _, errs := fieldExpression("Timestamp|minute", 59, b)
		if len(errs) != 0 || expression == nil {
			t.Fatalf("leaf %d: %v", i, errs)
		}
	}
	t.Logf("1000 leaves: work=%d output=%d", b.work, b.outputBytes)
}

func TestManyDatePartConditions(t *testing.T) {
	var detection strings.Builder
	detection.WriteString("  sel:\n")
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&detection, "    Timestamp%d|minute: 59\n", i)
	}
	rule := modifierRule(detection.String(), "sel")
	if got := ExtractConditions(rule); len(got.Errors) > 0 || len(got.Conditions) != 300 {
		t.Fatalf("many valid leaves: conditions=%d errors=%v", len(got.Conditions), got.Errors)
	}
	if got := AnalyzeQuery(rule); len(got.Errors) > 0 || len(got.Conditions) != 300 {
		t.Fatalf("many valid semantic leaves: conditions=%d errors=%v", len(got.Conditions), got.Errors)
	}
}
