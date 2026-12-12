package sigma

import (
	"context"
	"strings"
	"testing"
)

func hasRecoveredParserPanic(diagnostics []string) bool {
	for _, diagnostic := range diagnostics {
		if strings.HasPrefix(diagnostic, "panic during parsing: ") {
			return true
		}
	}
	return false
}

func TestFuzzRecoveredParserPanicDetection(t *testing.T) {
	oldHook := extractHook
	t.Cleanup(func() { extractHook = oldHook })
	extractHook = func(string) { panic("fuzz recovery control") }
	result := ExtractConditions(smallResourceRule)
	if result == nil || !hasRecoveredParserPanic(result.Errors) {
		t.Fatalf("fuzz detector accepted public panic recovery: %+v", result)
	}
	if !hasRecoveredParserPanic(append([]string{"ordinary diagnostic"}, result.Errors...)) {
		t.Fatal("fuzz detector missed a recovered panic after another diagnostic")
	}
}

func TestFuzzAllowsExpectedDiagnostics(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, diagnostics := range map[string][]string{
		"malformed":     ExtractConditions("detection: [").Errors,
		"canceled":      ExtractConditionsContext(ctx, smallResourceRule).Errors,
		"input_limit":   ExtractConditions(strings.Repeat(" ", MaxInputSize+1)).Errors,
		"echoed_prefix": {"invalid value: 'panic during parsing: echoed input'"},
	} {
		t.Run(name, func(t *testing.T) {
			if len(diagnostics) == 0 || hasRecoveredParserPanic(diagnostics) {
				t.Fatalf("expected input rejection classified as internal panic: %v", diagnostics)
			}
		})
	}
	if hasRecoveredParserPanic(nil) {
		t.Fatal("empty diagnostics classified as internal panic")
	}
}
