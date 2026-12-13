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
	for api, diagnostics := range map[string][]string{
		"conditions": ExtractConditions(smallResourceRule).Errors,
		"semantic":   AnalyzeQuery(smallResourceRule).Errors,
		"file":       ExtractFile(smallResourceRule).Errors,
		"file v2":    ExtractFileV2(smallResourceRule).Errors,
	} {
		t.Run(api, func(t *testing.T) {
			if !hasRecoveredParserPanic(diagnostics) {
				t.Fatalf("fuzz detector accepted public panic recovery: %v", diagnostics)
			}
			if !hasRecoveredParserPanic(append([]string{"ordinary diagnostic"}, diagnostics...)) {
				t.Fatal("fuzz detector missed a recovered panic after another diagnostic")
			}
		})
	}
}

func TestFuzzAllowsExpectedDiagnostics(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, diagnostics := range map[string][]string{
		"malformed":            ExtractConditions("detection: [").Errors,
		"malformed semantic":   AnalyzeQuery("detection: [").Errors,
		"canceled semantic":    AnalyzeQueryContext(ctx, smallResourceRule).Errors,
		"input limit semantic": AnalyzeQuery(strings.Repeat(" ", MaxInputSize+1)).Errors,
		"malformed file":       ExtractFile("detection: [").Errors,
		"malformed file v2":    ExtractFileV2("detection: [").Errors,
		"canceled file":        ExtractFileContext(ctx, smallResourceRule).Errors,
		"canceled file v2":     ExtractFileV2Context(ctx, smallResourceRule).Errors,
		"input limit file":     ExtractFile(strings.Repeat(" ", MaxInputSize+1)).Errors,
		"input limit file v2":  ExtractFileV2(strings.Repeat(" ", MaxInputSize+1)).Errors,
		"canceled":             ExtractConditionsContext(ctx, smallResourceRule).Errors,
		"input_limit":          ExtractConditions(strings.Repeat(" ", MaxInputSize+1)).Errors,
		"echoed_prefix":        {"invalid value: 'panic during parsing: echoed input'"},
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
