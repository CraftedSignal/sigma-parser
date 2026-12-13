package sigma

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const semanticRecoveryRule = "title: Recovery control\ndetection:\n  selection:\n    Field: value\n  condition: selection\n"

// This private context is armed only after real parsing and semantic conversion.
// A swallowed panic cannot be recreated by the guard's final budget check.
type semanticRecoveryContext struct {
	context.Context
	value any
	calls int
	fired bool
}

func (c *semanticRecoveryContext) Err() error {
	c.calls++
	if !c.fired {
		c.fired = true
		panic(c.value)
	}
	return c.Context.Err()
}

func prepareSemanticRecovery(t *testing.T, b *parseBudget) (*SemanticQuery, []*sigmaRule) {
	t.Helper()
	rules, err := parseSigmaRules(semanticRecoveryRule, b)
	if err != nil {
		t.Fatal(err)
	}
	semantic := semanticFromExtraction(extractConditionsFromRules(rules, b), b)
	if len(rules) != 1 || len(semantic.Errors) != 0 || len(semantic.Conditions) != 1 || semantic.Conditions[0].Field != "Field" || semantic.Conditions[0].Value != "value" || semantic.Expression == nil || semantic.Title != "Recovery control" {
		t.Fatalf("invalid real preparation: rules=%d semantic=%+v", len(rules), semantic)
	}
	return semantic, rules
}

func callSemanticRecoveryHelper(name string, semantic *SemanticQuery, rules []*sigmaRule, b *parseBudget) {
	if name == "rules" {
		enrichSemanticQueryFromRules(semantic, rules, b)
	} else {
		enrichSemanticQueryFromYAML(semantic, semanticRecoveryRule, b)
	}
}

func observeSemanticRecoveryPanic(call func()) (value any) {
	defer func() { value = recover() }()
	call()
	return nil
}

func TestSemanticEnrichmentUnexpectedPanicIsAtomic(t *testing.T) {
	for _, helper := range []string{"rules", "yaml"} {
		t.Run(helper, func(t *testing.T) {
			sentinel := errors.New("semantic recovery control")
			var armed *semanticRecoveryContext
			var original *SemanticQuery
			entered, returned, failures := false, false, 0
			result := guardedWithLimits(context.Background(), semanticRecoveryRule, defaultParseLimits(), func(b *parseBudget) *SemanticQuery {
				semantic, rules := prepareSemanticRecovery(t, b)
				original = semantic
				armed = &semanticRecoveryContext{Context: b.ctx, value: sentinel}
				entered = true
				b.ctx = armed
				callSemanticRecoveryHelper(helper, semantic, rules, b)
				returned = true
				return semantic
			}, func(message string) *SemanticQuery {
				failures++
				return &SemanticQuery{ExpressionIncomplete: true, Errors: []string{message}}
			})
			if !entered || armed == nil || !armed.fired {
				t.Fatal("helper phase was not reached")
			}
			want := &SemanticQuery{ExpressionIncomplete: true, Errors: []string{"panic during parsing: semantic recovery control"}}
			if returned || failures != 1 || armed.calls != 1 || result == original || !reflect.DeepEqual(result, want) {
				t.Fatalf("helper swallowed unexpected panic: returned=%v failures=%d context calls=%d result=%+v", returned, failures, armed.calls, result)
			}
		})
	}
}

func TestSemanticEnrichmentUnexpectedPanicIdentity(t *testing.T) {
	for _, helper := range []string{"rules", "yaml"} {
		t.Run(helper, func(t *testing.T) {
			b := newParseBudget(context.Background(), defaultParseLimits())
			semantic, rules := prepareSemanticRecovery(t, b)
			sentinel := errors.New("semantic identity control")
			armed := &semanticRecoveryContext{Context: b.ctx, value: sentinel}
			b.ctx = armed
			recovered := observeSemanticRecoveryPanic(func() { callSemanticRecoveryHelper(helper, semantic, rules, b) })
			if !armed.fired || armed.calls != 1 || recovered != sentinel {
				t.Fatalf("unexpected panic identity lost: fired=%v calls=%d recovered=%v", armed.fired, armed.calls, recovered)
			}
		})
	}
}

func TestSemanticEnrichmentExpectedAbortIsAtomic(t *testing.T) {
	for _, helper := range []string{"rules", "yaml"} {
		for _, resource := range []string{"nodes", "context canceled"} {
			t.Run(helper+"/"+resource, func(t *testing.T) {
				entered, returned, failures := false, false, 0
				result := guardedWithLimits(context.Background(), semanticRecoveryRule, defaultParseLimits(), func(b *parseBudget) *SemanticQuery {
					semantic, rules := prepareSemanticRecovery(t, b)
					if resource == "nodes" {
						b.limits.nodes = b.nodes
					} else {
						ctx, cancel := context.WithCancel(b.ctx)
						cancel()
						b.ctx = ctx
					}
					entered = true
					callSemanticRecoveryHelper(helper, semantic, rules, b)
					returned = true
					return semantic
				}, func(message string) *SemanticQuery {
					failures++
					return &SemanticQuery{ExpressionIncomplete: true, Errors: []string{message}}
				})
				if !entered || returned || failures != 1 || len(result.Errors) != 1 || !strings.Contains(result.Errors[0], resource) || hasRecoveredParserPanic(result.Errors) {
					t.Fatalf("expected abort lost: entered=%v returned=%v failures=%d result=%+v", entered, returned, failures, result)
				}
				want := &SemanticQuery{ExpressionIncomplete: true, Errors: result.Errors}
				if !reflect.DeepEqual(result, want) {
					t.Fatalf("partial semantic output escaped: %+v", result)
				}
			})
		}
	}
}

func TestSemanticEnrichmentCancellationIdentity(t *testing.T) {
	for _, helper := range []string{"rules", "yaml"} {
		t.Run(helper, func(t *testing.T) {
			b := newParseBudget(context.Background(), defaultParseLimits())
			semantic, rules := prepareSemanticRecovery(t, b)
			ctx, cancel := context.WithCancel(b.ctx)
			cancel()
			b.ctx = ctx
			recovered := observeSemanticRecoveryPanic(func() { callSemanticRecoveryHelper(helper, semantic, rules, b) })
			abort, ok := recovered.(parseAbort)
			if !ok || abort.err != context.Canceled {
				t.Fatalf("concrete cancellation identity lost: %#v", recovered)
			}
		})
	}
}

func TestSemanticEnrichmentMalformedYAMLReturns(t *testing.T) {
	b := newParseBudget(context.Background(), defaultParseLimits())
	semantic, _ := prepareSemanticRecovery(t, b)
	before := *semantic
	enrichSemanticQueryFromYAML(semantic, "detection: [", b)
	if !reflect.DeepEqual(*semantic, before) {
		t.Fatalf("ordinary YAML rejection changed semantic output: %+v", semantic)
	}
}
