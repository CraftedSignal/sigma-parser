package sigma

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

// Sigma lists of strings search the entire event, never field existence:
// https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html#lists
func TestKeywordWildcardScopeAcrossProjections(t *testing.T) {
	for _, value := range []string{"*", "**", "", "?", `\*`} {
		for _, negated := range []bool{false, true} {
			condition := "keywords"
			if negated {
				condition = "not keywords"
			}
			source := fmt.Sprintf("title: Keyword\nname: keyword_rule\nlogsource: {category: test}\ndetection:\n  keywords: [%q]\n  condition: %s\n", value, condition)
			r, s, f := ExtractConditions(source), AnalyzeQuery(source), ExtractFile(source)
			if len(r.Errors)+len(s.Errors)+len(f.Errors) > 0 {
				t.Fatalf("errors: %v %v %v", r.Errors, s.Errors, f.Errors)
			}
			projections := [][]Condition{r.Conditions, flattenExpression(r.Expression, false), s.Conditions, flattenExpression(truthSemanticExpression(s.Expression), false), f.DetectionRules()[0].Conditions, s.Detections[0].Conditions}
			for i, conditions := range projections {
				if len(conditions) != 1 {
					t.Fatalf("projection %d: %+v", i, conditions)
				}
				c := conditions[0]
				if c.Field != "" || c.Operator != "matches" || c.WildcardValue == nil || !c.DotAll {
					t.Fatalf("%q projection %d lost event wildcard scope: %+v", value, i, c)
				}
				if c.Negated != (negated && i != 5) {
					t.Fatalf("projection %d negation %+v", i, c)
				}
				data, err := json.Marshal(c)
				if err != nil {
					t.Fatal(err)
				}
				var roundtrip Condition
				if err = json.Unmarshal(data, &roundtrip); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(c.WildcardValue, roundtrip.WildcardValue) {
					t.Fatal("JSON lost tokens")
				}
				matcher := wildcardTokenRegex(t, roundtrip)
				for _, event := range []string{"", "hello", "line\nbreak", "*"} {
					want := value != "?" || event != ""
					if value == `\*` {
						want = event == "*"
					}
					if got := matcher.MatchString(event); got != want {
						t.Fatalf("%q matches %q: got %v want %v", value, event, got, want)
					}
				}
			}
		}
	}
}

func TestKeywordWildcardPreservesFieldedExistence(t *testing.T) {
	r := ExtractConditions("title: Field\nlogsource: {category: test}\ndetection:\n  sel: {User: '*'}\n  condition: sel\n")
	if len(r.Errors) > 0 || len(r.Conditions) != 1 {
		t.Fatalf("%+v", r)
	}
	c := r.Conditions[0]
	if c.Field != "User" || c.Operator != "exists" || c.Value != "true" || c.WildcardValue == nil || !reflect.DeepEqual(c.WildcardValue.Tokens, []WildcardToken{{Kind: "star"}}) {
		t.Fatalf("fielded contract changed: %+v", c)
	}
}

func TestKeywordWildcardListIdentityAndGrouping(t *testing.T) {
	source := "title: Keywords\nlogsource: {category: test}\ndetection:\n  keywords: ['*', '**', '', '?', '\\*']\n  field: {User: '*'}\n  condition: not (keywords and field)\n"
	r, s := ExtractConditions(source), AnalyzeQuery(source)
	if len(r.Errors)+len(s.Errors) > 0 {
		t.Fatalf("errors %v %v", r.Errors, s.Errors)
	}
	for _, conditions := range [][]Condition{r.Conditions, s.Conditions, flattenExpression(r.Expression, false), flattenExpression(truthSemanticExpression(s.Expression), false)} {
		count := 0
		for _, c := range conditions {
			if c.Field == "" {
				count++
				if c.Operator != "matches" || c.WildcardValue == nil || len(c.Alternatives) > 0 {
					t.Fatalf("keyword identity lost: %+v", c)
				}
			}
		}
		// Compact projections may deduplicate identical operands for empty
		// and repeated-star keywords; distinct tokens must remain separate.
		if count < 4 || count > 5 {
			t.Fatalf("want four or five keyword operands, got %d: %+v", count, conditions)
		}
	}
	if r.Expression.Kind != ExpressionNot || r.Expression.Children[0].Kind != ExpressionAnd {
		t.Fatalf("lost Boolean grouping: %+v", r.Expression)
	}
}

func TestKeywordWildcardResourceLimitsAndCancellation(t *testing.T) {
	source := "title: Keywords\nlogsource: {category: test}\ndetection:\n  keywords: ['*']\n  condition: keywords\n"
	limits := defaultParseLimits()
	limits.outputBytes = 1
	r := extractWithTestLimits(source, limits)
	if len(r.Errors) == 0 || len(r.Conditions) != 0 || r.Expression != nil {
		t.Fatalf("partial limited result: %+v", r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r = ExtractConditionsContext(ctx, source)
	s := AnalyzeQueryContext(ctx, source)
	if len(r.Errors) == 0 || len(s.Errors) == 0 || len(r.Conditions)+len(s.Conditions) != 0 {
		t.Fatalf("cancellation failed: %+v %+v", r, s)
	}
}
