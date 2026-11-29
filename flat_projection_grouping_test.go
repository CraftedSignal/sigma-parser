package sigma

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestFlatProjectionDoesNotMergeAcrossBooleanGroup(t *testing.T) {
	rule := "title: Grouped flat projection\nlogsource: {category: test}\ndetection:\n  a: {ProcessId: 1}\n  b: {User: SYSTEM}\n  c: {User: alice}\n  condition: (a and b) or c\n"
	result := ExtractConditions(rule)
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected parse errors: %v", result.Errors)
	}
	if len(result.Conditions) != 3 {
		t.Fatalf("got %d flat conditions, want 3 unmerged leaves: %#v", len(result.Conditions), result.Conditions)
	}
	if result.Conditions[1].Value != "SYSTEM" || len(result.Conditions[1].Alternatives) != 0 ||
		result.Conditions[2].Value != "alice" || len(result.Conditions[2].Alternatives) != 0 {
		t.Fatalf("same-field leaves in separate Boolean groups were merged: %#v", result.Conditions)
	}
	if !hasWarning(result.Warnings, "flat") {
		t.Fatalf("expected a warning that the legacy flat projection lost grouping, got %q", result.Warnings)
	}

	for _, processID := range []string{"0", "1"} {
		for _, user := range []string{"SYSTEM", "alice", "nobody"} {
			event := map[string]string{"ProcessId": processID, "User": user}
			a, b, c := processID == "1", user == "SYSTEM", user == "alice"
			want := a && b || c
			if got := evaluateFlatConditions(result.Conditions, event); got != want {
				t.Fatalf("flat projection differs for ProcessId=%q User=%q: got %t want %t; conditions=%#v", processID, user, got, want, result.Conditions)
			}
		}
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ParseResult
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Conditions) != len(result.Conditions) || !hasWarning(decoded.Warnings, "flat") {
		t.Fatalf("JSON round-trip changed the projection contract: %#v", decoded)
	}
}

func TestFlatProjectionMergesOnlySameORBranch(t *testing.T) {
	rule := "title: Safe OR alternatives\nlogsource: {category: test}\ndetection:\n  a: {User: SYSTEM}\n  b: {User: alice}\n  condition: a or b\n"
	result := ExtractConditions(rule)
	if len(result.Errors) != 0 || len(result.Conditions) != 1 {
		t.Fatalf("expected one safely merged condition, got errors=%v conditions=%#v", result.Errors, result.Conditions)
	}
	if len(result.Conditions[0].Alternatives) != 2 {
		t.Fatalf("same-branch OR was not represented as alternatives: %#v", result.Conditions[0])
	}
}

func TestFlatProjectionGroupedTruthTables(t *testing.T) {
	cases := []struct {
		name, condition  string
		fields           map[string]string
		want             func(map[string]string) bool
		wantAlternatives int
		wantWarnings     bool
	}{
		{
			name:      "OR inside AND merges as one predicate",
			condition: "(a or b) and c",
			fields:    map[string]string{"a": "User=SYSTEM", "b": "User=alice", "c": "ProcessId=1"},
			want: func(e map[string]string) bool {
				return (e["User"] == "SYSTEM" || e["User"] == "alice") && e["ProcessId"] == "1"
			},
			wantAlternatives: 2,
		},
		{
			name:      "OR with nested AND",
			condition: "a or (b and c)",
			fields:    map[string]string{"a": "ProcessId=1", "b": "User=SYSTEM", "c": "ParentImage=cmd.exe"},
			want: func(e map[string]string) bool {
				return e["ProcessId"] == "1" || e["User"] == "SYSTEM" && e["ParentImage"] == "cmd.exe"
			},
		},
		{
			name:      "NOT and grouping",
			condition: "not (a and b) or c",
			fields:    map[string]string{"a": "ProcessId=1", "b": "User=SYSTEM", "c": "ParentImage=cmd.exe"},
			want: func(e map[string]string) bool {
				return e["ProcessId"] != "1" || e["User"] != "SYSTEM" || e["ParentImage"] == "cmd.exe"
			},
		},
		{
			name:      "nonrepresentable grouped OR warns",
			condition: "(a or b) and c",
			fields:    map[string]string{"a": "ProcessId=1", "b": "User=SYSTEM", "c": "ParentImage=cmd.exe"},
			want: func(e map[string]string) bool {
				return (e["ProcessId"] == "1" || e["User"] == "SYSTEM") && e["ParentImage"] == "cmd.exe"
			},
			wantWarnings: true,
		},
		{
			name:      "threshold projection warns",
			condition: "2 of sel_*",
			fields:    map[string]string{"sel_a": "ProcessId=1", "sel_b": "User=SYSTEM", "sel_c": "ParentImage=cmd.exe"},
			want: func(e map[string]string) bool {
				matches := boolInt(e["ProcessId"] == "1") + boolInt(e["User"] == "SYSTEM") + boolInt(e["ParentImage"] == "cmd.exe")
				return matches >= 2
			},
			wantWarnings: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rule strings.Builder
			rule.WriteString("title: Projection truth table\nlogsource: {category: test}\ndetection:\n")
			for name, fieldValue := range tc.fields {
				field, value, _ := strings.Cut(fieldValue, "=")
				rule.WriteString("  " + name + ": {" + field + ": " + value + "}\n")
			}
			rule.WriteString("  condition: " + tc.condition + "\n")
			result := ExtractConditions(rule.String())
			if len(result.Errors) != 0 {
				t.Fatalf("parse errors: %v", result.Errors)
			}
			if got := hasWarning(result.Warnings, "flat"); got != tc.wantWarnings {
				t.Fatalf("warning=%t want %t: %q", got, tc.wantWarnings, result.Warnings)
			}
			if tc.wantAlternatives > 0 {
				found := false
				for _, condition := range result.Conditions {
					if len(condition.Alternatives) == tc.wantAlternatives {
						found = true
					}
				}
				if !found {
					t.Fatalf("expected %d same-branch alternatives in %#v", tc.wantAlternatives, result.Conditions)
				}
			}
			if tc.wantWarnings {
				assertExpressionTruthTable(t, result.Expression, tc.fields, tc.want)
				return
			}

			fields := make([]string, 0, len(tc.fields))
			for _, fieldValue := range tc.fields {
				field, _, _ := strings.Cut(fieldValue, "=")
				seen := false
				for _, existing := range fields {
					seen = seen || existing == field
				}
				if !seen {
					fields = append(fields, field)
				}
			}
			event := make(map[string]string, len(fields))
			var enumerate func(int)
			enumerate = func(index int) {
				if index == len(fields) {
					if got, want := evaluateFlatConditions(result.Conditions, event), tc.want(event); got != want {
						t.Fatalf("flat truth mismatch event=%v got=%t want=%t conditions=%#v", event, got, want, result.Conditions)
					}
					return
				}
				field := fields[index]
				values := []string{"other"}
				for _, fieldValue := range tc.fields {
					candidateField, value, _ := strings.Cut(fieldValue, "=")
					if candidateField == field {
						values = append(values, value)
					}
				}
				for _, value := range values {
					event[field] = value
					enumerate(index + 1)
				}
			}
			enumerate(0)
		})
	}
}

func assertExpressionTruthTable(t *testing.T, expression *Expression, fieldValues map[string]string, want func(map[string]string) bool) {
	t.Helper()
	fields := make([]string, 0, len(fieldValues))
	for _, fieldValue := range fieldValues {
		field, _, _ := strings.Cut(fieldValue, "=")
		seen := false
		for _, existing := range fields {
			seen = seen || existing == field
		}
		if !seen {
			fields = append(fields, field)
		}
	}
	event := make(map[string]string, len(fields))
	var enumerate func(int)
	enumerate = func(index int) {
		if index == len(fields) {
			if got, expected := projectionExpressionMatches(t, expression, event), want(event); got != expected {
				t.Fatalf("expression truth mismatch event=%v got=%t want=%t", event, got, expected)
			}
			return
		}
		field := fields[index]
		values := []string{"other"}
		for _, fieldValue := range fieldValues {
			candidateField, value, _ := strings.Cut(fieldValue, "=")
			if candidateField == field {
				values = append(values, value)
			}
		}
		for _, value := range values {
			event[field] = value
			enumerate(index + 1)
		}
	}
	enumerate(0)
}

func projectionExpressionMatches(t *testing.T, expression *Expression, event map[string]string) bool {
	t.Helper()
	if expression == nil {
		t.Fatal("missing expression")
	}
	switch expression.Kind {
	case ExpressionCondition:
		condition := expression.Condition
		if condition == nil {
			t.Fatal("condition expression has no predicate")
		}
		matched := event[condition.Field] == condition.Value
		for _, alternative := range condition.Alternatives {
			matched = matched || event[condition.Field] == alternative
		}
		if condition.Negated {
			matched = !matched
		}
		return matched
	case ExpressionNot:
		if len(expression.Children) != 1 {
			t.Fatalf("malformed NOT expression: %#v", expression)
		}
		return !projectionExpressionMatches(t, expression.Children[0], event)
	case ExpressionAnd, ExpressionOr:
		matched := expression.Kind == ExpressionAnd
		for _, child := range expression.Children {
			childMatches := projectionExpressionMatches(t, child, event)
			if expression.Kind == ExpressionAnd {
				matched = matched && childMatches
			} else {
				matched = matched || childMatches
			}
		}
		return matched
	case ExpressionThreshold:
		matches := 0
		for _, child := range expression.Children {
			if projectionExpressionMatches(t, child, event) {
				matches++
			}
		}
		return matches >= expression.Threshold
	default:
		t.Fatalf("unexpected expression kind %q", expression.Kind)
		return false
	}
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func TestFlatProjectionPublicAPIsAndCancellation(t *testing.T) {
	rule := "title: Public API projection\nlogsource: {category: test}\ndetection:\n  a: {ProcessId: 1}\n  b: {User: SYSTEM}\n  c: {User: alice}\n  condition: (a and b) or c\n"
	ctxResult := ExtractConditionsContext(context.Background(), rule)
	semantic := AnalyzeQueryContext(context.Background(), rule)
	if len(ctxResult.Errors) != 0 || len(ctxResult.Conditions) != 3 ||
		len(semantic.Errors) != 0 || len(semantic.Conditions) != 3 || semantic.Expression == nil {
		t.Fatalf("public API projection mismatch: extraction=%+v semantic=%+v", ctxResult, semantic)
	}
	if !hasWarning(ctxResult.Warnings, "flat") || !hasWarning(semantic.Warnings, "flat") {
		t.Fatalf("grouping diagnostic missing from a public API: extraction=%q semantic=%q", ctxResult.Warnings, semantic.Warnings)
	}
	encoded, err := json.Marshal(semantic)
	if err != nil {
		t.Fatal(err)
	}
	var decoded SemanticQuery
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !hasWarning(decoded.Warnings, "flat") || decoded.Expression == nil || len(decoded.Conditions) != 3 {
		t.Fatalf("semantic JSON round-trip lost grouping diagnostic or projection: %+v", decoded)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if canceled := ExtractConditionsContext(ctx, rule); len(canceled.Conditions) != 0 || !strings.Contains(strings.Join(canceled.Errors, " "), context.Canceled.Error()) {
		t.Fatalf("canceled extraction leaked flat projection: %+v", canceled)
	}
	if canceled := AnalyzeQueryContext(ctx, rule); len(canceled.Conditions) != 0 || canceled.Expression != nil || !strings.Contains(strings.Join(canceled.Errors, " "), context.Canceled.Error()) {
		t.Fatalf("canceled semantic analysis leaked projection: %+v", canceled)
	}
}

func TestFlatProjectionWarningSeparatesDetectionFromAggregation(t *testing.T) {
	rule := "title: Aggregated grouped projection\nlogsource: {category: test}\ndetection:\n  a: {ProcessId: 1}\n  b: {User: SYSTEM}\n  c: {ParentImage: cmd.exe}\n  condition: a and (b or c) | count() > 1\n"
	result := ExtractConditions(rule)
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected parse errors: %v", result.Errors)
	}
	if !hasWarning(result.Warnings, "flat") {
		t.Fatalf("missing grouped projection warning with aggregation: %q", result.Warnings)
	}
	if len(result.Conditions) != 4 || result.Conditions[0].Field != "ProcessId" ||
		result.Conditions[1].Field != "User" || result.Conditions[1].Value != "SYSTEM" || len(result.Conditions[1].Alternatives) != 0 ||
		result.Conditions[2].Field != "ParentImage" || result.Conditions[2].Value != "cmd.exe" || len(result.Conditions[2].Alternatives) != 0 ||
		result.Conditions[3].Field != "count()" || result.Conditions[3].Operator != ">" || result.Conditions[3].Value != "1" {
		t.Fatalf("detection projection or aggregate ordering changed: %#v", result.Conditions)
	}

	semantic := AnalyzeQuery(rule)
	if len(semantic.Errors) != 0 || !hasWarning(semantic.Warnings, "flat") || len(semantic.Conditions) != len(result.Conditions) {
		t.Fatalf("semantic grouped projection mismatch: %+v", semantic)
	}
	encodedResult, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var decodedResult ParseResult
	if err := json.Unmarshal(encodedResult, &decodedResult); err != nil {
		t.Fatal(err)
	}
	if !hasWarning(decodedResult.Warnings, "flat") || len(decodedResult.Conditions) != 4 || decodedResult.Conditions[3].Field != "count()" {
		t.Fatalf("ParseResult JSON lost the warning or aggregate: %+v", decodedResult)
	}
	encodedSemantic, err := json.Marshal(semantic)
	if err != nil {
		t.Fatal(err)
	}
	var decodedSemantic SemanticQuery
	if err := json.Unmarshal(encodedSemantic, &decodedSemantic); err != nil {
		t.Fatal(err)
	}
	if !hasWarning(decodedSemantic.Warnings, "flat") || len(decodedSemantic.Conditions) != 4 || decodedSemantic.Conditions[3].Field != "count()" {
		t.Fatalf("SemanticQuery JSON lost the warning or aggregate: %+v", decodedSemantic)
	}
}

func TestFlatProjectionAggregationKeepsRepresentableORAlternatives(t *testing.T) {
	rule := "title: Aggregated OR alternatives\nlogsource: {category: test}\ndetection:\n  a: {ProcessId: 1}\n  b: {User: SYSTEM}\n  c: {User: alice}\n  condition: a and (b or c) | count() > 1\n"
	result := ExtractConditions(rule)
	if len(result.Errors) != 0 || hasWarning(result.Warnings, "flat") {
		t.Fatalf("representable grouped OR should not warn: errors=%v warnings=%q", result.Errors, result.Warnings)
	}
	if len(result.Conditions) != 3 || len(result.Conditions[1].Alternatives) != 2 || result.Conditions[2].Field != "count()" {
		t.Fatalf("same-field OR or aggregate output changed: %#v", result.Conditions)
	}
}

func hasWarning(warnings []string, fragment string) bool {
	for _, warning := range warnings {
		if strings.Contains(warning, fragment) {
			return true
		}
	}
	return false
}

func evaluateFlatConditions(conditions []Condition, event map[string]string) bool {
	if len(conditions) == 0 {
		return false
	}
	var disjunction []bool
	segment := true
	for i, condition := range conditions {
		match := event[condition.Field] == condition.Value
		for _, alternative := range condition.Alternatives {
			match = match || event[condition.Field] == alternative
		}
		if condition.Negated {
			match = !match
		}
		if i > 0 && condition.LogicalOp == "OR" {
			disjunction = append(disjunction, segment)
			segment = match
		} else {
			segment = segment && match
		}
	}
	disjunction = append(disjunction, segment)
	for _, term := range disjunction {
		if term {
			return true
		}
	}
	return false
}
