package sigma

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// expressionLeaves lists the conditions of an expression in order.
func expressionLeaves(expression *Expression) []Condition {
	if expression == nil {
		return nil
	}
	if expression.Kind == ExpressionCondition {
		return []Condition{*expression.Condition}
	}
	var out []Condition
	for _, child := range expression.Children {
		out = append(out, expressionLeaves(child)...)
	}
	return out
}

func conditionValues(condition Condition) []string {
	if len(condition.Alternatives) > 0 {
		return condition.Alternatives
	}
	return []string{condition.Value}
}

func mustFieldExpression(t *testing.T, fieldWithMods string, value any) *Expression {
	t.Helper()
	expr, _, errs := fieldExpression(fieldWithMods, value)
	if len(errs) > 0 {
		t.Fatalf("%s: unexpected errors %v", fieldWithMods, errs)
	}
	return expr
}

func TestFieldModifiersProduceSpecConditions(t *testing.T) {
	cases := []struct {
		name          string
		field         string
		value         any
		operator      string
		values        []string
		caseSensitive bool
	}{
		{"plain value is an exact match", "Image", `C:\Windows\cmd.exe`, "=", []string{`C:\Windows\cmd.exe`}, false},
		{"contains", "CommandLine|contains", "mimikatz", "contains", []string{"mimikatz"}, false},
		{"startswith", "Image|startswith", `C:\Windows\`, "startswith", []string{`C:\Windows\`}, false},
		{"endswith", "Image|endswith", ".exe", "endswith", []string{".exe"}, false},
		{"modifier names are case-insensitive", "Image|ENDSWITH", ".exe", "endswith", []string{".exe"}, false},
		{"regex is case-sensitive by default", "CommandLine|re", `\d{3}`, "matches", []string{`\d{3}`}, true},
		{"regex i flag", "CommandLine|re|i", "abc", "matches", []string{"abc"}, false},
		{"ignorecase alias", "CommandLine|re|ignorecase", "abc", "matches", []string{"abc"}, false},
		{"cidr", "DestinationIp|cidr", "10.0.0.0/8", "cidrmatch", []string{"10.0.0.0/8"}, false},
		{"ipv6 cidr", "DestinationIp|cidr", "fe80::/10", "cidrmatch", []string{"fe80::/10"}, false},
		{"gt", "EventID|gt", 10, ">", []string{"10"}, false},
		{"gte", "EventID|gte", 10, ">=", []string{"10"}, false},
		{"lt", "EventID|lt", 10, "<", []string{"10"}, false},
		{"lte", "EventID|lte", 10.5, "<=", []string{"10.5"}, false},
		{"exists true", "FieldName|exists", true, "exists", []string{"true"}, false},
		{"exists false", "FieldName|exists", false, "exists", []string{"false"}, false},
		{"cased", "Image|cased|endswith", `\CMD.exe`, "endswith", []string{`\CMD.exe`}, true},
		{"list values are alternatives", "Image|endswith", []any{`\a.exe`, `\b.exe`}, "endswith", []string{`\a.exe`, `\b.exe`}, false},
		{"numbers match as written", "EventID", []any{4688, 1}, "=", []string{"4688", "1"}, false},
		{"base64", "CommandLine|base64", "test", "=", []string{"dGVzdA=="}, false},
		{"base64 then contains", "CommandLine|base64|contains", "test", "contains", []string{"dGVzdA=="}, false},
		{"base64offset", "CommandLine|base64offset|contains", "test", "contains", []string{"dGVzd", "Rlc3", "0ZXN0"}, false},
		{"wide is utf16le", "CommandLine|wide", "test", "=", []string{"t\x00e\x00s\x00t\x00"}, false},
		{"utf16be", "CommandLine|utf16be", "A", "=", []string{"\x00A"}, false},
		{"utf16 adds a byte order mark", "CommandLine|utf16", "A", "=", []string{"\xff\xfeA\x00"}, false},
		{"utf16le then base64offset", "CommandLine|utf16le|base64offset|contains", "ping", "contains", []string{"cABpAG4AZw", "AAaQBuAGcA", "wAGkAbgBnA"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leaves := expressionLeaves(mustFieldExpression(t, tc.field, tc.value))
			if len(leaves) != 1 {
				t.Fatalf("expected one condition, got %+v", leaves)
			}
			got := leaves[0]
			if got.Operator != tc.operator || got.CaseSensitive != tc.caseSensitive || !reflect.DeepEqual(conditionValues(got), tc.values) {
				t.Fatalf("got operator=%q values=%q cased=%v, want %q %q %v", got.Operator, conditionValues(got), got.CaseSensitive, tc.operator, tc.values, tc.caseSensitive)
			}
		})
	}
}

func TestWildcardsAndEscapesFollowTheSpec(t *testing.T) {
	cases := []struct {
		name     string
		field    string
		value    string
		operator string
		want     string
	}{
		{"leading wildcard is endswith", "Image", `*\cmd.exe`, "endswith", `\cmd.exe`},
		{"trailing wildcard is startswith", "Image", `C:\Program Files*`, "startswith", `C:\Program Files`},
		{"backslash star is an escaped literal star", "Image", `C:\Windows\*`, "matches", `^C:\\Windows\*$`},
		{"wildcards on both ends are contains", "CommandLine", `*whoami*`, "contains", `whoami`},
		{"inner wildcard is a regex", "CommandLine|contains", `cmd*/c`, "matches", `cmd.*/c`},
		{"single wildcard is a regex", "Image", `prog?.exe`, "matches", `^prog.\.exe$`},
		{"escaped wildcard is a literal star", "CommandLine|contains", `a\*b`, "matches", `a\*b`},
		{"double backslash is one backslash", "Image|startswith", `\\\\server\\share`, "startswith", `\\server\share`},
		{"backslash before a letter is literal", "Image", `C:\Windows\x.exe`, "=", `C:\Windows\x.exe`},
		{"escaped backslash before a wildcard", "Image", `C:\\*`, "startswith", `C:\`},
		{"bare wildcard tests existence", "User", `*`, "exists", "true"},
		{"empty string is an exact empty match", "User", ``, "=", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leaves := expressionLeaves(mustFieldExpression(t, tc.field, tc.value))
			if len(leaves) != 1 || leaves[0].Operator != tc.operator || leaves[0].Value != tc.want {
				t.Fatalf("got %+v, want operator %q value %q", leaves, tc.operator, tc.want)
			}
		})
	}
}

func TestWindashExpandsAllOccurrencesPerSpecification(t *testing.T) {
	leaves := expressionLeaves(mustFieldExpression(t, "CommandLine|windash|contains", " -exec bypass"))
	want := []string{" -exec bypass", " /exec bypass", " –exec bypass", " —exec bypass", " ―exec bypass"}
	if len(leaves) != 1 || !reflect.DeepEqual(conditionValues(leaves[0]), want) {
		t.Fatalf("got %+v, want values %q", leaves, want)
	}

	for _, value := range []string{"x-forwarded", "²-x", "Ⅳ-x", "-", "/", "–", "—", "―"} {
		leaves = expressionLeaves(mustFieldExpression(t, "CommandLine|windash|contains", value))
		want := make([]string, 0, 5)
		for _, dash := range windashVariants {
			replaced := value
			for _, source := range windashVariants {
				if strings.ContainsRune(value, source) {
					replaced = strings.ReplaceAll(value, string(source), string(dash))
					break
				}
			}
			want = append(want, replaced)
		}
		if values := conditionValues(leaves[0]); !reflect.DeepEqual(values, want) {
			t.Fatalf("expected every occurrence in %q to expand as %q, got %q", value, want, values)
		}
	}
	// Adjacent, trailing and mixed dash characters independently permute.
	for _, value := range []string{"-/", "a–—b", "x/―"} {
		leaves = expressionLeaves(mustFieldExpression(t, "CommandLine|windash", value))
		values := conditionValues(leaves[0])
		if len(values) != 25 {
			t.Fatalf("expected 25 permutations of %q, got %q", value, values)
		}
		seen := map[string]bool{}
		for _, v := range values {
			seen[v] = true
		}
		if len(seen) != 25 {
			t.Fatalf("duplicate permutations: %q", values)
		}
	}
}

func TestAllLinksValuesNotTheirExpansions(t *testing.T) {
	expr := mustFieldExpression(t, "CommandLine|windash|contains|all", []any{"x-a ", "x-b "})
	if expr.Kind != ExpressionAnd || len(expr.Children) != 2 {
		t.Fatalf("expected an AND of the two values, got %#v", expr)
	}
	for i, flag := range []string{"a", "b"} {
		values := conditionValues(*expr.Children[i].Condition)
		if len(values) != 5 || values[0] != "x-"+flag+" " || values[1] != "x/"+flag+" " {
			t.Fatalf("value %d should OR its windash variants, got %q", i, values)
		}
	}
}

func TestNeqNegatesTheWholeEntry(t *testing.T) {
	expr := mustFieldExpression(t, "User|neq", []any{"SYSTEM", "LOCAL SERVICE"})
	if expr.Kind != ExpressionNot || expr.Children[0].Kind != ExpressionCondition {
		t.Fatalf("expected NOT around the value list, got %#v", expr)
	}
	if values := conditionValues(*expr.Children[0].Condition); !reflect.DeepEqual(values, []string{"SYSTEM", "LOCAL SERVICE"}) {
		t.Fatalf("expected both values under the negation, got %q", values)
	}
	flat := flattenExpression(expr, false)
	if len(flat) != 1 || !flat[0].Negated {
		t.Fatalf("flat view should negate the condition, got %+v", flat)
	}
}

func TestRegexFlagsAndTimeModifiers(t *testing.T) {
	leaves := expressionLeaves(mustFieldExpression(t, "Payload|re|m|s|i", "^a.b$"))
	if c := leaves[0]; !c.Multiline || !c.DotAll || c.CaseSensitive {
		t.Fatalf("expected m, s and i flags, got %+v", c)
	}
	leaves = expressionLeaves(mustFieldExpression(t, "Payload|re|multiline|dotall", "a"))
	if c := leaves[0]; !c.Multiline || !c.DotAll || !c.CaseSensitive {
		t.Fatalf("expected multiline and dotall aliases, got %+v", c)
	}
	leaves = expressionLeaves(mustFieldExpression(t, "Payload|re|startswith", "a|b"))
	if leaves[0].Value != `\A(?:a|b)` {
		t.Fatalf("startswith should anchor the regex start, got %q", leaves[0].Value)
	}

	leaves = expressionLeaves(mustFieldExpression(t, "LogonTime|hour", []any{22, 23}))
	if c := leaves[0]; c.DatePart != "hour" || c.Operator != "=" || !reflect.DeepEqual(conditionValues(c), []string{"22", "23"}) {
		t.Fatalf("expected hour equality alternatives, got %+v", c)
	}
	leaves = expressionLeaves(mustFieldExpression(t, "LogonTime|hour|gte", 22))
	if c := leaves[0]; c.DatePart != "hour" || c.Operator != ">=" || c.Value != "22" {
		t.Fatalf("expected an hour comparison, got %+v", c)
	}
}

func TestFieldReferences(t *testing.T) {
	leaves := expressionLeaves(mustFieldExpression(t, "SubjectUserName|fieldref", []any{"TargetUserName", "UserName"}))
	if len(leaves) != 2 || leaves[0].ValueReference != "TargetUserName" || leaves[1].ValueReference != "UserName" || leaves[0].Operator != "=" {
		t.Fatalf("expected one equality reference per field, got %+v", leaves)
	}
	leaves = expressionLeaves(mustFieldExpression(t, "Image|fieldref|endswith", "OriginalFileName"))
	if leaves[0].Operator != "endswith" || leaves[0].ValueReference != "OriginalFileName" {
		t.Fatalf("expected an endswith field reference, got %+v", leaves[0])
	}
}

func TestNullTestsAbsence(t *testing.T) {
	leaves := expressionLeaves(mustFieldExpression(t, "PasswordLastSet", nil))
	if len(leaves) != 1 || leaves[0].Operator != "exists" || leaves[0].Value != "false" || !leaves[0].NullTest {
		t.Fatalf("authored null should retain its origin and legacy fields, got %+v", leaves)
	}
	for _, value := range []any{[]any{}, []any{nil}, []any{`\explorer.exe`, nil}} {
		if expr, _, errs := fieldExpression("ParentImage", value); expr != nil || len(errs) == 0 {
			t.Fatalf("invalid field-value list must diagnose: expr=%#v errors=%v", expr, errs)
		}
	}
}

func TestInvalidModifierChainsAreRejected(t *testing.T) {
	cases := map[string]any{
		"CommandLine|contains~":           "x",
		"CommandLine|i":                   "x",
		"CommandLine|re|cased":            "x",
		"CommandLine|contains|re":         "x",
		"DestinationIp|contains|cidr":     "10.0.0.0/8",
		"DestinationIp|cidr":              "not-a-network",
		"EventID|gt":                      "ten",
		"EventID|contains|gt":             10,
		"LogonTime|hour":                  "late",
		"FieldName|exists":                "maybe",
		"CommandLine|contains|base64":     "x",
		"CommandLine|base64":              "a*b",
		"CommandLine|re|windash":          "x",
		"CommandLine|fieldref|contains|x": "y",
		"ProcessId|fieldref|contains|gt":  "ParentProcessId",
	}
	for field, value := range cases {
		if expr, _, errs := fieldExpression(field, value); len(errs) == 0 {
			t.Errorf("%s: %v should be rejected, got %#v", field, value, expr)
		}
	}
}

func TestNumericComparatorsRequireAuthoredNumericValues(t *testing.T) {
	for _, modifier := range []string{"lt", "lte", "gt", "gte"} {
		t.Run(modifier, func(t *testing.T) {
			if expr, _, errs := fieldExpression("EventID|"+modifier, "15"); expr != nil || len(errs) == 0 {
				t.Fatalf("quoted numeric string must be rejected, expr=%#v errors=%v", expr, errs)
			}
			for _, value := range []any{15, int64(15), uint64(15), 15.5, true} {
				_, _, errs := fieldExpression("EventID|"+modifier, value)
				if (value == true) != (len(errs) != 0) {
					t.Errorf("%s value %T(%v): errors=%v", modifier, value, value, errs)
				}
			}
		})
	}
}

func TestNumericComparatorTypeValidationKeepsOtherModifierContracts(t *testing.T) {
	for field, value := range map[string]any{
		"Field|neq":             "15",
		"ProcessId|gt|fieldref": "ParentProcessId",
		"CommandLine|expand":    "${HOME}",
		"CommandLine|contains":  "15",
		"LogonTime|hour":        12,
	} {
		if _, _, errs := fieldExpression(field, value); len(errs) != 0 {
			t.Errorf("%s should retain its existing value contract, errors=%v", field, errs)
		}
	}
	if expr, _, errs := fieldExpression("EventID|gt", []any{15, "16"}); expr != nil || len(errs) == 0 {
		t.Fatalf("ordered comparison list with a quoted number must be rejected, expr=%#v errors=%v", expr, errs)
	}
	expr, _, errs := fieldExpression("EventID|gt", []any{15, 16})
	leaves := expressionLeaves(expr)
	if len(errs) != 0 || len(leaves) != 2 || leaves[0].Value != "15" || leaves[1].Value != "16" {
		t.Fatalf("authored numeric list should retain order, expr=%#v leaves=%+v errors=%v", expr, leaves, errs)
	}
}

func TestNumericComparatorAuthoredTypesSurviveYAMLParsing(t *testing.T) {
	rule := `title: Numeric comparisons
logsource: {category: test}
detection:
  selection:
    EventID|gt: 15
    Hex|gte: !!int 0x10
    Float|lt: !!float '15'
    Exponent|lte: 1.5e2
    Large|gt: 18446744073709551616
    AliasOne|gt: &threshold 20
    AliasTwo|gte: *threshold
  condition: selection
`
	parsed := ExtractConditions(rule)
	if len(parsed.Errors) != 0 || len(parsed.Conditions) != 7 {
		t.Fatalf("valid authored numeric forms should survive parsing, errors=%v conditions=%+v", parsed.Errors, parsed.Conditions)
	}
	for i, condition := range parsed.Conditions {
		if condition.NumberText == "" {
			t.Errorf("condition %d lost its numeric operand type: %+v", i, condition)
		}
	}

	for _, value := range []string{`"15"`, `true`} {
		invalid := `title: Invalid numeric comparison
logsource: {category: test}
detection:
  selection: {EventID|gt: ` + value + `}
  condition: selection
`
		parsed := ExtractConditions(invalid)
		if len(parsed.Errors) == 0 || len(parsed.Conditions) != 0 || parsed.Expression != nil {
			t.Errorf("invalid authored operand %s published partial semantics: %+v", value, parsed)
		}
		semantic := AnalyzeQuery(invalid)
		if semantic == nil || len(semantic.Errors) == 0 || len(semantic.Conditions) != 0 {
			t.Errorf("invalid authored operand %s lost its incomplete diagnostic or published a condition: %+v", value, semantic)
			continue
		}
		for _, detection := range semantic.Detections {
			if len(detection.Conditions) != 0 {
				t.Errorf("invalid authored operand %s published a detection condition: %+v", value, detection)
			}
		}
	}
}

func TestTimePartModifiersRequireAuthoredNumbers(t *testing.T) {
	cases := []struct {
		modifier string
		number   int
	}{
		{"minute", 30},
		{"hour", 12},
		{"day", 15},
		{"week", 20},
		{"month", 8},
		{"year", 2024},
	}
	for _, tc := range cases {
		t.Run(tc.modifier, func(t *testing.T) {
			field := "When|" + tc.modifier
			if _, _, errs := fieldExpression(field, tc.number); len(errs) != 0 {
				t.Fatalf("numeric time-part value should be valid: %v", errs)
			}
			for _, value := range []any{"12", true} {
				if expr, _, errs := fieldExpression(field, value); expr != nil || len(errs) == 0 {
					t.Errorf("authored %T time-part value must be rejected, expr=%#v errors=%v", value, expr, errs)
				}
			}

			rule := "detection:\n  sel: {" + field + ": !!str '" + strconv.Itoa(tc.number) + "'}\n  condition: sel\n"
			parsed := ExtractConditions(rule)
			if len(parsed.Errors) == 0 || len(parsed.Conditions) != 0 || parsed.Expression != nil {
				t.Errorf("explicit string tag must be rejected without extraction semantics: %+v", parsed)
			}
		})
	}
}

func TestTimePartThenNumericComparisonKeepsTypedSemantics(t *testing.T) {
	expr, _, errs := fieldExpression("When|hour|gt", 12)
	leaves := expressionLeaves(expr)
	if len(errs) != 0 || len(leaves) != 1 || leaves[0].Operator != ">" || leaves[0].DatePart != "hour" || leaves[0].Value != "12" {
		t.Fatalf("hour then gt should retain its numeric comparison semantics: expr=%#v leaves=%+v errors=%v", expr, leaves, errs)
	}
	if expr, _, errs := fieldExpression("When|hour|gt", "12"); expr != nil || len(errs) == 0 {
		t.Fatalf("hour then gt must reject an authored string, expr=%#v errors=%v", expr, errs)
	}
	if expr, _, errs := fieldExpression("When|gt|hour", 12); expr != nil || len(errs) == 0 {
		t.Fatalf("gt then hour must retain the invalid modifier-chain diagnostic, expr=%#v errors=%v", expr, errs)
	}
}
