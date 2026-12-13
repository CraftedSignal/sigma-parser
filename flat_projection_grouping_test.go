package sigma

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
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

func TestCompoundORUnderANDWarning(t *testing.T) {
	cases := []struct {
		name, condition string
		event           map[string]string
		warn            bool
	}{
		{"left AND", "a and ((b and c) or d)", map[string]string{"D": "yes"}, true},
		{"both AND", "a and ((b and c) or (d and e))", map[string]string{"D": "yes", "E": "yes"}, true},
		{"right AND", "((a and b) or (c and d)) and e", map[string]string{"A": "yes", "B": "yes"}, true},
		{"negated sibling", "(a or (b and c)) and not d", map[string]string{"A": "yes", "D": "yes"}, true},
		{"De Morgan", "not (not a or (not (b and c) and not d))", map[string]string{"D": "yes"}, true},
		{"top level DNF", "(a and b) or (c and d)", nil, false},
		{"top level mixed", "a or (b and c)", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := "title: compound\nlogsource: {category: test}\ndetection:\n  a: {A: yes}\n  b: {B: yes}\n  c: {C: yes}\n  d: {D: yes}\n  e: {E: yes}\n  condition: " + tc.condition + "\n"
			p, s := ExtractConditions(rule), AnalyzeQuery(rule)
			if len(p.Errors) > 0 || len(s.Errors) > 0 {
				t.Fatalf("parse errors: %v %v", p.Errors, s.Errors)
			}
			if tc.event != nil && (projectionExpressionMatches(t, p.Expression, tc.event) || !evaluateFlatConditions(p.Conditions, tc.event)) {
				t.Fatalf("counterevent did not expose flat loss: %#v", p.Conditions)
			}
			if hasWarning(p.Warnings, flatProjectionGroupingWarning) != tc.warn || hasWarning(s.Warnings, flatProjectionGroupingWarning) != tc.warn {
				t.Fatalf("flat warning extract=%q analyze=%q want %t", p.Warnings, s.Warnings, tc.warn)
			}
		})
	}
}

func TestSourceBoundCompoundORWarnings(t *testing.T) {
	cases := []struct {
		path, hash string
		event      map[string]string
	}{
		{"testdata/corpus/linux/auditd/execve/lnx_auditd_screencapture_import.yml", "83f91d59ded0078c90bcfcf01dcc1886c94360274b6a430c6ea8e342ea3578b6", map[string]string{"type": "OTHER", "a0": "unrelated", "a1": "shot.png", "a2": "", "a3": ""}},
		{"testdata/corpus/linux/auditd/execve/lnx_auditd_screencaputre_xwd.yml", "f31872b21db8dab99abcc2e9355f4cc6fea2d7ea4cb1c0e4ac80ae854ed00209", map[string]string{"type": "OTHER", "a0": "unrelated", "a1": "-root", "a2": "-out", "a3": "shot.xwd"}},
		{"testdata/corpus/linux/process_creation/proc_creation_lnx_install_suspicious_packages.yml", "b7538f9b3503c2e6d0516922ee7ecd5ba46bfd60f958c3cc2dad80430ccb111f", map[string]string{"Image": "/usr/bin/apt", "CommandLine": "install"}},
		{"testdata/corpus/macos/process_creation/proc_creation_macos_susp_system_network_discovery.yml", "dc1b4572e8955ba693819bd393791ba07464ab5fc256543118f3e7f3c69cca34", map[string]string{"Image": "/usr/bin/arp", "CommandLine": "", "ParentImage": "/usr/bin/wifivelocityd"}},
		{"testdata/corpus/windows/builtin/system/service_control_manager/win_system_service_install_anydesk.yml", "d9a16c6c63289f03d722edfbec04480eb66424cbf80401228ac1babb62dbcaeb", map[string]string{"Provider_Name": "OTHER", "EventID": "0", "ServiceName": "", "ImagePath": "AnyDesk"}},
		{"testdata/corpus/windows/builtin/system/service_control_manager/win_system_service_install_remote_utilities.yml", "dc44b1fe07b3f32352d2aed23c7b521181dcdc3b89b1c392ca61a5d025f77760", map[string]string{"Provider_Name": "OTHER", "EventID": "0", "ImagePath": "", "ServiceName": "Remote Utilities - Host"}},
		{"testdata/corpus/windows/process_creation/proc_creation_win_mssql_veaam_susp_child_processes.yml", "de6839a8e56c0b5e8661989c64f8be411c814739db565f8a53930e6641571041", map[string]string{"ParentImage": "other", "ParentCommandLine": "", "Image": "C:\\net.exe", "CommandLine": ""}},
		{"testdata/corpus/windows/process_creation/proc_creation_win_renamed_plink.yml", "a7005e6135201e17183d35bfe768238ae8568bc6b0e2d1dff88f89dbbead3f18", map[string]string{"OriginalFileName": "Plink", "CommandLine": "", "Image": "C:\\plink.exe"}},
		{"testdata/corpus/windows/process_creation/proc_creation_win_susp_automated_collection.yml", "70fc684f90415bc27ce4cbf9ba2139ec3d7e46c93a2c5d53e1fcd770e211ef9e", map[string]string{"CommandLine": " /e ", "OriginalFileName": "FINDSTR.EXE"}},
		{"testdata/corpus/windows/process_creation/proc_creation_win_susp_service_creation.yml", "f467775a33c5b1a4342955f50329d099cbee55cf864b9cc7a08c97893cfd8b64", map[string]string{"CommandLine": "New-Service -BinaryPathName safe.exe", "Image": "other"}},
		{"testdata/corpus/windows/process_creation/proc_creation_win_vscode_tunnel_remote_shell_.yml", "7b67ddab4a5e625eb28c151ae1de5d78a832e7f87fd77231e0a0cab6864f13af", map[string]string{"ParentImage": "other", "ParentCommandLine": "", "Image": "C:\\wsl.exe", "CommandLine": ""}},
		{"testdata/corpus/windows/registry/registry_event/registry_event_net_ntlm_downgrade.yml", "19d09eb7761dc5805747384b16044df22f442aaf178541419b9b5462ebbbb37b", map[string]string{"TargetObject": "X\\RestrictSendingNTLMTraffic", "Details": ""}},
		{"testdata/corpus/windows/registry/registry_set/registry_set_disk_cleanup_handler_autorun_persistence.yml", "9f299dbcbb90bfc46f50d8173d057470e8a354083d2ab9e98a5b7faa174f0d29", map[string]string{"TargetObject": "X\\CleanupString", "Details": "cmd"}},
		{"testdata/corpus/windows/registry/registry_set/registry_set_office_disable_protected_view_features.yml", "524fb72389b3ea64f340c51952d21c863c4dabe6d2001e1570a85eff6ce00457", map[string]string{"TargetObject": "X\\DisableInternetFilesInPV", "Details": "DWORD (0x00000001)"}},
		{"testdata/corpus/windows/registry/registry_set/registry_set_policies_associations_tamper.yml", "33c021a60b6879010dfe2d299b91de3ad423b1053c6ba344c9e542ba6e65e651", map[string]string{"TargetObject": "X\\LowRiskFileTypes", "Details": ".zip;"}},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			input, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprintf("%x", sha256.Sum256(input)); got != tc.hash {
				t.Fatalf("source hash=%s want %s", got, tc.hash)
			}
			p, s := ExtractConditions(string(input)), AnalyzeQuery(string(input))
			if len(p.Errors) > 0 || len(s.Errors) > 0 {
				t.Fatalf("parse errors: %v %v", p.Errors, s.Errors)
			}
			if sourceBoundExpression(t, p.Expression, tc.event) || !sourceBoundFlat(t, p.Conditions, tc.event) || sourceBoundExpression(t, semanticAsExpression(s.Expression), tc.event) || !sourceBoundFlat(t, s.Conditions, tc.event) {
				t.Fatalf("expected authoritative false and flat true on both APIs")
			}
			if !hasWarning(p.Warnings, flatProjectionGroupingWarning) || !hasWarning(s.Warnings, flatProjectionGroupingWarning) {
				t.Errorf("missing flat warning extract=%q analyze=%q event=%v", p.Warnings, s.Warnings, tc.event)
			}
		})
	}
}

// Closed evaluator for the 15 pre-authored events; unsupported predicates fail.
func sourceBoundCondition(t *testing.T, c *Condition, event map[string]string) bool {
	t.Helper()
	value, ok := event[c.Field]
	if !ok {
		t.Fatalf("missing event field %q", c.Field)
	}
	if c.BoolValue != "" || c.NullTest || c.ValueReference != "" || c.WildcardValue != nil || c.BinaryValue != nil || c.Expansion != nil || c.DatePart != "" {
		t.Fatalf("unsupported typed predicate %#v", c)
	}
	values := c.Alternatives
	if len(values) == 0 {
		values = []string{c.Value}
	}
	if c.NumberText != "" {
		if c.Operator != "=" || len(c.Alternatives) > 0 {
			t.Fatal("unsupported numeric predicate")
		}
		values = []string{c.NumberText}
	}
	if !c.CaseSensitive {
		value = strings.ToLower(value)
	}
	matched := false
	for _, operand := range values {
		if !c.CaseSensitive {
			operand = strings.ToLower(operand)
		}
		switch c.Operator {
		case "=":
			matched = matched || value == operand
		case "contains":
			matched = matched || strings.Contains(value, operand)
		case "endswith":
			matched = matched || strings.HasSuffix(value, operand)
		default:
			t.Fatalf("unsupported operator %q", c.Operator)
		}
	}
	if c.Negated {
		return !matched
	}
	return matched
}
func sourceBoundExpression(t *testing.T, e *Expression, event map[string]string) bool {
	t.Helper()
	if e == nil {
		t.Fatal("missing expression")
	}
	switch e.Kind {
	case ExpressionCondition:
		if e.Condition == nil {
			t.Fatal("missing predicate")
		}
		return sourceBoundCondition(t, e.Condition, event)
	case ExpressionNot:
		if len(e.Children) != 1 {
			t.Fatal("invalid not")
		}
		return !sourceBoundExpression(t, e.Children[0], event)
	case ExpressionAnd, ExpressionOr:
		result := e.Kind == ExpressionAnd
		for _, c := range e.Children {
			v := sourceBoundExpression(t, c, event)
			if e.Kind == ExpressionAnd {
				result = result && v
			} else {
				result = result || v
			}
		}
		return result
	default:
		t.Fatalf("unsupported expression %q", e.Kind)
		return false
	}
}
func semanticAsExpression(e *SemanticExpression) *Expression {
	if e == nil {
		return nil
	}
	r := &Expression{Kind: e.Kind, Condition: e.Condition, Threshold: e.Threshold}
	for _, c := range e.Children {
		r.Children = append(r.Children, semanticAsExpression(c))
	}
	return r
}
func sourceBoundFlat(t *testing.T, rows []Condition, event map[string]string) bool {
	t.Helper()
	if len(rows) == 0 {
		t.Fatal("missing rows")
	}
	result, segment := false, true
	for i := range rows {
		v := sourceBoundCondition(t, &rows[i], event)
		if i > 0 {
			switch rows[i].LogicalOp {
			case "OR":
				result = result || segment
				segment = true
			case "AND":
			default:
				t.Fatalf("unsupported connector %q", rows[i].LogicalOp)
			}
		}
		segment = segment && v
	}
	return result || segment
}

func TestCompoundORTruthTables(t *testing.T) {
	cases := []struct {
		condition string
		want      func(a, b, c, d, e bool) bool
		lossless  bool
	}{
		{"a and ((b and c) or d)", func(a, b, c, d, e bool) bool { return a && (b && c || d) }, false},
		{"a and ((b and c) or (d and e))", func(a, b, c, d, e bool) bool { return a && (b && c || d && e) }, false},
		{"((a and b) or (c and d)) and e", func(a, b, c, d, e bool) bool { return (a && b || c && d) && e }, false},
		{"(a or (b and c)) and not d", func(a, b, c, d, e bool) bool { return (a || b && c) && !d }, false},
		{"not (not a or (not (b and c) and not d))", func(a, b, c, d, e bool) bool { return a && (b && c || d) }, false},
		{"not (not (a and b) and not (c and d))", func(a, b, c, d, e bool) bool { return a && b || c && d }, true},
		{"(a and b) or (c and d)", func(a, b, c, d, e bool) bool { return a && b || c && d }, true},
		{"a or (b and c)", func(a, b, c, d, e bool) bool { return a || b && c }, true},
	}
	for _, tc := range cases {
		t.Run(tc.condition, func(t *testing.T) {
			rule := "title: truth\nlogsource: {category: test}\ndetection:\n  a: {A: yes}\n  b: {B: yes}\n  c: {C: yes}\n  d: {D: yes}\n  e: {E: yes}\n  condition: " + tc.condition + "\n"
			p, s := ExtractConditions(rule), AnalyzeQuery(rule)
			if len(p.Errors) > 0 || len(s.Errors) > 0 {
				t.Fatalf("parse errors: %v %v", p.Errors, s.Errors)
			}
			if tc.lossless && (hasWarning(p.Warnings, flatProjectionGroupingWarning) || hasWarning(s.Warnings, flatProjectionGroupingWarning)) {
				t.Fatal("unexpected root warning")
			}
			for mask := 0; mask < 32; mask++ {
				flags := [5]bool{}
				event := map[string]string{}
				for i, k := range []string{"A", "B", "C", "D", "E"} {
					flags[i] = mask&(1<<i) != 0
					if flags[i] {
						event[k] = "yes"
					} else {
						event[k] = "no"
					}
				}
				want := tc.want(flags[0], flags[1], flags[2], flags[3], flags[4])
				if projectionExpressionMatches(t, p.Expression, event) != want || projectionExpressionMatches(t, semanticAsExpression(s.Expression), event) != want {
					t.Fatalf("authoritative mismatch mask=%d", mask)
				}
				if tc.lossless && (evaluateFlatConditions(p.Conditions, event) != want || evaluateFlatConditions(s.Conditions, event) != want) {
					t.Fatalf("flat mismatch mask=%d", mask)
				}
			}
		})
	}
}

func TestCompoundORTransparentUnaryWrappers(t *testing.T) {
	leaf := func() *Expression {
		return &Expression{Kind: ExpressionCondition, Condition: &Condition{Field: "f", Value: "v"}}
	}
	node := func(k ExpressionKind, children ...*Expression) *Expression {
		return &Expression{Kind: k, Children: children}
	}
	cases := []struct {
		name       string
		expression *Expression
		risk       bool
	}{
		{"unary AND under OR", node(ExpressionAnd, leaf(), node(ExpressionOr, leaf(), node(ExpressionAnd, leaf()))), false},
		{"unary OR under AND", node(ExpressionAnd, leaf(), node(ExpressionOr, node(ExpressionAnd, leaf(), leaf()))), false},
		{"compound behind wrappers", node(ExpressionAnd, leaf(), node(ExpressionOr, node(ExpressionOr, leaf(), node(ExpressionAnd, leaf(), leaf())))), true},
		{"double not", node(ExpressionNot, node(ExpressionNot, node(ExpressionAnd, leaf(), node(ExpressionOr, leaf(), node(ExpressionAnd, leaf(), leaf()))))), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, risk := expressionORRegions(tc.expression)
			if risk != tc.risk {
				t.Fatalf("risk=%t want %t", risk, tc.risk)
			}
		})
	}
}

func TestCompoundORCompatibleAlternativesRemainAtomic(t *testing.T) {
	rule := "title: atomic\nlogsource: {category: test}\ndetection:\n  a: {A: yes}\n  b: {B: first}\n  c: {B: second}\n  condition: a and (b or c)\n"
	p, s := ExtractConditions(rule), AnalyzeQuery(rule)
	if len(p.Errors) > 0 || len(s.Errors) > 0 || hasWarning(p.Warnings, flatProjectionGroupingWarning) || hasWarning(s.Warnings, flatProjectionGroupingWarning) {
		t.Fatalf("unexpected result errors=%v/%v warnings=%v/%v", p.Errors, s.Errors, p.Warnings, s.Warnings)
	}
	for _, rows := range [][]Condition{p.Conditions, s.Conditions} {
		if len(rows) != 2 || len(rows[1].Alternatives) != 2 {
			t.Fatalf("alternatives changed: %#v", rows)
		}
	}
}
