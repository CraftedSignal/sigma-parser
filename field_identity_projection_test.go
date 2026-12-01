package sigma

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
)

// Sigma modifiers apply to named fields. Target engines such as Splunk keep
// field identities case-sensitive even when matching values case-insensitively:
// https://help.splunk.com/?resourceId=Splunk_SearchTutorial_Usefieldstosearch
func TestFieldIdentityProjectionPreservesAuthoredCase(t *testing.T) {
	for _, tc := range []struct {
		name, a, b, condition string
		fields                []string
		alternatives          []string
	}{
		{"cidr or", `SrcIP|cidr: '10.0.0.0/8'`, `srcip|cidr: '192.168.0.0/16'`, `a or b`, []string{"SrcIP", "srcip"}, nil},
		{"exists and", `SrcIP|exists: true`, `srcip|exists: true`, `a and b`, []string{"SrcIP", "srcip"}, nil},
		{"exists or", `SrcIP|exists: true`, `srcip|exists: true`, `a or b`, []string{"SrcIP", "srcip"}, nil},
		{"string or", `User: alpha`, `user: beta`, `a or b`, []string{"User", "user"}, nil},
		{"string duplicate", `User: alpha`, `user: alpha`, `a and b`, []string{"User", "user"}, nil},
		{"dotted fields", `User.Name: alpha`, `user.Name: alpha`, `a or b`, []string{"User.Name", "user.Name"}, nil},
		{"unicode fields", `Étage: alpha`, `étage: alpha`, `a and b`, []string{"Étage", "étage"}, nil},
		{"cased values", `User|cased: ALPHA`, `user|cased: alpha`, `a or b`, []string{"User", "user"}, nil},
		{"field reference", `Target|fieldref: Other`, `target|fieldref: other`, `a or b`, []string{"Target", "target"}, nil},
		{"negated", `SrcIP|exists: false`, `srcip|exists: false`, `not (a or b)`, []string{"SrcIP", "srcip"}, nil},
		{"exact duplicate", `SrcIP|exists: true`, `SrcIP|exists: true`, `a and b`, []string{"SrcIP"}, nil},
		{"exact cidr alternatives", `SrcIP|cidr: '10.0.0.0/8'`, `SrcIP|cidr: '192.168.0.0/16'`, `a or b`, []string{"SrcIP"}, []string{"10.0.0.0/8", "192.168.0.0/16"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := "title: Field identity\nlogsource: {category: test}\ndetection:\n  a: {" + tc.a + "}\n  b: {" + tc.b + "}\n  condition: " + tc.condition + "\n"
			check := func(api string, cs []Condition, errors []string) {
				t.Helper()
				var got []string
				for _, c := range cs {
					got = append(got, c.Field)
				}
				if len(errors) > 0 || !reflect.DeepEqual(got, tc.fields) {
					t.Fatalf("%s fields=%v errors=%v conditions=%+v", api, got, errors, cs)
				}
				if tc.alternatives != nil && !reflect.DeepEqual(cs[0].Alternatives, tc.alternatives) {
					t.Errorf("%s alternatives=%v", api, cs[0].Alternatives)
				}
				if tc.name == "field reference" && (cs[0].ValueReference != "Other" || cs[1].ValueReference != "other") {
					t.Errorf("%s field references lost case: %+v", api, cs)
				}
				if tc.name == "cased values" && (!cs[0].CaseSensitive || !cs[1].CaseSensitive || cs[0].Value != "ALPHA" || cs[1].Value != "alpha") {
					t.Errorf("%s cased values changed: %+v", api, cs)
				}
				if tc.name == "negated" && (!cs[0].Negated || !cs[1].Negated || cs[1].LogicalOp != "AND") {
					t.Errorf("%s negation changed: %+v", api, cs)
				}
			}
			for name, r := range map[string]*ParseResult{"extract": ExtractConditions(q), "extract context": ExtractConditionsContext(context.Background(), q)} {
				check(name, r.Conditions, r.Errors)
				if tc.name == "exact duplicate" && hasWarning(r.Warnings, "flat") {
					t.Fatalf("%s warned on idempotent AND: %v", name, r.Warnings)
				}
				if r.Expression == nil || len(expressionLeaves(r.Expression)) != 2 {
					t.Fatalf("%s lost expression provenance: %+v", name, r.Expression)
				}
				raw, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				var round ParseResult
				if err = json.Unmarshal(raw, &round); err != nil {
					t.Fatal(err)
				}
				check(name+" JSON", round.Conditions, round.Errors)
			}
			for name, r := range map[string]*SemanticQuery{"analyze": AnalyzeQuery(q), "analyze context": AnalyzeQueryContext(context.Background(), q)} {
				check(name, r.Conditions, r.Errors)
				if r.Expression == nil || len(expressionLeaves(semanticModifierExpression(r.Expression))) != 2 {
					t.Fatalf("%s lost expression provenance: %+v", name, r.Expression)
				}
				raw, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				var round SemanticQuery
				if err = json.Unmarshal(raw, &round); err != nil {
					t.Fatal(err)
				}
				check(name+" JSON", round.Conditions, round.Errors)
			}
		})
	}
}

func TestFieldIdentityProjectionStillWarnsOnLostGrouping(t *testing.T) {
	q := "title: Grouping\nlogsource: {category: test}\ndetection:\n  a: {User: system}\n  b: {Other: x}\n  c: {user: alice}\n  condition: (a or c) and b\n"
	p, s := ExtractConditions(q), AnalyzeQuery(q)
	if len(p.Errors) != 0 || !hasWarning(p.Warnings, "flat") || len(p.Conditions) != 3 || len(s.Errors) != 0 || !hasWarning(s.Warnings, "flat") || len(s.Conditions) != 3 {
		t.Fatalf("grouping loss not reported: extract=%+v semantic=%+v", p, s)
	}
}

func TestFieldIdentityProjectionWarnsWhenDedupLosesGrouping(t *testing.T) {
	q := "title: Grouping\nlogsource: {category: test}\ndetection:\n  a: {User: system}\n  b: {Other: x}\n  condition: (a and b) or a\n"
	p, s := ExtractConditions(q), AnalyzeQuery(q)
	if len(p.Errors) > 0 || !hasWarning(p.Warnings, "flat") || len(s.Errors) > 0 || !hasWarning(s.Warnings, "flat") {
		t.Fatalf("deduplication lost grouping without warning: extract=%+v semantic=%+v", p, s)
	}
	for name, result := range map[string]any{"extract": p, "semantic": s} {
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			Warnings []string `json:"warnings"`
		}
		if err := json.Unmarshal(raw, &decoded); err != nil || !hasWarning(decoded.Warnings, "flat") {
			t.Errorf("%s JSON warning: %s (%v)", name, raw, err)
		}
	}
}
