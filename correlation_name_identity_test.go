package sigma

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func correlationIdentityDetection(title, id, name string) string {
	return fmt.Sprintf("title: %s\nid: %s\nname: %s\nlogsource: {category: process_creation}\ndetection:\n  sel: {Image: example}\n  condition: sel\n", title, id, name)
}

func correlationIdentityTarget(kind, title, id, name string) string {
	if kind == "detection" {
		return correlationIdentityDetection(title, id, name)
	}
	return fmt.Sprintf("title: %s\nid: %s\nname: %s\ncorrelation:\n  type: event_count\n  rules: [leaf]\n  group-by: [Image]\n  timespan: 1m\n  condition: {gte: 1}\n", title, id, name)
}

func correlationIdentityOuter(refs, alias string) string {
	group := "Image"
	aliases := ""
	if alias != "" {
		group = "peer"
		aliases = "  aliases:\n    peer: {" + alias + "}\n"
	}
	return "title: outer\nid: outer-id\nname: outer\ncorrelation:\n  type: temporal\n  rules: [" + refs + "]\n  group-by: [" + group + "]\n  timespan: 1h\n" + aliases
}

type correlationIdentityView struct {
	ID           string
	Errors       []string
	Rules        []*correlationIdentityView
	Correlations []*correlationIdentityView
	Rule         *correlationIdentityView
	Correlation  *correlationIdentityView
	Aliases      map[string]map[string]string
}

// The Related rules name-uniqueness requirement applies to distinct direct
// target identities, with or without aliases, even when references use IDs.
func TestCorrelationExplicitNameIdentityAcrossAPIs(t *testing.T) {
	for _, ak := range []string{"detection", "correlation"} {
		for _, bk := range []string{"detection", "correlation"} {
			for _, tc := range []struct {
				name, aName, bName, refs, alias string
				wantIDs                         []string
				wantErrors                      []string
			}{
				{"ambiguous", "same", "same", "a-id, b-id", "same: SourceIp", nil, []string{`correlation "outer": rule name "same" identifies more than one referenced rule`}},
				{"ambiguous without aliases", "same", "same", "a-id, b-id", "", nil, []string{`correlation "outer": rule name "same" identifies more than one referenced rule`}},
				{"one duplicate referenced", "same", "same", "a-id", "same: SourceIp", []string{"a-id"}, nil},
				{"repeated same ID", "same", "same", "a-id, a-id", "same: SourceIp", []string{"a-id", "a-id"}, nil},
				{"unique names", "alpha", "beta", "a-id, b-id", "alpha: SourceIp, beta: DestinationIp", []string{"a-id", "b-id"}, nil},
				{"same identity ID and name", "alpha", "beta", "a-id, alpha", "alpha: SourceIp", []string{"a-id", "a-id"}, nil},
			} {
				docs := []string{}
				if ak == "correlation" || bk == "correlation" {
					docs = append(docs, correlationIdentityDetection("leaf", "leaf-id", "leaf"))
				}
				docs = append(docs, correlationIdentityTarget(ak, "a", "a-id", tc.aName), correlationIdentityTarget(bk, "b", "b-id", tc.bName), correlationIdentityDetection("unrelated", "unrelated-id", "unrelated"), correlationIdentityOuter(tc.refs, tc.alias))
				input := strings.Join(docs, "---\n")
				t.Run(ak+"/"+bk+"/"+tc.name, func(t *testing.T) {
					checkCorrelationIdentityAPIs(t, input, func(t *testing.T, v correlationIdentityView) {
						if !slices.Equal(v.Errors, tc.wantErrors) {
							t.Fatalf("errors=%q, want %q", v.Errors, tc.wantErrors)
						}
						if len(tc.wantErrors) > 0 {
							if len(v.Rules) > 0 || len(v.Correlations) > 0 {
								t.Fatal("invalid identity returned partial file outputs")
							}
							return
						}
						foundUnrelated := false
						for _, r := range v.Rules {
							foundUnrelated = foundUnrelated || r.ID == "unrelated-id"
						}
						if !foundUnrelated {
							t.Fatal("valid file lost unrelated rule")
						}
						var outer *correlationIdentityView
						for _, c := range v.Correlations {
							if c.ID == "outer-id" {
								outer = c
							}
						}
						if outer == nil {
							t.Fatal("valid file lost outer correlation")
						}
						var ids []string
						for _, r := range outer.Rules {
							if r.Rule != nil {
								ids = append(ids, r.Rule.ID)
							} else if r.Correlation != nil {
								ids = append(ids, r.Correlation.ID)
							}
						}
						if !slices.Equal(ids, tc.wantIDs) {
							t.Fatalf("target IDs=%q, want %q", ids, tc.wantIDs)
						}
						if len(outer.Aliases["peer"]) == 0 {
							t.Fatal("valid event-field aliases lost")
						}
					})
				})
			}
		}
	}
	// Existing alias validation's atomic policy also applies to unrelated rules.
	input := strings.Join([]string{correlationIdentityDetection("a", "a-id", "alpha"), correlationIdentityDetection("unrelated", "unrelated-id", "unrelated"), correlationIdentityOuter("a-id", "missing: SourceIp")}, "---\n")
	t.Run("missing alias atomic control", func(t *testing.T) {
		checkCorrelationIdentityAPIs(t, input, func(t *testing.T, v correlationIdentityView) {
			want := []string{`correlation "outer": alias "peer" maps rule "missing", which the correlation does not reference`}
			if !slices.Equal(v.Errors, want) || len(v.Rules) > 0 || len(v.Correlations) > 0 {
				t.Fatalf("missing alias result=%+v", v)
			}
		})
	})
}

func checkCorrelationIdentityAPIs(t *testing.T, input string, check func(*testing.T, correlationIdentityView)) {
	t.Helper()
	ctx := context.Background()
	for _, api := range []struct {
		name   string
		result any
	}{
		{"ExtractFile", ExtractFile(input)},
		{"ExtractFileContext", ExtractFileContext(ctx, input)},
		{"ExtractFileV2", ExtractFileV2(input)},
		{"ExtractFileV2Context", ExtractFileV2Context(ctx, input)},
	} {
		t.Run(api.name, func(t *testing.T) {
			raw, err := json.Marshal(api.result)
			if err != nil {
				t.Fatal(err)
			}
			var view correlationIdentityView
			if err = json.Unmarshal(raw, &view); err != nil {
				t.Fatal(err)
			}
			check(t, view)
			decoded := reflect.New(reflect.TypeOf(api.result).Elem()).Interface()
			if err = json.Unmarshal(raw, decoded); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(api.result, decoded) {
				t.Fatal("typed JSON roundtrip changed result")
			}
		})
	}
}

func TestCorrelationExplicitNameScopeAndCase(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		wantErrors  []string
	}{
		{name: "transitive names belong to separate correlations", input: strings.Join([]string{
			correlationIdentityDetection("a", "a-id", "same"), correlationIdentityDetection("b", "b-id", "same"),
			strings.ReplaceAll(correlationIdentityTarget("correlation", "ca", "ca-id", "ca"), "rules: [leaf]", "rules: [a-id]"),
			strings.ReplaceAll(correlationIdentityTarget("correlation", "cb", "cb-id", "cb"), "rules: [leaf]", "rules: [b-id]"),
			correlationIdentityOuter("ca-id, cb-id", "ca: SourceIp, cb: DestinationIp"),
		}, "---\n")},
		{name: "explicit names are case sensitive", input: strings.Join([]string{
			correlationIdentityDetection("a", "a-id", "same"), correlationIdentityDetection("b", "b-id", "Same"),
			correlationIdentityOuter("a-id, b-id", "same: SourceIp, Same: DestinationIp"),
		}, "---\n")},
		{name: "unnamed direct targets need no aliases", input: strings.ReplaceAll(strings.Join([]string{
			correlationIdentityDetection("a", "a-id", ""), correlationIdentityDetection("b", "b-id", ""), correlationIdentityOuter("a-id, b-id", ""),
		}, "---\n"), "name: \n", "")},
		{name: "alias spelling remains exact", input: strings.Join([]string{
			correlationIdentityDetection("a", "a-id", "same"), correlationIdentityOuter("a-id", "Same: SourceIp"),
		}, "---\n"), wantErrors: []string{`correlation "outer": alias "peer" maps rule "Same", which the correlation does not reference`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkCorrelationIdentityAPIs(t, tc.input, func(t *testing.T, v correlationIdentityView) {
				if !slices.Equal(v.Errors, tc.wantErrors) {
					t.Fatalf("errors=%q, want %q", v.Errors, tc.wantErrors)
				}
				if len(tc.wantErrors) > 0 {
					if len(v.Rules) > 0 || len(v.Correlations) > 0 {
						t.Fatal("invalid alias returned outputs")
					}
					return
				}
				if len(v.Correlations) != 1 || v.Correlations[0].ID != "outer-id" || len(v.Correlations[0].Rules) != 2 {
					t.Fatalf("valid direct/chained references lost: %+v", v)
				}
			})
		})
	}
}

func TestCorrelationExplicitNameDiagnosticsOrderedOnce(t *testing.T) {
	input := strings.Join([]string{
		correlationIdentityDetection("z1", "z1-id", "zeta"), correlationIdentityDetection("z2", "z2-id", "zeta"),
		correlationIdentityDetection("a1", "a1-id", "alpha"), correlationIdentityDetection("a2", "a2-id", "alpha"),
		correlationIdentityOuter("z1-id, a1-id, z2-id, a2-id, z1-id", "zzz: SourceIp, aaa: SourceIp, zeta: SourceIp"),
	}, "---\n")
	want := []string{
		`correlation "outer": rule name "alpha" identifies more than one referenced rule`,
		`correlation "outer": rule name "zeta" identifies more than one referenced rule`,
		`correlation "outer": alias "peer" maps rule "aaa", which the correlation does not reference`,
		`correlation "outer": alias "peer" maps rule "zzz", which the correlation does not reference`,
	}
	for run := 0; run < 20; run++ {
		checkCorrelationIdentityAPIs(t, input, func(t *testing.T, v correlationIdentityView) {
			if !slices.Equal(v.Errors, want) || len(v.Rules) > 0 || len(v.Correlations) > 0 {
				t.Fatalf("run %d: result=%+v, want errors=%q", run, v, want)
			}
		})
	}
}

func TestCorrelationRepeatedReferencesRetainTargetIdentity(t *testing.T) {
	for _, kind := range []string{"detection", "correlation"} {
		for _, refs := range []string{"a-id, a-id", "a-id, alpha"} {
			docs := []string{correlationIdentityDetection("leaf", "leaf-id", "leaf"), correlationIdentityTarget(kind, "a", "a-id", "alpha"), correlationIdentityOuter(refs, "alpha: SourceIp")}
			input := strings.Join(docs, "---\n")
			for _, result := range []*File{ExtractFile(input), ExtractFileContext(context.Background(), input)} {
				if len(result.Errors) > 0 || len(result.Correlations) != 1 || len(result.Correlations[0].Rules) != 2 {
					t.Fatalf("unexpected result: %+v", result)
				}
				rules := result.Correlations[0].Rules
				if rules[0].Rule != rules[1].Rule || rules[0].Correlation != rules[1].Correlation {
					t.Fatal("repeated occurrences no longer share target identity")
				}
			}
			for _, result := range []*FileV2{ExtractFileV2(input), ExtractFileV2Context(context.Background(), input)} {
				if len(result.Errors) > 0 || len(result.Correlations) != 1 || len(result.Correlations[0].Rules) != 2 {
					t.Fatalf("unexpected V2 result: %+v", result)
				}
				rules := result.Correlations[0].Rules
				if rules[0].Rule != rules[1].Rule || rules[0].Correlation != rules[1].Correlation {
					t.Fatal("repeated V2 occurrences no longer share target identity")
				}
			}
		}
	}
}

func TestCorrelationExplicitNameIndexResourceFailuresAreAtomic(t *testing.T) {
	for _, tc := range []struct {
		name   string
		adjust func(*parseLimits)
		want   string
	}{
		{"index storage", func(l *parseLimits) { l.nodes = 3 }, "nodes"},
		{"index work", func(l *parseLimits) { l.work = 64 }, "work"},
		{"collision diagnostic", func(l *parseLimits) { l.outputBytes = 8 }, "output bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := defaultParseLimits()
			tc.adjust(&limits)
			refs := []string{"a-id", "b-id"}
			if tc.want == "work" {
				refs = make([]string, 256)
				for i := range refs {
					refs[i] = []string{"a-id", "b-id"}[i%2]
				}
			}
			outer := &Correlation{ID: "outer-id", Name: "outer"}
			result := guardedWithLimits(context.Background(), "", limits, func(b *parseBudget) *File {
				a := &ParseResult{ID: "a-id", Name: "same"}
				c := &ParseResult{ID: "b-id", Name: "same"}
				nodes := []*fileNode{
					{rule: a},
					{rule: c},
					{correlation: outer, refs: refs},
				}
				// Recovery must discard representative outputs already prepared by
				// the caller, including a correlation partly linked by the resolver.
				file := &File{Rules: []*ParseResult{a, c}, Correlations: []*Correlation{outer}}
				file.Errors = resolveReferences(nodes, b)
				return file
			}, func(message string) *File { return &File{Errors: []string{message}} })
			if tc.want == "work" && (len(outer.Rules) == 0 || len(outer.Rules) >= len(refs)) {
				t.Fatalf("work budget did not stop during reference/name indexing: linked %d of %d references", len(outer.Rules), len(refs))
			}
			if !strings.Contains(strings.Join(result.Errors, " "), tc.want) || len(result.Rules) > 0 || len(result.Correlations) > 0 {
				t.Fatalf("resource failure returned %+v", result)
			}
		})
	}
}

// This public API control verifies cancellation before parsing; it does not
// claim asynchronous cancellation during the resolver's index loop.
func TestCorrelationExplicitNamePublicPreCancellationIsAtomic(t *testing.T) {
	input := strings.Join([]string{correlationIdentityDetection("a", "a-id", "same"), correlationIdentityDetection("b", "b-id", "same"), correlationIdentityOuter("a-id, b-id", "same: SourceIp")}, "---\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, result := range []any{ExtractFileContext(ctx, input), ExtractFileV2Context(ctx, input)} {
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var view correlationIdentityView
		if err = json.Unmarshal(raw, &view); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(view.Errors, " "), "context canceled") || len(view.Rules) > 0 || len(view.Correlations) > 0 {
			t.Fatalf("cancellation returned %s", raw)
		}
	}
}
