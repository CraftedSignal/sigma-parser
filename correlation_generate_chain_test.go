package sigma

import (
	"context"
	"fmt"
	"slices"
	"testing"
)

// Generate applies to every directly referenced rule, including correlation
// rules in a chain (Sigma correlation spec, Generate; pySigma correlations.py
// SigmaCorrelationRule.resolve_rule_references).
func TestCorrelationGeneratePreservesChainedStandaloneQueries(t *testing.T) {
	const detection = "title: Event\nname: event_rule\ndetection:\n  selection: {EventID: 1}\n  condition: selection\n"
	for _, outerGenerate := range []bool{false, true} {
		for _, childGenerate := range []bool{false, true} {
			child := fmt.Sprintf("title: Count\nname: child\ncorrelation:\n  type: event_count\n  rules: [event_rule]\n  group-by: [Host]\n  timespan: 1h\n  condition: {gte: 2}\n  generate: %t\n", childGenerate)
			outer := fmt.Sprintf("title: Outer\nname: outer\ncorrelation:\n  type: temporal\n  rules: [child]\n  group-by: [Host]\n  timespan: 1h\n  generate: %t\n", outerGenerate)
			for _, documents := range [][]string{{detection, child, outer}, {outer, detection, child}, {child, outer, detection}} {
				input := documents[0] + "---\n" + documents[1] + "---\n" + documents[2]
				for api, file := range map[string]*File{"file": ExtractFile(input), "context": ExtractFileContext(context.Background(), input)} {
					if len(file.Errors) != 0 {
						t.Fatalf("%s: %v", api, file.Errors)
					}
					var names []string
					for _, c := range file.Correlations {
						names = append(names, c.Name)
					}
					slices.Sort(names)
					want := []string{"outer"}
					if outerGenerate {
						want = []string{"child", "outer"}
					}
					if !slices.Equal(names, want) {
						t.Errorf("%s outer=%t child=%t correlations=%v want %v", api, outerGenerate, childGenerate, names, want)
					}
					wantRules := 0
					if childGenerate {
						wantRules = 1
					}
					if len(file.Rules) != wantRules || len(file.DetectionRules()) != 1 {
						t.Errorf("%s generated detection rules=%d want %d", api, len(file.Rules), wantRules)
					}
					var outerNode *Correlation
					for _, c := range file.Correlations {
						if c.Name == "outer" {
							outerNode = c
						}
					}
					if outerNode == nil || len(outerNode.Rules) != 1 || outerNode.Rules[0].Correlation == nil {
						t.Fatalf("missing chained reference: %+v", file)
					}
					if outerGenerate {
						var childNode *Correlation
						for _, c := range file.Correlations {
							if c.Name == "child" {
								childNode = c
							}
						}
						if childNode != outerNode.Rules[0].Correlation {
							t.Fatal("generated child lost reference identity")
						}
					}
				}
			}
		}
	}
}

// pySigma 2b8f7ede906e3037c98c8b2e4b850c5a98d900a3 was independently run
// across all permutations of these documents: a target is emitted only when
// every parent has generate:true. A false parent monotonically disables output.
func TestCorrelationGenerateSharedTargetsMatchPySigma(t *testing.T) {
	detection := "title: Event\nname: event_rule\nid: 122929f4-2d8d-401d-bdc9-89a02e602f62\ndetection:\n  selection: {EventID: 1}\n  condition: selection\n"
	correlation := func(name, ref string, generate bool) string {
		return fmt.Sprintf("title: %s\nname: %s\ncorrelation:\n  type: temporal\n  rules: [%s]\n  group-by: [Host]\n  timespan: 1h\n  generate: %t\n", name, name, ref, generate)
	}
	for _, nested := range []bool{false, true} {
		for _, a := range []bool{false, true} {
			for _, b := range []bool{false, true} {
				targetName := "event_rule"
				documents := []string{detection}
				names := []string{"event_rule"}
				if nested {
					targetName = "child"
					documents = append(documents, correlation("child", "event_rule", false))
					names = append(names, "child")
				}
				// Detection references also resolve by ID without changing output policy.
				ref := targetName
				if !nested {
					ref = "122929f4-2d8d-401d-bdc9-89a02e602f62"
				}
				documents = append(documents, correlation("parent_a", ref, a), correlation("parent_b", targetName, b))
				names = append(names, "parent_a", "parent_b")
				var permute func([]int)
				permute = func(order []int) {
					if len(order) < len(documents) {
						for index := range documents {
							if !slices.Contains(order, index) {
								permute(append(order, index))
							}
						}
						return
					}
					var source string
					var wantCorrelations []string
					for _, index := range order {
						if source != "" {
							source += "---\n"
						}
						source += documents[index]
						name := names[index]
						if name == "parent_a" || name == "parent_b" || nested && name == "child" && a && b {
							wantCorrelations = append(wantCorrelations, name)
						}
					}
					for api, file := range map[string]*File{"file": ExtractFile(source), "context": ExtractFileContext(context.Background(), source)} {
						var got []string
						for _, c := range file.Correlations {
							got = append(got, c.Name)
						}
						wantRules := 0
						if !nested && a && b {
							wantRules = 1
						}
						if len(file.Errors) != 0 || !slices.Equal(got, wantCorrelations) || len(file.Rules) != wantRules || len(file.DetectionRules()) != 1 {
							t.Fatalf("%s nested=%t flags=%t/%t order=%v: correlations=%v want=%v rules=%d want=%d errors=%v", api, nested, a, b, order, got, wantCorrelations, len(file.Rules), wantRules, file.Errors)
						}
					}
				}
				permute(nil)
			}
		}
	}
}
