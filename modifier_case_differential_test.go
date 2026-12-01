package sigma

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestPySigmaModifierCaseDifferential(t *testing.T) {
	python, ps := os.LookupEnv("SIGMA_PYSIGMA_PYTHON")
	reference, rs := os.LookupEnv("SIGMA_PYSIGMA_PATH")
	if !ps && !rs {
		t.Skip("set pinned pySigma oracle environment")
	}
	if strings.TrimSpace(python) == "" || strings.TrimSpace(reference) == "" {
		t.Fatal("both oracle variables required")
	}
	type fixture struct {
		Name      string           `json:"name"`
		CaseOrder bool             `json:"case_order"`
		Mods      string           `json:"mods"`
		Value     string           `json:"value"`
		Documents []map[string]any `json:"documents"`
	}
	var cases []fixture
	add := func(mods, value string) {
		cases = append(cases, fixture{Name: mods, CaseOrder: true, Mods: mods, Value: value, Documents: []map[string]any{{"title": "case order", "logsource": map[string]any{"category": "test"}, "detection": map[string]any{"sel": map[string]any{"F|" + mods: value}, "condition": "sel"}}}})
	}
	for _, transform := range []string{"base64", "base64offset", "wide", "utf16be", "utf16", "windash", "contains", "startswith", "endswith", "expand", "fieldref"} {
		chains := []string{"cased|" + transform, transform + "|cased"}
		// fieldref|cased is a supported Go extension, rejected by pySigma.
		if transform == "fieldref" {
			chains = chains[:1]
		}
		value := "abc"
		if transform == "windash" {
			value = "-abc"
		}
		if transform == "expand" {
			value = "%name%"
		}
		for _, mods := range chains {
			add(mods, value)
		}
	}
	for _, chain := range []string{"cased|wide|base64", "wide|cased|base64", "cased|base64|cased", "cased|wide|base64|cased", "cased|base64offset|contains", "base64offset|cased|contains", "cased|contains|wide", "contains|cased|wide", "wide|cased|contains", "cased|windash|base64", "windash|base64|cased"} {
		add(chain, "abc")
	}
	input, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "testdata/differential/pysigma_reference.py", reference)
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = bytes.NewReader(input)
	stdout, stderr := &pysigmaLimitedOutput{}, &pysigmaLimitedOutput{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("oracle: %v %s", err, stderr.String())
	}
	var expected []struct {
		Name  string
		Cased []bool
	}
	if err := json.Unmarshal(stdout.Bytes(), &expected); err != nil {
		t.Fatal(err)
	}
	if len(expected) != len(cases) {
		t.Fatal("oracle count mismatch")
	}
	for i, fixture := range cases {
		t.Run(fixture.Name, func(t *testing.T) {
			if expected[i].Name != fixture.Name {
				t.Fatal("case mismatch")
			}
			parsed := ExtractConditions(modifierRule("  sel: {F|"+fixture.Mods+": '"+fixture.Value+"'}\n", "sel"))
			if len(parsed.Errors) != 0 || len(parsed.Conditions) == 0 {
				t.Fatalf("%+v", parsed)
			}
			var leaves []Condition
			for _, leaf := range expressionLeaves(parsed.Expression) {
				for range conditionValues(leaf) {
					leaves = append(leaves, leaf)
				}
			}
			if len(leaves) != len(expected[i].Cased) {
				t.Fatalf("Go %d leaves; pySigma %d", len(leaves), len(expected[i].Cased))
			}
			for j, leaf := range leaves {
				if leaf.CaseSensitive != expected[i].Cased[j] {
					t.Fatalf("Go case-sensitive %t; pySigma %t", leaf.CaseSensitive, expected[i].Cased[j])
				}
			}
		})
	}
}
