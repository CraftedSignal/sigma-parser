package sigma

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// Expected acceptance and diagnostic classes are authored in the fixture, not
// recorded from Go or pySigma. Deliberate extensions have separate verdicts.
func TestPySigmaModifierResultTypeDifferential(t *testing.T) {
	python, pset := os.LookupEnv("SIGMA_PYSIGMA_PYTHON")
	reference, rset := os.LookupEnv("SIGMA_PYSIGMA_PATH")
	if !pset && !rset {
		t.Skip("set SIGMA_PYSIGMA_PYTHON and SIGMA_PYSIGMA_PATH for the pinned local oracle")
	}
	if strings.TrimSpace(python) == "" || strings.TrimSpace(reference) == "" {
		t.Fatal("explicit differential opt-in requires both oracle variables")
	}
	type fixtureCase struct {
		Name            string           `json:"name"`
		Mode            bool             `json:"modifier_result_types"`
		ReferenceAccept bool             `json:"reference_accept"`
		GoAccept        bool             `json:"go_accept"`
		Extension       string           `json:"extension"`
		Diagnostics     []string         `json:"diagnostics"`
		Documents       []map[string]any `json:"documents"`
	}
	var fixture struct {
		Revision string        `json:"reference_revision"`
		Version  string        `json:"reference_version"`
		Contract string        `json:"contract"`
		Cases    []fixtureCase `json:"cases"`
	}
	data, err := os.ReadFile("testdata/differential/modifier_result_types.json")
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Revision != "2b8f7ede906e3037c98c8b2e4b850c5a98d900a3" || fixture.Version != "2.1.1" || len(fixture.Cases) != 135 {
		t.Fatal("unexpected reference pin or stale bounded matrix")
	}
	names := map[string]bool{}
	for _, tc := range fixture.Cases {
		if tc.Name == "" || names[tc.Name] || !tc.Mode || len(tc.Documents) != 1 || tc.Diagnostics == nil {
			t.Fatalf("invalid fixture %q", tc.Name)
		}
		names[tc.Name] = true
		if tc.GoAccept != tc.ReferenceAccept && tc.Extension == "" {
			t.Fatalf("unlabeled extension %q", tc.Name)
		}
		if tc.ReferenceAccept != (len(tc.Diagnostics) == 0) {
			t.Fatalf("verdict/diagnostic contradiction %q", tc.Name)
		}
	}
	input, err := json.Marshal(fixture.Cases)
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
		t.Fatalf("modifier result-type oracle: %v\n%s", err, stderr.String())
	}
	var actual []struct {
		Name        string   `json:"name"`
		Accepted    bool     `json:"accepted"`
		Diagnostics []string `json:"diagnostics"`
	}
	decoder = json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&actual); err != nil {
		t.Fatal(err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		t.Fatalf("oracle trailing data: %v", err)
	}
	if len(actual) != len(fixture.Cases) {
		t.Fatalf("oracle returned %d cases, want %d", len(actual), len(fixture.Cases))
	}
	for i, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got := actual[i]
			if got.Name != tc.Name || got.Accepted != tc.ReferenceAccept || !reflect.DeepEqual(got.Diagnostics, tc.Diagnostics) {
				t.Fatalf("reference got %+v; authored accepted=%t diagnostics=%v", got, tc.ReferenceAccept, tc.Diagnostics)
			}
			doc, err := yaml.Marshal(tc.Documents[0])
			if err != nil {
				t.Fatal(err)
			}
			parsed := ExtractConditions(string(doc))
			accepted := len(parsed.Errors) == 0 && parsed.Expression != nil && !parsed.ExpressionIncomplete
			if accepted != tc.GoAccept {
				t.Fatalf("Go accepted=%t want=%t errors=%v extension=%q", accepted, tc.GoAccept, parsed.Errors, tc.Extension)
			}
			if !tc.GoAccept && (len(parsed.Errors) == 0 || parsed.Expression != nil || !parsed.ExpressionIncomplete) {
				t.Fatalf("rejected chain published authoritative expression: %+v", parsed)
			}
		})
	}
	t.Logf("checked %d authored rule controls against pySigma %s at %s", len(fixture.Cases), fixture.Version, fixture.Revision)
}
