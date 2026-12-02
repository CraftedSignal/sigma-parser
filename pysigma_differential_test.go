package sigma

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type pysigmaCase struct {
	Name           string           `json:"name"`
	Documents      []map[string]any `json:"documents"`
	CollectFilters bool             `json:"collect_filters,omitempty"`
}
type pysigmaOutput struct {
	Name          string              `json:"name"`
	Rules         []string            `json:"rules"`
	Correlations  []string            `json:"correlations"`
	Detections    []string            `json:"detections"`
	FilterSources []map[string]string `json:"filter_sources,omitempty"`
}

// Normal tests never start Python or access the network. Explicit opt-in must
// use the pinned, clean reference and dependencies described in testdata/differential.
func TestPySigmaCorrelationGenerateDifferential(t *testing.T) {
	python, pythonSet := os.LookupEnv("SIGMA_PYSIGMA_PYTHON")
	reference, referenceSet := os.LookupEnv("SIGMA_PYSIGMA_PATH")
	if !pythonSet && !referenceSet {
		t.Skip("set SIGMA_PYSIGMA_PYTHON and SIGMA_PYSIGMA_PATH for the pinned local oracle")
	}
	if strings.TrimSpace(python) == "" || strings.TrimSpace(reference) == "" {
		t.Fatal("explicit differential opt-in requires both SIGMA_PYSIGMA_PYTHON and SIGMA_PYSIGMA_PATH")
	}
	cases := pysigmaGenerateCases()
	input, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	if len(input) > 1<<20 || len(cases) > 512 {
		t.Fatal("differential case matrix exceeds local oracle bounds")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "testdata/differential/pysigma_reference.py", reference)
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = bytes.NewReader(input)
	stdout, stderr := &pysigmaLimitedOutput{}, &pysigmaLimitedOutput{}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("pinned local pySigma oracle: %v (context: %v)\n%s", err, ctx.Err(), stderr.String())
	}
	var expected []pysigmaOutput
	decoder := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&expected); err != nil {
		t.Fatalf("oracle response: %v", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		t.Fatalf("oracle response has trailing data: %v", err)
	}
	if len(expected) != len(cases) {
		t.Fatalf("oracle returned %d cases, expected %d", len(expected), len(cases))
	}
	for i, fixture := range cases {
		if expected[i].Name != fixture.Name {
			t.Fatalf("oracle case identity %q, expected %q", expected[i].Name, fixture.Name)
		}
		t.Run(fixture.Name, func(t *testing.T) {
			var documents []string
			for _, document := range fixture.Documents {
				encoded, err := yaml.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				documents = append(documents, string(encoded))
			}
			parsed := ExtractFile(strings.Join(documents, "---\n"))
			var filterSources []map[string]string
			if fixture.CollectFilters {
				v2 := ExtractFileV2(strings.Join(documents, "---\n"))
				if len(v2.Correlations) != 0 {
					t.Fatal("filter fixture unexpectedly has correlations")
				}
				parsed = &File{Rules: v2.Rules, Errors: v2.Errors}
				for _, filter := range v2.Filters {
					filterSources = append(filterSources, filter.LogSource)
				}
			}
			if len(parsed.Errors) != 0 {
				t.Fatalf("Go parser errors: %v", parsed.Errors)
			}
			got := pysigmaOutput{Name: fixture.Name, Rules: []string{}, Correlations: []string{}, Detections: []string{}, FilterSources: filterSources}
			for _, rule := range parsed.Rules {
				got.Rules = append(got.Rules, rule.Name)
			}
			for _, rule := range parsed.Correlations {
				got.Correlations = append(got.Correlations, rule.Name)
			}
			for _, rule := range parsed.DetectionRules() {
				got.Detections = append(got.Detections, rule.Name)
			}
			slices.Sort(got.Rules)
			slices.Sort(got.Correlations)
			slices.Sort(got.Detections)
			if !reflect.DeepEqual(got, expected[i]) {
				t.Fatalf("generation differs from pinned pySigma:\nGo: %+v\npySigma: %+v", got, expected[i])
			}
		})
	}
	t.Logf("compared %d generation cases with pinned pySigma", len(cases))
}

// Limit both output streams so a broken optional oracle cannot grow test memory.
type pysigmaLimitedOutput struct{ buffer bytes.Buffer }

func (out *pysigmaLimitedOutput) Len() int       { return out.buffer.Len() }
func (out *pysigmaLimitedOutput) Bytes() []byte  { return out.buffer.Bytes() }
func (out *pysigmaLimitedOutput) String() string { return out.buffer.String() }

func (out *pysigmaLimitedOutput) Write(data []byte) (int, error) {
	if len(data) > (1<<20)-out.Len() {
		return 0, fmt.Errorf("oracle output exceeds 1 MiB")
	}
	return out.buffer.Write(data)
}

func pysigmaGenerateCases() []pysigmaCase {
	detection := map[string]any{"title": "Event", "name": "event_rule", "id": "122929f4-2d8d-401d-bdc9-89a02e602f62", "logsource": map[string]any{"category": "process_creation"}, "detection": map[string]any{"selection": map[string]any{"EventID": 1}, "condition": "selection"}}
	correlation := func(name, reference string, generate any) map[string]any {
		body := map[string]any{"type": "temporal", "rules": []string{reference}, "group-by": []string{"Host"}, "timespan": "1h"}
		if generate != nil {
			body["generate"] = generate
		}
		return map[string]any{"title": name, "name": name, "correlation": body}
	}
	flags := []struct {
		name  string
		value any
	}{{"default", nil}, {"false", false}, {"true", true}}
	var cases []pysigmaCase
	addPermutations := func(name string, documents []map[string]any) {
		var walk func([]int)
		walk = func(order []int) {
			if len(order) == len(documents) {
				fixture := pysigmaCase{Name: fmt.Sprintf("%s/order-%v", name, order)}
				for _, i := range order {
					fixture.Documents = append(fixture.Documents, documents[i])
				}
				cases = append(cases, fixture)
				return
			}
			for i := range documents {
				if !slices.Contains(order, i) {
					walk(append(order, i))
				}
			}
		}
		walk(nil)
	}
	for _, a := range flags {
		addPermutations("direct/"+a.name, []map[string]any{detection, correlation("parent", "event_rule", a.value)})
		for _, b := range flags {
			addPermutations("chain/"+a.name+"/"+b.name, []map[string]any{detection, correlation("child", "event_rule", b.value), correlation("parent", "child", a.value)})
			addPermutations("shared-detection/"+a.name+"/"+b.name, []map[string]any{detection, correlation("parent_a", "122929f4-2d8d-401d-bdc9-89a02e602f62", a.value), correlation("parent_b", "event_rule", b.value)})
			addPermutations("shared-correlation/"+a.name+"/"+b.name, []map[string]any{detection, correlation("child", "event_rule", false), correlation("parent_a", "child", a.value), correlation("parent_b", "child", b.value)})
		}
	}
	// An inherited detection ID must not become the correlation's own ID.
	// Dedicated meta documents also leave the repeat predecessor untouched.
	global := map[string]any{"action": "global", "id": "122929f4-2d8d-401d-bdc9-89a02e602f62", "logsource": map[string]any{"product": "windows"}, "detection": map[string]any{"sel": map[string]any{"A": "alpha"}, "condition": "sel"}}
	event := map[string]any{"title": "Event", "name": "event_rule"}
	cases = append(cases, pysigmaCase{Name: "collection/meta identity", Documents: []map[string]any{global, event, correlation("parent", "122929f4-2d8d-401d-bdc9-89a02e602f62", false)}})
	cases = append(cases, pysigmaCase{Name: "collection/correlation repeat predecessor", Documents: []map[string]any{global, event, correlation("parent", "event_rule", true), {"action": "repeat", "name": "repeated", "title": "Repeated"}}})
	filter := map[string]any{"title": "Filter", "logsource": map[string]any{"category": "test"}, "filter": map[string]any{"rules": "any", "sel": map[string]any{"F": "filter"}, "condition": "sel"}}
	cases = append(cases, pysigmaCase{Name: "collection/filter scope", CollectFilters: true, Documents: []map[string]any{global, event, filter}})
	cases = append(cases, pysigmaCase{Name: "collection/filter repeat predecessor", CollectFilters: true, Documents: []map[string]any{global, event, filter, {"action": "repeat", "name": "repeated", "title": "Repeated"}}})
	return cases
}

func TestPySigmaOracleOutputLimit(t *testing.T) {
	output := &pysigmaLimitedOutput{}
	// Hide strings.Reader.WriteTo so io.Copy exercises the destination's method
	// set, including any accidentally promoted bytes.Buffer.ReadFrom method.
	reader := struct{ io.Reader }{strings.NewReader(strings.Repeat("x", (1<<20)+1))}
	if _, err := io.Copy(output, reader); err == nil {
		t.Fatal("oracle output limit bypassed by io.Copy")
	}
	if output.Len() > 1<<20 {
		t.Fatalf("retained %d oracle bytes", output.Len())
	}
}
