package sigma

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCompatibilityInventoryFaults(t *testing.T) {
	m, err := readCorpusManifest()
	if err != nil {
		t.Fatal(err)
	}
	cases, err := loadCorpus(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateCorpus(m, cases); err != nil {
		t.Fatal(err)
	}
	if err := validateCorpus(m, cases[:len(cases)-1]); err == nil {
		t.Fatal("missing case accepted")
	}
	changed := append([]corpusCase(nil), cases...)
	changed[0].query += " "
	if err := validateCorpus(m, changed); err == nil {
		t.Fatal("changed input accepted")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "missing.yaml")
	if _, err := readCorpusFile(p); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestCompatibilityRejectionDoesNotStopInventory(t *testing.T) {
	cases := []corpusCase{{path: "bad.yml", query: "detection: ["}, {path: "good.yml", query: "detection:\n  selection:\n    Field: value\n  condition: selection\n"}}
	rows := corpusResults(cases, "0123456789012345678901234567890123456789")
	if len(rows) != 4 || len(rows[0].Errors) == 0 || rows[2].CaseID != "good.yml:0" || len(rows[2].Errors) != 0 {
		t.Fatalf("rejection interrupted processing: %+v", rows)
	}
}

type corpusManifest struct {
	SchemaVersion int               `json:"schema_version"`
	Language      string            `json:"language"`
	SourceFiles   map[string]string `json:"source_files"`
	Cases         []corpusEntry     `json:"cases"`
}
type corpusEntry struct {
	CaseID         string   `json:"case_id"`
	InputSHA       string   `json:"input_sha256"`
	Classification string   `json:"classification"`
	Provenance     string   `json:"provenance"`
	APIs           []string `json:"apis"`
}
type corpusCase struct{ path, query string }
type compatibilityRow struct {
	CaseID               string   `json:"case_id"`
	API                  string   `json:"api"`
	InputSHA             string   `json:"input_sha256"`
	Revision             string   `json:"parser_revision"`
	Errors               []string `json:"errors"`
	ExpressionIncomplete bool     `json:"expression_incomplete"`
	ExpressionPresent    bool     `json:"expression_present"`
	ConditionCount       int      `json:"condition_count"`
	InternalFailure      bool     `json:"internal_failure"`
	Consumption          string   `json:"consumption"`
	Correctness          string   `json:"correctness"`
	ExpectationID        *string  `json:"expectation_id"`
	EvidenceRefs         []string `json:"evidence_refs"`
	RawResult            any      `json:"raw_result"`
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func readCorpusManifest() (m corpusManifest, err error) {
	b, err := os.ReadFile(".github/real-query-corpus.json")
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(b, &m)
	return
}
func loadCorpus(m corpusManifest) ([]corpusCase, error) {
	out, err := exec.Command("git", "ls-files", "-s", "-z", "--", "testdata/corpus").Output()
	if err != nil {
		return nil, err
	}
	var cases []corpusCase
	for _, rec := range strings.Split(string(out), "\x00") {
		if rec == "" {
			continue
		}
		parts := strings.SplitN(rec, "\t", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid git inventory")
		}
		p := parts[1]
		if !strings.HasSuffix(strings.ToLower(p), ".yml") && !strings.HasSuffix(strings.ToLower(p), ".yaml") {
			continue
		}
		if !strings.HasPrefix(parts[0], "100644 ") && !strings.HasPrefix(parts[0], "100755 ") {
			return nil, fmt.Errorf("nonregular corpus path %s", p)
		}
		b, err := readCorpusFile(p)
		if err != nil {
			return nil, err
		}
		cases = append(cases, corpusCase{p, string(b)})
	}
	return cases, nil
}
func readCorpusFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(string(b), "version https://git-lfs.github.com/spec/v1\n") {
		return nil, fmt.Errorf("LFS pointer: %s", path)
	}
	return b, nil
}
func validateCorpus(m corpusManifest, cases []corpusCase) error {
	if m.SchemaVersion != 1 || m.Language != "sigma" || len(m.Cases) != len(cases) || len(m.SourceFiles) != len(cases) {
		return fmt.Errorf("corpus inventory mismatch")
	}
	for i, c := range cases {
		e := m.Cases[i]
		h := digest([]byte(c.query))
		if m.SourceFiles[c.path] != h || e.CaseID != c.path+":0" || e.InputSHA != h || e.Classification != "query" || e.Provenance != "unresolved" || !reflect.DeepEqual(e.APIs, []string{"ExtractConditions", "AnalyzeQuery"}) {
			return fmt.Errorf("corpus mismatch: %s", c.path)
		}
	}
	return nil
}
func corpusResults(cases []corpusCase, rev string) []compatibilityRow {
	rows := make([]compatibilityRow, 0, len(cases)*2)
	for _, c := range cases {
		for _, api := range []string{"ExtractConditions", "AnalyzeQuery"} {
			rows = append(rows, runCorpusCase(c, api, rev))
		}
	}
	return rows
}
func runCorpusCase(c corpusCase, api, rev string) (row compatibilityRow) {
	row = compatibilityRow{CaseID: c.path + ":0", API: api, InputSHA: digest([]byte(c.query)), Revision: rev, Errors: []string{}, Consumption: "unverified", Correctness: "unverified", EvidenceRefs: []string{"sigma_rule.go:parseSigmaRules", "aggregation.go:parseNear"}, RawResult: map[string]any{"error": "no result"}}
	defer func() {
		if r := recover(); r != nil {
			row.InternalFailure = true
			row.Errors = append(row.Errors, fmt.Sprint(r))
			row.RawResult = map[string]any{"panic": fmt.Sprint(r)}
		}
	}()
	if api == "ExtractConditions" {
		r := ExtractConditions(c.query)
		if r == nil {
			row.InternalFailure = true
			return
		}
		row.RawResult = r
		row.Errors = append(row.Errors, r.Errors...)
		row.ExpressionIncomplete = r.ExpressionIncomplete
		row.ExpressionPresent = r.Expression != nil
		row.ConditionCount = len(r.Conditions)
	} else {
		r := AnalyzeQuery(c.query)
		if r == nil {
			row.InternalFailure = true
			return
		}
		row.RawResult = r
		row.Errors = append(row.Errors, r.Errors...)
		row.ExpressionIncomplete = r.ExpressionIncomplete
		row.ExpressionPresent = r.Expression != nil
		row.ConditionCount = len(r.Conditions)
	}
	for _, e := range row.Errors {
		if strings.HasPrefix(e, "panic during parsing: ") {
			row.InternalFailure = true
		}
	}
	return
}
func TestCompatibilityReport(t *testing.T) {
	m, err := readCorpusManifest()
	if err != nil {
		t.Fatal(err)
	}
	cases, err := loadCorpus(m)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateCorpus(m, cases); err != nil {
		t.Fatal(err)
	}
	path := os.Getenv("SIGMA_COMPATIBILITY_RESULTS")
	if path == "" {
		return
	}
	rev, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for _, row := range corpusResults(cases, strings.TrimSpace(string(rev))) {
		if err = enc.Encode(row); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}
