package sigma

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPySigmaBinaryWildcardDifferential(t *testing.T) {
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
		Binary    bool             `json:"binary"`
		Mods      string           `json:"mods"`
		Documents []map[string]any `json:"documents"`
	}
	var cases []fixture
	for _, mods := range []string{"wide", "utf16le", "utf16be", "utf16", "contains|wide", "wide|contains", "contains|utf16", "utf16|contains", "wide|utf16be"} {
		for _, value := range []string{"a*b", "*?A*", `a\*?b`, `a\\*b`} {
			cases = append(cases, fixture{Name: mods + ":" + value, Binary: true, Mods: mods, Documents: []map[string]any{{"title": "binary", "logsource": map[string]any{"category": "test"}, "detection": map[string]any{"sel": map[string]any{"F|" + strings.ReplaceAll(mods, "utf16le", "wide"): value}, "condition": "sel"}}}})
		}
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
		Name   string
		Tokens []BinaryToken
	}
	if err := json.Unmarshal(stdout.Bytes(), &expected); err != nil {
		t.Fatal(err)
	}
	if len(expected) != len(cases) {
		t.Fatal("oracle count mismatch")
	}
	normalize := func(tokens []BinaryToken) []BinaryToken {
		var out []BinaryToken
		for _, token := range tokens {
			if token.Kind == "literal" && len(out) > 0 && out[len(out)-1].Kind == "literal" {
				a, _ := base64.StdEncoding.DecodeString(out[len(out)-1].Base64)
				b, _ := base64.StdEncoding.DecodeString(token.Base64)
				out[len(out)-1].Base64 = base64.StdEncoding.EncodeToString(append(a, b...))
			} else {
				out = append(out, token)
			}
		}
		return out
	}
	for i, fixture := range cases {
		t.Run(fixture.Name, func(t *testing.T) {
			if expected[i].Name != fixture.Name {
				t.Fatal("case mismatch")
			}
			detection := fixture.Documents[0]["detection"].(map[string]any)["sel"].(map[string]any)
			value := detection["F|"+strings.ReplaceAll(fixture.Mods, "utf16le", "wide")].(string)
			parsed := ExtractConditions(modifierRule("  sel: {F|"+fixture.Mods+": '"+value+"'}\n", "sel"))
			if len(parsed.Errors) != 0 || len(parsed.Conditions) != 1 {
				t.Fatalf("%+v", parsed)
			}
			operand := parsed.Conditions[0].BinaryValue
			if operand == nil {
				t.Fatal("missing binary operand")
			}
			tokens := operand.Tokens
			if len(tokens) == 0 {
				t.Fatal("missing wildcard tokens")
			}
			if !reflect.DeepEqual(normalize(tokens), normalize(expected[i].Tokens)) {
				t.Fatalf("Go %+v pySigma %+v", tokens, expected[i].Tokens)
			}
		})
	}
}
