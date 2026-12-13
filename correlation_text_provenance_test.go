package sigma

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestCorrelationRequiredTextBinaryRegression(t *testing.T) {
	base := correlationIdentityDetection("event", "event-id", "event") + "---\ntitle: count\nname: count\ncorrelation: {type: event_count, rules: [event], timespan: 1h, condition: {gte: 1}}\n"
	binary := func(s string) string { return "!!binary " + base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, tc := range []struct{ name, old, replacement string }{
		{"type value", "type: event_count", "type: " + binary("event_count")},
		{"timespan value", "timespan: 1h", "timespan: " + binary("1h")},
		{"type key", "type: event_count", binary("type") + ": event_count"},
		{"timespan key", "timespan: 1h", binary("timespan") + ": 1h"},
		{"rules key", "rules: [event]", binary("rules") + ": [event]"},
		{"root key", "correlation: {", binary("correlation") + ": {"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.Replace(base, tc.old, tc.replacement, 1)
			checkCorrelationIdentityAPIs(t, input, func(t *testing.T, v correlationIdentityView) {
				if len(v.Errors) == 0 || len(v.Rules) != 0 || len(v.Correlations) != 0 {
					t.Fatalf("accepted malformed correlation: %+v", v)
				}
			})
		})
	}
}

func TestCorrelationTextValueMatrix(t *testing.T) {
	base := correlationIdentityDetection("event", "event-id", "event") + "---\ntitle: count\nname: count\ncorrelation: {type: event_count, rules: [event], timespan: 1h, condition: {gte: 1}}\n"
	for _, field := range []struct{ key, valid string }{{"type", "event_count"}, {"timespan", "1h"}} {
		for _, tc := range []struct {
			name, value string
			valid       bool
		}{
			{"plain", field.valid, true}, {"quoted", "\"" + field.valid + "\"", true}, {"explicit", "!!str " + field.valid, true}, {"expanded", "!<tag:yaml.org,2002:str> " + field.valid, true},
			{"empty", "''", false}, {"null", "null", false}, {"bool", "true", false}, {"integer", "12", false}, {"float", "1.5", false}, {"timestamp", "2024-01-02", false}, {"binary", "!!binary " + base64.StdEncoding.EncodeToString([]byte(field.valid)), false}, {"custom", "!custom " + field.valid, false}, {"sequence", "[x]", false}, {"mapping", "{x: y}", false}, {"tagged container", "!!str [x]", false},
		} {
			t.Run(field.key+"/"+tc.name, func(t *testing.T) {
				source := strings.Replace(base, field.key+": "+field.valid, field.key+": "+tc.value, 1)
				checkCorrelationIdentityAPIs(t, source, func(t *testing.T, v correlationIdentityView) {
					if tc.valid {
						if len(v.Errors) != 0 || len(v.Correlations) != 1 || len(v.Correlations[0].Rules) != 1 || v.Correlations[0].Rules[0].Rule.ID != "event-id" {
							t.Fatalf("valid: %+v", v)
						}
						return
					}
					if len(v.Errors) == 0 || len(v.Rules) != 0 || len(v.Correlations) != 0 || !strings.Contains(strings.Join(v.Errors, " "), field.key) {
						t.Fatalf("invalid: %+v", v)
					}
				})
			})
		}
		t.Run(field.key+"/missing", func(t *testing.T) {
			source := strings.Replace(base, field.key+": "+field.valid+", ", "", 1)
			checkCorrelationIdentityAPIs(t, source, func(t *testing.T, v correlationIdentityView) {
				if len(v.Errors) == 0 || len(v.Correlations) != 0 || len(v.Rules) != 0 {
					t.Fatalf("missing accepted: %+v", v)
				}
			})
		})
	}
}

func TestCorrelationRecognizedKeyMatrix(t *testing.T) {
	base := correlationIdentityDetection("event", "event-id", "event") + "---\ntitle: count\nname: count\ngenerate: false\ncorrelation: {type: event_count, rules: [event], timespan: 1h, group-by: [Host], generate: false, condition: {gte: 1}}\n"
	for _, tc := range []struct{ name, old string }{
		{"root correlation", "correlation: {"}, {"root generate", "generate: false\n"},
		{"section type", "type: event_count"}, {"section timespan", "timespan: 1h"}, {"section rules", "rules: [event]"}, {"section group-by", "group-by: [Host]"}, {"section generate", "generate: false,"}, {"section condition", "condition: {gte: 1}"},
		{"section field", "type: event_count"}, {"section aliases", "group-by: [Host]"}, {"condition field", "type: event_count"}, {"condition percentile", "type: event_count"},
		{"condition gt", "gte: 1"}, {"condition gte", "gte: 1"}, {"condition lt", "gte: 1"}, {"condition lte", "gte: 1"}, {"condition eq", "gte: 1"}, {"condition neq", "gte: 1"},
	} {
		source := base
		switch tc.name {
		case "section field":
			source = strings.Replace(source, "type: event_count", "type: value_count, field: User", 1)
			tc.old = "field: User"
		case "section aliases":
			source = strings.Replace(source, "group-by: [Host]", "group-by: [Host], aliases: {}", 1)
			tc.old = "aliases: {}"
		case "condition field":
			source = strings.Replace(source, "type: event_count", "type: value_count", 1)
			source = strings.Replace(source, "gte: 1", "field: User, gte: 1", 1)
			tc.old = "field: User"
		case "condition percentile":
			source = strings.Replace(source, "type: event_count", "type: value_percentile", 1)
			source = strings.Replace(source, "gte: 1", "field: User, percentile: 95, gte: 1", 1)
			tc.old = "percentile: 95"
		default:
			if strings.HasPrefix(tc.name, "condition ") {
				op := strings.TrimPrefix(tc.name, "condition ")
				source = strings.Replace(source, "gte: 1", op+": 1", 1)
				tc.old = op + ": 1"
			}
		}
		key := strings.SplitN(tc.old, ":", 2)[0]
		for _, form := range []struct {
			name, prefix string
			valid        bool
		}{{"plain", "", true}, {"explicit", "!!str ", true}, {"binary", "!!binary ", false}, {"custom", "!custom ", false}} {
			t.Run(tc.name+"/"+form.name, func(t *testing.T) {
				value := key
				if form.name == "binary" {
					value = base64.StdEncoding.EncodeToString([]byte(key))
				}
				input := strings.Replace(source, tc.old, form.prefix+value+strings.TrimPrefix(tc.old, key), 1)
				// Legacy APIs intentionally reject percentile even for valid syntax.
				if tc.name == "condition percentile" {
					f := ExtractFileV2(input)
					if form.valid && len(f.Errors) != 0 {
						t.Fatalf("valid: %+v", f)
					}
					if !form.valid && (len(f.Errors) == 0 || len(f.Correlations) != 0 || len(f.Rules) != 0) {
						t.Fatalf("invalid: %+v", f)
					}
					return
				}
				checkCorrelationIdentityAPIs(t, input, func(t *testing.T, v correlationIdentityView) {
					if form.valid && len(v.Errors) != 0 {
						t.Fatalf("valid: %+v", v)
					}
					if !form.valid && (len(v.Errors) == 0 || len(v.Correlations) != 0 || len(v.Rules) != 0 || !strings.Contains(strings.Join(v.Errors, " "), key)) {
						t.Fatalf("invalid: %+v", v)
					}
				})
			})
		}
	}
}

func TestCorrelationTextMergeWinners(t *testing.T) {
	for _, field := range []struct{ key, good string }{{"type", "event_count"}, {"timespan", "1h"}} {
		binary := "!!binary " + base64.StdEncoding.EncodeToString([]byte(field.good))
		for _, tc := range []struct {
			name, defaults, entries string
			valid                   bool
		}{
			{"inherited bad", "bad: &bad {" + field.key + ": " + binary + "}", "<<: *bad", false},
			{"good after merge", "bad: &bad {" + field.key + ": " + binary + "}", "<<: *bad, " + field.key + ": " + field.good, true},
			{"good before merge", "bad: &bad {" + field.key + ": " + binary + "}", field.key + ": " + field.good + ", <<: *bad", true},
			{"bad after merge", "good: &good {" + field.key + ": " + field.good + "}", "<<: *good, " + field.key + ": " + binary, false},
			{"bad before merge", "good: &good {" + field.key + ": " + field.good + "}", field.key + ": " + binary + ", <<: *good", false},
			{"sequence good first", "good: &good {" + field.key + ": " + field.good + "}\nbad: &bad {" + field.key + ": " + binary + "}", "<<: [*good, *bad]", true},
			{"sequence bad first", "good: &good {" + field.key + ": " + field.good + "}\nbad: &bad {" + field.key + ": " + binary + "}", "<<: [*bad, *good]", false},
		} {
			t.Run(field.key+"/"+tc.name, func(t *testing.T) {
				other := "type: event_count"
				if field.key == "type" {
					other = "timespan: 1h"
				}
				input := correlationIdentityDetection("event", "event-id", "event") + "---\ntitle: count\nname: count\n" + tc.defaults + "\ncorrelation: {" + other + ", rules: [event], condition: {gte: 1}, " + tc.entries + "}\n"
				checkCorrelationIdentityAPIs(t, input, func(t *testing.T, v correlationIdentityView) {
					if tc.valid && len(v.Errors) != 0 {
						t.Fatalf("valid merge: %+v", v)
					}
					if !tc.valid && (len(v.Errors) == 0 || len(v.Rules) != 0 || len(v.Correlations) != 0) {
						t.Fatalf("invalid merge: %+v", v)
					}
				})
			})
		}
	}
}

func TestCorrelationTextDiagnosticsAndCompatibility(t *testing.T) {
	base := correlationIdentityDetection("event", "event-id", "event") + "---\ntitle: count\nname: count\ncorrelation: {type: event_count, rules: [event], timespan: 1h, condition: {gte: 1}}\n"
	for _, span := range []string{"1s", "1m", "1h", "1d", "90m"} {
		t.Run("span/"+span, func(t *testing.T) {
			f := ExtractFile(strings.Replace(base, "timespan: 1h", "timespan: "+span, 1))
			if len(f.Errors) != 0 || len(f.Correlations) != 1 || f.Correlations[0].Timespan != span || f.Correlations[0].Type != CorrelationEventCount {
				t.Fatalf("valid span: %+v", f)
			}
		})
	}
	for _, span := range []string{"0s", "01h", "1H", "1w", "' 1h'", "1.5h", "-1h"} {
		t.Run("invalid span/"+span, func(t *testing.T) {
			f := ExtractFile(strings.Replace(base, "timespan: 1h", "timespan: "+span, 1))
			if len(f.Errors) == 0 || len(f.Correlations) != 0 || len(f.Rules) != 0 {
				t.Fatalf("invalid span: %+v", f)
			}
		})
	}
	t.Run("ordered diagnostics", func(t *testing.T) {
		input := strings.Replace(strings.Replace(base, "type: event_count", "type: true", 1), "timespan: 1h", "timespan: [payload]", 1)
		f := ExtractFile(input)
		joined := strings.Join(f.Errors, "|")
		if len(f.Errors) != 2 || !strings.Contains(f.Errors[0], "type") || !strings.Contains(f.Errors[1], "timespan") || strings.Contains(joined, "payload") {
			t.Fatalf("diagnostics: %q", f.Errors)
		}
	})
	t.Run("unknown extensions", func(t *testing.T) {
		input := strings.Replace(base, "type: event_count", "!custom extension: fine, type: event_count", 1)
		if f := ExtractFile(input); len(f.Errors) != 0 {
			t.Fatalf("extension: %+v", f)
		}
	})
	t.Run("duplicate", func(t *testing.T) {
		input := strings.Replace(base, "type: event_count", "type: event_count, !!binary dHlwZQ==: event_count", 1)
		if f := ExtractFile(input); len(f.Errors) == 0 || len(f.Correlations) != 0 {
			t.Fatalf("duplicate: %+v", f)
		}
	})
}

func TestCorrelationTextAliasAndPrivateOverlay(t *testing.T) {
	detection := correlationIdentityDetection("event", "event-id", "event")
	for _, tc := range []struct {
		name, setup, body string
		valid             bool
	}{
		{"text key alias", "key: &key type", "*key: event_count, rules: [event], timespan: 1h, condition: {gte: 1}", true},
		{"binary key alias", "key: &key !!binary dHlwZQ==", "*key: event_count, rules: [event], timespan: 1h, condition: {gte: 1}", false},
		{"text value alias", "value: &value !!str 1h", "type: event_count, rules: [event], timespan: *value, condition: {gte: 1}", true},
		{"binary value alias", "value: &value !!binary MWg=", "type: event_count, rules: [event], timespan: *value, condition: {gte: 1}", false},
		{"map alias", "value: &value {type: event_count, rules: [event], timespan: 1h, condition: {gte: 1}}", "*value", true},
		{"bad map alias", "value: &value {type: event_count, rules: [event], timespan: !!binary MWg=, condition: {gte: 1}}", "*value", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body
			if !strings.HasPrefix(body, "*") || strings.Contains(body, ":") {
				body = "{" + body + "}"
			}
			input := detection + "---\ntitle: count\nname: count\n" + tc.setup + "\ncorrelation: " + body + "\n"
			checkCorrelationIdentityAPIs(t, input, func(t *testing.T, v correlationIdentityView) {
				if tc.valid && len(v.Errors) != 0 {
					t.Fatalf("valid alias: %+v", v)
				}
				if !tc.valid && (len(v.Errors) == 0 || len(v.Correlations) != 0 || len(v.Rules) != 0) {
					t.Fatalf("invalid alias: %+v", v)
				}
			})
		})
	}
	for _, tc := range []struct {
		name, global, local string
		valid               bool
	}{
		{"inherited bad value", "timespan: !!binary MWg=", "", false},
		{"replace bad value", "timespan: !!binary MWg=", "timespan: 1h", true},
		{"replace good value", "timespan: 1h", "timespan: !!binary MWg=", false},
		{"inherited bad key", "!!binary dGltZXNwYW4=: 1h", "", false},
		{"replace bad key", "!!binary dGltZXNwYW4=: 1h", "timespan: 1h", true},
	} {
		t.Run("private overlay/"+tc.name, func(t *testing.T) {
			input := detection + "---\naction: global\ncorrelation:\n  " + tc.global + "\n---\ntitle: count\nname: count\ncorrelation:\n  type: event_count\n  rules: [event]\n  condition: {gte: 1}\n"
			if tc.local != "" {
				input += "  " + tc.local + "\n"
			}
			f := extractCorrelationOverlayForProvenance(input)
			if tc.valid && len(f.Errors) != 0 {
				t.Fatalf("valid overlay: %+v", f)
			}
			if !tc.valid && (len(f.Errors) == 0 || len(f.Correlations) != 0) {
				t.Fatalf("invalid overlay: %+v", f)
			}
			public := ExtractFile(input)
			if tc.local == "" && len(public.Errors) == 0 {
				t.Fatalf("public inherited global: %+v", public)
			}
		})
	}
}

func TestCorrelationRecognizedKeyMergeWinners(t *testing.T) {
	for _, location := range []struct{ name, key, value, prefix, suffix string }{
		{"root", "correlation", "{type: event_count, rules: [event], timespan: 1h, condition: {gte: 1}}", "", ""},
		{"section", "type", "event_count", "correlation: {rules: [event], timespan: 1h, condition: {gte: 1}, ", "}"},
		{"condition", "gte", "1", "correlation: {type: event_count, rules: [event], timespan: 1h, condition: {", "}}"},
	} {
		binary := "!!binary " + base64.StdEncoding.EncodeToString([]byte(location.key))
		for _, tc := range []struct {
			name, defaults, entries string
			valid                   bool
		}{
			{"inherited bad", "bad: &bad {" + binary + ": " + location.value + "}", "<<: *bad", false},
			{"text after merge", "bad: &bad {" + binary + ": " + location.value + "}", "<<: *bad, " + location.key + ": " + location.value, true},
			{"text before merge", "bad: &bad {" + binary + ": " + location.value + "}", location.key + ": " + location.value + ", <<: *bad", true},
			{"binary after merge", "good: &good {" + location.key + ": " + location.value + "}", "<<: *good, " + binary + ": " + location.value, false},
			{"binary before merge", "good: &good {" + location.key + ": " + location.value + "}", binary + ": " + location.value + ", <<: *good", false},
			{"text first sequence", "good: &good {" + location.key + ": " + location.value + "}\nbad: &bad {" + binary + ": " + location.value + "}", "<<: [*good, *bad]", true},
			{"binary first sequence", "good: &good {" + location.key + ": " + location.value + "}\nbad: &bad {" + binary + ": " + location.value + "}", "<<: [*bad, *good]", false},
		} {
			t.Run(location.name+"/"+tc.name, func(t *testing.T) {
				body := location.prefix + tc.entries + location.suffix
				// Root merge must be a document mapping rather than a flow mapping fragment.
				if location.name == "root" {
					body = strings.ReplaceAll(tc.entries, ", correlation:", "\ncorrelation:")
					body = strings.ReplaceAll(body, ", <<:", "\n<<:")
					body = strings.ReplaceAll(body, ", "+binary+":", "\n"+binary+":")
				}
				input := correlationIdentityDetection("event", "event-id", "event") + "---\ntitle: count\nname: count\n" + tc.defaults + "\n" + body + "\n"
				checkCorrelationIdentityAPIs(t, input, func(t *testing.T, v correlationIdentityView) {
					if tc.valid {
						if len(v.Errors) != 0 || len(v.Correlations) != 1 || len(v.Correlations[0].Rules) != 1 || v.Correlations[0].Rules[0].Rule == nil || v.Correlations[0].Rules[0].Rule.ID != "event-id" {
							t.Fatalf("valid merge: %+v", v)
						}
						return
					}
					if len(v.Errors) == 0 || len(v.Rules) != 0 || len(v.Correlations) != 0 || !strings.Contains(strings.Join(v.Errors, " "), location.key) {
						t.Fatalf("invalid merge: %+v", v)
					}
				})
			})
		}
	}
}
