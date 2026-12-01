package sigma

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestBinaryWildcardTokens(t *testing.T) {
	for _, tc := range []struct {
		mods, value string
		tokens      []BinaryToken
	}{
		{"wide", "a*b", []BinaryToken{{Kind: "literal", Base64: "YQA="}, {Kind: "star"}, {Kind: "literal", Base64: "YgA="}}},
		{"utf16be", `a\*?b`, []BinaryToken{{Kind: "literal", Base64: "AGEAKg=="}, {Kind: "any"}, {Kind: "literal", Base64: "AGI="}}},
		{"utf16", "*A", []BinaryToken{{Kind: "literal", Base64: "//4="}, {Kind: "star"}, {Kind: "literal", Base64: "QQA="}}},
		{"contains|utf16", "A", []BinaryToken{{Kind: "literal", Base64: "//4="}, {Kind: "star"}, {Kind: "literal", Base64: "QQA="}, {Kind: "star"}}},
		{"utf16le|utf16be", "a?", []BinaryToken{{Kind: "literal", Base64: "AGEAAA=="}, {Kind: "any"}}},
	} {
		t.Run(tc.mods+tc.value, func(t *testing.T) {
			r := ExtractConditions(modifierRule("  sel: {F|"+tc.mods+": '"+tc.value+"'}\n", "sel"))
			if len(r.Errors) != 0 || len(r.Conditions) != 1 {
				t.Fatalf("%+v", r)
			}
			c := r.Conditions[0]
			if c.BinaryValue == nil || c.BinaryValue.Operator != "tokens" || c.BinaryValue.Base64 != "" || !reflect.DeepEqual(c.BinaryValue.Tokens, tc.tokens) {
				t.Fatalf("%+v", c.BinaryValue)
			}
			raw, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			var copy Condition
			if err = json.Unmarshal(raw, &copy); err != nil || !reflect.DeepEqual(c.BinaryValue, copy.BinaryValue) {
				t.Fatalf("roundtrip %s %v", raw, err)
			}
			c.BinaryValue.Tokens[0].Kind = "changed"
			if r.Expression.Condition.BinaryValue.Tokens[0].Kind == "changed" {
				t.Fatal("aliased token projection")
			}
		})
	}
	semantic := AnalyzeQuery(modifierRule("  sel: {F|wide: 'a*b'}\n", "sel"))
	if len(semantic.Errors) != 0 || semantic.Expression == nil {
		t.Fatalf("semantic: %+v", semantic)
	}
	semantic.Conditions[0].BinaryValue.Tokens[0].Base64 = "changed"
	if semantic.Expression.Condition.BinaryValue.Tokens[0].Base64 == "changed" || semantic.Detections[0].Conditions[0].BinaryValue.Tokens[0].Base64 == "changed" {
		t.Fatal("aliased semantic tokens")
	}
	cloned := cloneBinaryOperand(semantic.Expression.Condition.BinaryValue)
	cloned.Tokens[0].Kind = "changed"
	if semantic.Expression.Condition.BinaryValue.Tokens[0].Kind == "changed" {
		t.Fatal("aliased clone tokens")
	}

	for _, mods := range []string{"wide|base64", "utf16|base64offset", "utf16|utf16le"} {
		r := ExtractConditions(modifierRule("  sel: {F|"+mods+": 'a*b'}\n", "sel"))
		if len(r.Errors) == 0 || r.Expression != nil {
			t.Fatalf("unsupported %s: %+v", mods, r)
		}
	}
	r := ExtractConditions(modifierRule("  sel: {F|wide: ['a*b', 'ab*', 'a?b']}\n", "sel"))
	if len(r.Errors) != 0 || len(r.Conditions) != 3 {
		t.Fatalf("dedup lost token ordering: %+v", r)
	}
}
