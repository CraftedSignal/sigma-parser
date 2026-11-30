package sigma

import (
	"strconv"
	"strings"
)

// WildcardOperand is an authoritative, dialect-independent whole-value string
// match. A star consumes zero or more Unicode characters, and any consumes exactly
// one, including line breaks. Literal tokens match Value without interpreting
// escapes or regex syntax. Condition.CaseSensitive and Negated still apply.
// RequiresExpansion still requires a processing pipeline before matching.
// Legacy Operator and Value are compatibility projections, not authoritative matches.
type WildcardOperand struct {
	Tokens []WildcardToken `json:"tokens"`
}

// WildcardToken has Kind literal, star, or any. Value is used only by literal.
type WildcardToken struct {
	Kind  string `json:"kind"`
	Value string `json:"value,omitempty"`
}

func wildcardOperand(value sigmaString, b *parseBudget) *WildcardOperand {
	b.node(1 + len(value))
	out := &WildcardOperand{Tokens: make([]WildcardToken, 0, len(value))}
	for _, part := range value {
		b.step(len(part.text) + 1)
		token := WildcardToken{Kind: "literal", Value: part.text}
		switch part.wildcard {
		case '*':
			token.Kind = "star"
		case '?':
			token.Kind = "any"
		}
		b.output(len(token.Kind) + len(token.Value))
		out.Tokens = append(out.Tokens, token)
	}
	return out
}

func cloneWildcardOperand(value *WildcardOperand) *WildcardOperand {
	if value == nil {
		return nil
	}
	return &WildcardOperand{Tokens: append([]WildcardToken(nil), value.Tokens...)}
}

func wildcardIdentity(value *WildcardOperand, b *parseBudget) string {
	var out strings.Builder
	for _, token := range value.Tokens {
		b.step(len(token.Kind) + len(token.Value) + 1)
		b.output(len(token.Kind) + len(token.Value) + 48)
		out.WriteString(strconv.Itoa(len(token.Kind)))
		out.WriteByte(':')
		out.WriteString(token.Kind)
		out.WriteString(strconv.Itoa(len(token.Value)))
		out.WriteByte(':')
		out.WriteString(token.Value)
	}
	return out.String()
}
