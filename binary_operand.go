package sigma

import (
	"encoding/base64"
	"strconv"
	"strings"
)

// BinaryOperand preserves a UTF-16-derived byte match without forcing arbitrary
// bytes through JSON strings. A nonnil operand is authoritative even when Base64
// is empty. Operator is =, contains, startswith or endswith, applied to decoded
// bytes when Tokens is absent; operator tokens selects Tokens instead.
// Condition's negation and case-sensitivity still apply. Transforms records
// the canonical authored string-modifier order. Legacy Value/Operator are only
// compatibility projections and may not survive JSON encoding losslessly.
type BinaryOperand struct {
	Base64     string        `json:"base64"`
	Operator   string        `json:"operator"`
	Transforms string        `json:"transforms"`
	Tokens     []BinaryToken `json:"tokens,omitempty"`
}

// BinaryToken is a literal byte fragment (Base64), star, or any wildcard.
// Tokens, when present, are authoritative and match the whole value in order;
// Base64 and Operator are then compatibility projections only. Wildcards are
// preserved Sigma special tokens, not UTF-16-encoded literal asterisks/questions.
// Their matching unit and encoding interpretation belong to the downstream backend.
type BinaryToken struct {
	Kind   string `json:"kind"`
	Base64 string `json:"base64,omitempty"`
}

func binaryOperand(value sigmaString, operator string, steps []string, pattern bool, b *parseBudget) *BinaryOperand {
	length := 0
	for _, part := range value {
		b.step(1)
		length += len(part.text)
	}
	encodedLength := b.product((length+2)/3, 4, b.limits.outputBytes-b.outputBytes, "output bytes")
	provenanceLength := 0
	for _, step := range steps {
		b.step(1)
		provenanceLength += len(step) + 1
	}
	b.node(1)
	literalCopies := b.product(length, 2, b.limits.outputBytes-b.outputBytes, "output bytes")
	b.output(literalCopies + encodedLength + provenanceLength + len(operator))
	b.step(length + provenanceLength)
	operand := &BinaryOperand{Base64: base64.StdEncoding.EncodeToString([]byte(value.literal())), Operator: operator, Transforms: strings.Join(steps, "|")}
	if pattern {
		operand.Base64 = ""
		operand.Operator = "tokens"
		b.node(len(value))
		operand.Tokens = make([]BinaryToken, 0, len(value))
		for _, part := range value {
			token := BinaryToken{Kind: "literal"}
			switch part.wildcard {
			case '*':
				token.Kind = "star"
			case '?':
				token.Kind = "any"
			default:
				encoded := b.product((len(part.text)+2)/3, 4, b.limits.outputBytes-b.outputBytes, "output bytes")
				b.output(encoded)
				token.Base64 = base64.StdEncoding.EncodeToString([]byte(part.text))
			}
			b.step(len(part.text) + 1)
			b.output(len(token.Kind))
			operand.Tokens = append(operand.Tokens, token)
		}
	}
	return operand
}

func cloneBinaryOperand(value *BinaryOperand) *BinaryOperand {
	if value == nil {
		return nil
	}
	copy := *value
	copy.Tokens = append([]BinaryToken(nil), value.Tokens...)
	return &copy
}

func binaryTokenIdentity(tokens []BinaryToken) string {
	var out strings.Builder
	for _, token := range tokens {
		out.WriteString(strconv.Itoa(len(token.Kind)))
		out.WriteByte(':')
		out.WriteString(token.Kind)
		out.WriteString(strconv.Itoa(len(token.Base64)))
		out.WriteByte(':')
		out.WriteString(token.Base64)
	}
	return out.String()
}
