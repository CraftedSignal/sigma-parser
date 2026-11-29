package sigma

import (
	"encoding/base64"
	"strings"
)

// BinaryOperand preserves a UTF-16-derived byte match without forcing arbitrary
// bytes through JSON strings. A nonnil operand is authoritative even when Base64
// is empty. Operator is =, contains, startswith or endswith, applied to decoded
// bytes; Condition's negation and case-sensitivity still apply. Transforms records
// the canonical authored string-modifier order. Legacy Value/Operator are only
// compatibility projections and may not survive JSON encoding losslessly.
type BinaryOperand struct {
	Base64     string `json:"base64"`
	Operator   string `json:"operator"`
	Transforms string `json:"transforms"`
}

func binaryOperand(value sigmaString, operator string, steps []string, b *parseBudget) *BinaryOperand {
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
	return &BinaryOperand{Base64: base64.StdEncoding.EncodeToString([]byte(value.literal())), Operator: operator, Transforms: strings.Join(steps, "|")}
}

func cloneBinaryOperand(value *BinaryOperand) *BinaryOperand {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}
