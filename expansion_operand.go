package sigma

import (
	"strconv"
	"strings"
)

func cloneExpansionOperand(value *ExpansionOperand) *ExpansionOperand {
	if value == nil {
		return nil
	}
	return &ExpansionOperand{Source: value.Source, Modifiers: append([]string(nil), value.Modifiers...)}
}

func expansionIdentity(value *ExpansionOperand, b *parseBudget) string {
	var out strings.Builder
	write := func(part string) {
		b.step(len(part) + 1)
		b.output(len(part) + 24)
		out.WriteString(strconv.Itoa(len(part)))
		out.WriteByte(':')
		out.WriteString(part)
	}
	write(value.Source)
	for _, part := range value.Modifiers {
		write(part)
	}
	return out.String()
}
