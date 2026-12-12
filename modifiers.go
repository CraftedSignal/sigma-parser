package sigma

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"
)

// valueKind is what a detection value means once its modifiers apply.
type valueKind int

const (
	kindString valueKind = iota
	kindRegex
	kindCIDR
	kindCompare
	kindExists
	kindFieldRef
)

// modifierAliases maps alternative modifier names to their canonical form.
var modifierAliases = map[string]string{
	"wide":       "utf16le",
	"ignorecase": "i",
	"multiline":  "m",
	"dotall":     "s",
}

var compareModifiers = map[string]string{"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}

var datePartModifiers = map[string]bool{
	"minute": true, "hour": true, "day": true, "week": true, "month": true, "year": true,
}

// Bounds specified by the Sigma 2.1.0 time modifiers appendix.
var datePartRanges = map[string][2]int{
	"minute": {0, 59}, "hour": {0, 23}, "day": {1, 31},
	"week": {1, 52}, "month": {1, 12},
}

var valueTransforms = map[string]bool{
	"windash": true, "base64": true, "base64offset": true, "utf16le": true, "utf16be": true, "utf16": true,
}

func isKeywordModifierChain(parts []string) bool {
	if len(parts) < 2 || parts[0] != "" {
		return false
	}
	switch strings.ToLower(parts[1]) {
	case "all":
		return len(parts) == 2
	case "re":
		for _, raw := range parts[2:] {
			modifier := strings.ToLower(raw)
			if alias, ok := modifierAliases[modifier]; ok {
				modifier = alias
			}
			if modifier != "i" && modifier != "m" && modifier != "s" && modifier != "all" {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// fieldSpec is a detection field with its modifier chain interpreted.
type fieldSpec struct {
	budget         *parseBudget
	field          string
	kind           valueKind
	compare        string // ">", ">=", "<" or "<=" for kindCompare
	datePart       string // minute, hour, day, week, month or year
	steps          []string
	openStart      bool // contains or endswith applies
	openEnd        bool // contains or startswith applies
	cased          bool // Resulting value semantics, not authored modifier presence.
	casedAfterStep int  // Number of string steps before the last cased modifier.
	reFlagI        bool
	reFlagM        bool
	reFlagS        bool
	allOf          bool
	negated        bool
	expand         bool
	modifiers      []string // Authored modifier order, retained for expansion.
}

// Authored scalar cased values and fieldref|cased are compatibility extensions.
// A numeric modifier introduces a distinct result role, independent of the
// stored base kind (time parts and compared fieldrefs retain that base kind).
func (spec fieldSpec) hasNumericResult() bool {
	return spec.compare != "" || spec.datePart != ""
}

func (spec fieldSpec) acceptsNumericModifier() bool {
	return !spec.cased
}

// parseFieldSpec interprets "Field|mod1|mod2" with the modifier rules of the
// Sigma specification (appendix "Sigma Modifiers") and pySigma: re and cidr
// only apply to unmodified values, regex flags need re, encodings and
// windash need strings, numeric and date-part modifiers need plain values.
func parseFieldSpec(fieldWithMods string, budgets ...*parseBudget) (fieldSpec, []string) {
	b := budgetFrom(budgets)
	b.step(len(fieldWithMods) + 1)
	b.node(strings.Count(fieldWithMods, "|") + 1)
	parts := strings.Split(fieldWithMods, "|")
	spec := fieldSpec{field: parts[0], budget: b}
	var errs []string
	fail := func(format string, args ...any) { errs = append(errs, b.formatError(format, args...)) }
	if fieldWithMods != "" && spec.field == "" && !isKeywordModifierChain(parts) {
		fail("field name cannot be empty")
	}
	for index, raw := range parts[1:] {
		b.step(1)
		modifier := strings.ToLower(raw)
		if alias, ok := modifierAliases[modifier]; ok {
			modifier = alias
		}
		plain := spec.kind == kindString && len(spec.steps) == 0 && !spec.openStart && !spec.openEnd
		switch {
		case modifier == "re", modifier == "cidr":
			if index > 0 {
				fail("%s modifier only applies to an unmodified value", modifier)
			}
			spec.kind = kindRegex
			if modifier == "cidr" {
				spec.kind = kindCIDR
			}
		case modifier == "i", modifier == "m", modifier == "s":
			if spec.kind != kindRegex {
				fail("regex flag modifier %s requires re", raw)
				continue
			}
			spec.reFlagI = spec.reFlagI || modifier == "i"
			spec.reFlagM = spec.reFlagM || modifier == "m"
			spec.reFlagS = spec.reFlagS || modifier == "s"
		case compareModifiers[modifier] != "":
			if !spec.acceptsNumericModifier() {
				fail("%s modifier cannot consume a case constraint", modifier)
			}
			if spec.compare != "" {
				fail("multiple comparison modifiers cannot be combined")
				continue
			}
			// A comparison may also take a field reference: ProcessId|gt|fieldref.
			refCompare := spec.kind == kindFieldRef && !spec.openStart && !spec.openEnd
			if !plain && !refCompare {
				fail("%s modifier needs a plain numeric value", modifier)
			}
			if !refCompare {
				spec.kind = kindCompare
			}
			spec.compare = compareModifiers[modifier]
		case datePartModifiers[modifier]:
			if !spec.acceptsNumericModifier() {
				fail("%s modifier cannot consume a case constraint", modifier)
			}
			if !plain || spec.datePart != "" {
				fail("%s modifier needs a plain date value", modifier)
			}
			spec.datePart = modifier
		case modifier == "exists":
			if index > 0 {
				fail("exists modifier only applies before list-level modifiers")
				continue
			}
			spec.kind = kindExists
		case modifier == "fieldref":
			// Position modifiers introduce wildcards, so they cannot precede
			// a field reference. Numeric comparisons are a supported extension.
			if spec.openStart || spec.openEnd {
				fail("fieldref cannot follow a position modifier")
			}
			positioned := spec.kind == kindString && spec.datePart == "" && onlyPositionSteps(spec.steps)
			if !positioned && (spec.kind != kindCompare || spec.datePart != "") {
				fail("fieldref modifier only applies to an unmodified value")
			}
			spec.kind = kindFieldRef
			spec.cased = false
		case modifier == "contains", modifier == "startswith", modifier == "endswith":
			if (spec.kind != kindString && spec.kind != kindRegex && spec.kind != kindFieldRef) || spec.compare != "" || spec.datePart != "" {
				fail("%s modifier does not apply to this value type", modifier)
			}
			spec.openStart = spec.openStart || modifier != "startswith"
			spec.openEnd = spec.openEnd || modifier != "endswith"
			spec.steps = append(spec.steps, modifier)
		case valueTransforms[modifier]:
			if spec.kind != kindString || spec.datePart != "" {
				fail("%s modifier needs a string value", modifier)
			}
			spec.steps = append(spec.steps, modifier)
			// pySigma encodings construct ordinary strings; windash is handled
			// per value because only actual expansions discard the input subtype.
			// A later cased modifier can restore sensitivity.
			if modifier != "windash" {
				spec.cased = false
			}
		case modifier == "cased":
			if spec.hasNumericResult() || spec.kind != kindString && spec.kind != kindFieldRef {
				fail("cased modifier needs a string value")
			}
			spec.cased = true
			spec.casedAfterStep = len(spec.steps)
		case modifier == "all":
			spec.allOf = true
		case modifier == "neq":
			spec.negated = true
		case modifier == "expand":
			if (spec.kind != kindString && spec.kind != kindRegex) || spec.datePart != "" {
				fail("expand requires a string or regular expression")
			}
			spec.expand = true
		default:
			fail("unsupported modifier %q", raw)
		}
	}
	if spec.expand {
		b.node(len(parts) - 1)
		b.output(len(fieldWithMods))
		spec.modifiers = append([]string(nil), parts[1:]...)
		for _, step := range spec.steps {
			if valueTransforms[step] {
				fail("expand cannot be combined with value-transform modifiers")
				break
			}
		}
	}
	return spec, errs
}

// fieldExpression builds the match logic of one field:value entry. Each value
// may expand into variants (windash, base64offset) that are ORed; the values
// themselves are ORed, or ANDed with the all modifier; neq negates the whole
// entry. It also returns one expression per value for "N of" thresholds over
// a single selection.
func fieldExpression(fieldWithMods string, raw any, budgets ...*parseBudget) (*Expression, []*Expression, []string) {
	b := budgetFrom(budgets)
	b.step(len(fieldWithMods) + 1)
	spec, errs := parseFieldSpec(fieldWithMods, b)
	spec.budget = b
	if len(errs) > 0 {
		return nil, nil, errs
	}
	if isNestedValue(raw) {
		if spec.field == "" {
			return nil, nil, []string{b.formatError("keyword list contains a nested mapping or list")}
		}
		return nil, nil, []string{b.formatError("field %q: nested mapping or list is not a valid Sigma value", spec.field)}
	}
	values, isList := fieldValues(raw)
	if isList && len(values) == 0 {
		return nil, nil, []string{b.formatError("field %q: empty value list is not a Sigma value", spec.field)}
	}
	if spec.allOf && !isList {
		return nil, nil, []string{b.formatError("field %q: all requires a value list", spec.field)}
	}

	var units []*Expression
	var leaves []Condition
	b.node(len(values)) // typed deduplication entries, before map allocation
	seen := make(map[scalarIdentity]bool, len(values))
	for _, value := range values {
		b.step(1)
		if isList && value == nil {
			errs = append(errs, b.formatError("field %q: null is not allowed in a value list", spec.field))
			continue
		}
		if err := spec.validateValue(value); err != "" {
			errs = append(errs, b.formatError("field %q: %s", spec.field, err))
			continue
		}
		// A repeated value adds nothing to an OR or an AND.
		numberText := spec.numericOperandText(value)
		boolValue := spec.booleanOperandText(value)
		b.step(len(numberText) + len(boolValue))
		if key := scalarKey(value, numberText, boolValue); seen[key] {
			continue
		} else {
			seen[key] = true
		}
		valueLeaves, valueErrs := spec.valueLeaves(value)
		errs = append(errs, valueErrs...)
		if len(valueLeaves) == 0 {
			continue
		}
		leaves = append(leaves, valueLeaves...)
		units = append(units, orExpression(valueLeaves, b))
	}
	if len(errs) > 0 || len(units) == 0 {
		return nil, nil, errs
	}

	expr := orExpression(leaves, b)
	if spec.allOf {
		expr = compactExpression(ExpressionAnd, units)
	}
	if spec.allOf || spec.negated {
		units = nil
	}
	return negateIf(expr, spec.negated), units, nil
}

// fieldValues retains whether values were authored as a list.
func fieldValues(raw any) ([]any, bool) {
	list, ok := raw.([]any)
	if !ok {
		return []any{raw}, false
	}
	return list, true
}

// validateValue checks authored types before any scalar formatting or dedup.
func (spec fieldSpec) validateValue(value any) string {
	b := budgetFrom([]*parseBudget{spec.budget})
	b.step(1)
	if value == nil {
		if spec.kind != kindString || spec.compare != "" || spec.datePart != "" || len(spec.steps) > 0 || spec.openStart || spec.openEnd || spec.cased || spec.expand {
			return "null is incompatible with these modifiers"
		}
		return ""
	}
	// Numeric comparisons and date-part modifiers require authored YAML numbers.
	// isNumber also accepts numeric strings, but accepting them here silently
	// changes a Sigma string into a typed numeric operand. Field references carry
	// a comparison operator too, but their string names the other field.
	if spec.datePart != "" && !isAuthoredNumber(value) {
		return spec.datePart + " needs a numeric operand"
	}
	if spec.compare != "" && spec.kind != kindFieldRef && !isAuthoredNumber(value) {
		return fmt.Sprintf("%s comparison needs a number, got %q", spec.compare, formatScalar(value))
	}
	if limits, bounded := datePartRanges[spec.datePart]; bounded {
		if !isNumber(value) {
			return spec.datePart + " needs a numeric operand"
		}
		operand := spec.numericOperandText(value)
		if operand == "" {
			operand = canonicalDecimal(strings.TrimSpace(formatScalar(value)), b)
		}
		// These date parts never exceed two digits. Canonical exponents can
		// therefore only be absent or 1; inspect them without expansion.
		b.step(len(operand))
		coefficient, exponent, hasExponent := strings.Cut(operand, "e")
		valid := len(coefficient) <= 2 && (!hasExponent || exponent == "1")
		n, err := strconv.Atoi(coefficient)
		if hasExponent {
			n *= 10
		}
		if !valid || err != nil || n < limits[0] || n > limits[1] {
			return b.formatError("%s needs an integer between %d and %d", spec.datePart, limits[0], limits[1])
		}
	}
	if spec.kind == kindExists {
		if spec.field == "" {
			return "exists requires a field name"
		}
		if _, ok := value.(bool); !ok {
			return "exists requires a Boolean value"
		}
	}
	if spec.kind == kindRegex || spec.kind == kindCIDR || spec.kind == kindFieldRef || spec.expand {
		if _, ok := value.(string); !ok {
			return "modifier requires an authored string"
		}
	}
	for _, step := range spec.steps {
		b.step(1)
		if valueTransforms[step] {
			if _, ok := value.(string); !ok {
				return step + " requires an authored string"
			}
		}
	}
	return ""
}

// numericOperandText applies only while the operand retains numeric meaning.
// Position/string transformations and unfielded keyword searches consume text.
func (spec fieldSpec) numericOperandText(value any) string {
	if spec.field != "" && (spec.kind == kindCompare || (spec.kind == kindString && len(spec.steps) == 0)) {
		if number, ok := value.(numberScalar); ok {
			if number.nonfinite {
				const diagnostic = "non-finite YAML number cannot be represented as a numeric operand"
				budgetFrom([]*parseBudget{spec.budget}).output(len(diagnostic))
				// Abort the request, rather than leaving other selectors as partial data.
				panic(parseAbort{errors.New(diagnostic)})
			}
			return number.text
		}
	}
	return ""
}

// booleanOperandText preserves authored Boolean equality, but not values
// consumed as text by keyword or string modifiers.
func (spec fieldSpec) booleanOperandText(value any) string {
	if spec.field != "" && spec.kind == kindString && spec.datePart == "" && len(spec.steps) == 0 && !spec.expand {
		if value, ok := value.(bool); ok {
			return strconv.FormatBool(value)
		}
	}
	return ""
}

// valueLeaves turns one validated detection value into the conditions it ORs.
func (spec fieldSpec) valueLeaves(value any) (leaves []Condition, errs []string) {
	b := budgetFrom([]*parseBudget{spec.budget})
	b.step(1)
	defer func() { b.copyConditions(leaves) }()
	if value == nil {
		return []Condition{{Field: spec.field, Operator: "exists", Value: "false", NullTest: true}}, nil
	}
	base := Condition{Field: spec.field, CaseSensitive: spec.cased, RequiresExpansion: spec.expand, DatePart: spec.datePart}
	base.NumberText = spec.numericOperandText(value)
	base.BoolValue = spec.booleanOperandText(value)
	text := formatScalar(value)
	b.step(len(text))
	b.output(len(text))
	if spec.expand {
		b.node(1 + len(spec.modifiers))
		b.output(len(text))
		for _, modifier := range spec.modifiers {
			b.output(len(modifier))
		}
		base.Expansion = &ExpansionOperand{Source: text, Modifiers: append([]string(nil), spec.modifiers...)}
	}
	b.node(strings.Count(text, "*") + strings.Count(text, "?") + 1)
	switch spec.kind {
	case kindRegex:
		pattern := text
		if spec.openStart && !spec.openEnd {
			pattern = "(?:" + pattern + `)\z`
		} else if spec.openEnd && !spec.openStart {
			pattern = `\A(?:` + pattern + ")"
		}
		base.Operator, base.Value = "matches", pattern
		base.CaseSensitive, base.Multiline, base.DotAll = !spec.reFlagI, spec.reFlagM, spec.reFlagS
		return []Condition{base}, nil
	case kindCIDR:
		if _, _, err := net.ParseCIDR(text); err != nil && net.ParseIP(text) == nil {
			return nil, []string{b.formatError("field %q: %q is not an IP network", spec.field, text)}
		}
		base.Operator, base.Value = "cidrmatch", text
		return []Condition{base}, nil
	case kindCompare:
		if !isNumber(value) {
			return nil, []string{b.formatError("field %q: %s comparison needs a number, got %q", spec.field, spec.compare, text)}
		}
		base.Operator, base.Value = spec.compare, text
		return []Condition{base}, nil
	case kindExists:
		exists, ok := parseBool(value)
		if !ok {
			return nil, []string{b.formatError("field %q: exists needs true or false, got %q", spec.field, text)}
		}
		return []Condition{{Field: spec.field, Operator: "exists", Value: strconv.FormatBool(exists)}}, nil
	case kindFieldRef:
		// Parsing escapes and materializing the decoded name can each copy the
		// authored text. Reserve both copies before either allocation.
		b.output(b.product(len(text)+1, 2, b.limits.outputBytes-b.outputBytes, "output bytes"))
		reference := parseSigmaString(text)
		if reference.hasWildcards() {
			return nil, []string{b.formatError("field %q: fieldref cannot contain wildcards", spec.field)}
		}
		text = reference.literal()
		if text == "" {
			return nil, []string{b.formatError("field %q: fieldref needs a field name", spec.field)}
		}
		base.Operator, base.Value, base.ValueReference = positionOperator(spec.openStart, spec.openEnd), text, text
		if spec.compare != "" {
			base.Operator = spec.compare
		}
		return []Condition{base}, nil
	}
	if spec.datePart != "" {
		if !isNumber(value) {
			return nil, []string{b.formatError("field %q: %s needs a number, got %q", spec.field, spec.datePart, text)}
		}
		base.Operator, base.Value = "=", text
		return []Condition{base}, nil
	}

	variants := []sigmaString{literalString(text)}
	if _, isString := value.(string); isString {
		variants = []sigmaString{parseSigmaString(text)}
	}
	cases := []bool{base.CaseSensitive}
	binary := false
	binaryPattern := false
	for stepIndex, step := range spec.steps {
		if step == "utf16le" || step == "utf16be" || step == "utf16" {
			for _, variant := range variants {
				binaryPattern = binaryPattern || variant.hasWildcards()
			}
		}
		var next []sigmaString
		var nextCases []bool
		for i, variant := range variants {
			transformed, err := applyStringStep(step, []sigmaString{variant}, b)
			if err != "" {
				return nil, []string{b.formatError("field %q: %s", spec.field, err)}
			}
			cased := cases[i]
			// Actual windash expansion constructs ordinary SigmaStrings in
			// pySigma. A no-op windash retains the input subtype; a later
			// authored cased modifier restores sensitivity to all variants.
			if step == "windash" && len(transformed) > 1 && stepIndex >= spec.casedAfterStep {
				cased = false
			}
			next = append(next, transformed...)
			for range transformed {
				nextCases = append(nextCases, cased)
			}
		}
		variants, cases = next, nextCases
		switch step {
		case "utf16le", "utf16be", "utf16":
			binary = true
		case "base64", "base64offset":
			binary = false
		}
	}
	b.node(len(variants))
	if len(variants) > b.limits.conditions-b.conditions {
		b.fail("conditions", b.limits.conditions)
	}
	leaves = make([]Condition, 0, len(variants))
	for variantIndex, variant := range variants {
		length := 0
		for _, part := range variant {
			length += len(part.text) + 1
		}
		b.output(b.product(length+1, 2, b.limits.outputBytes-b.outputBytes, "output bytes"))
		b.step(length)
		if spec.field == "" {
			// Keywords match anywhere in the event.
			variant = variant.withWildcardPrefix().withWildcardSuffix()
		}
		leaf := base
		leaf.CaseSensitive = cases[variantIndex]
		if binary {
			leaf.BinaryValue = binaryOperand(variant, positionOperator(spec.openStart, spec.openEnd), spec.steps, binaryPattern, b)
		}
		leaf.Operator, leaf.Value = stringMatch(variant)
		if spec.field == "" && leaf.Operator == "exists" {
			// An all-star keyword searches the entire event; it cannot be
			// represented as an existence test on the empty field name.
			leaf.Operator, leaf.Value = "matches", ".*"
		}
		if leaf.Operator == "exists" && !binary {
			// An all-star string is a wildcard match, even though its legacy
			// projection uses exists. Preserve the authoritative distinction
			// from an authored |exists predicate, including for null fields.
			leaf.WildcardValue = wildcardOperand(variant, b)
		}
		// Sigma wildcards consume arbitrary characters, including line breaks.
		// Authored regular expressions returned above retain their explicit flags.
		if leaf.Operator == "matches" {
			if !binary {
				leaf.WildcardValue = wildcardOperand(variant, b)
			}
			b.step(len(variant))
			leaf.DotAll = variant.hasWildcards()
		}
		switch {
		case leaf.Operator == "exists":
			leaf.CaseSensitive = false
		case spec.field == "" && leaf.Operator == "contains":
			leaf.Operator = "keyword"
		}
		leaves = append(leaves, leaf)
	}
	return leaves, nil
}

// applyStringStep applies one transformation or position modifier to every
// variant of a string value.
func applyStringStep(step string, variants []sigmaString, budgets ...*parseBudget) ([]sigmaString, string) {
	b := budgetFrom(budgets)
	var out []sigmaString
	for _, variant := range variants {
		b.step(1)
		b.node(len(variant) + 2)
		switch step {
		case "contains":
			out = append(out, variant.withWildcardPrefix().withWildcardSuffix())
			continue
		case "startswith":
			out = append(out, variant.withWildcardSuffix())
			continue
		case "endswith":
			out = append(out, variant.withWildcardPrefix())
			continue
		case "windash":
			out = append(out, windash(variant, b)...)
			continue
		}
		if variant.hasWildcards() && (step == "base64" || step == "base64offset") {
			return nil, step + " encoding is not allowed on values with wildcards"
		}
		length := 0
		for _, part := range variant {
			length += len(part.text)
		}
		b.output(length)
		b.step(length)
		// Reserve a conservative bound before encoders allocate. Base64offset
		// emits three encodings; UTF-16 may double the source bytes plus BOM.
		factor := 2
		if step == "base64offset" {
			factor = 6
			b.variant(3)
		}
		b.output(b.product(length+4, factor, b.limits.outputBytes-b.outputBytes, "output bytes"))
		literal := variant.literal()
		if step == "utf16le" || step == "utf16be" || step == "utf16" {
			encoded := make(sigmaString, 0, len(variant)+1)
			if step == "utf16" {
				encoded = append(encoded, stringPart{text: "\xff\xfe"})
			}
			for _, part := range variant {
				b.step(1)
				if part.wildcard == 0 {
					if !utf8.ValidString(part.text) {
						return nil, step + " requires valid UTF-8 text before Unicode re-encoding"
					}
					if step == "utf16be" {
						part.text = encodeUTF16BE(part.text)
					} else {
						part.text = encodeUTF16LE(part.text)
					}
				}
				encoded = append(encoded, part)
			}
			out = append(out, encoded)
			continue
		}
		switch step {
		case "base64":
			out = append(out, literalString(base64.StdEncoding.EncodeToString([]byte(literal))))
		case "base64offset":
			for _, encoded := range base64OffsetVariants(literal) {
				out = append(out, literalString(encoded))
			}
		}
	}
	return out, ""
}

func onlyPositionSteps(steps []string) bool {
	for _, step := range steps {
		if step != "contains" && step != "startswith" && step != "endswith" {
			return false
		}
	}
	return true
}

func positionOperator(openStart, openEnd bool) string {
	switch {
	case openStart && openEnd:
		return "contains"
	case openStart:
		return "endswith"
	case openEnd:
		return "startswith"
	default:
		return "="
	}
}

// orExpression ORs leaves, folding values that share a field and match type
// into one condition with Alternatives.
func orExpression(leaves []Condition, budgets ...*parseBudget) *Expression {
	b := budgetFrom(budgets)
	b.node(2 * len(leaves))
	merged := make([]Condition, 0, len(leaves))
	index := make(map[conditionIdentity]int, len(leaves))
	values := make(map[int]map[string]bool)
	for _, leaf := range leaves {
		b.step(len(leaf.Field) + len(leaf.Value) + 1)
		key, ok := alternativeKey(leaf)
		if !ok {
			merged = append(merged, leaf)
			continue
		}
		at, seen := index[key]
		if !seen {
			index[key] = len(merged)
			merged = append(merged, leaf)
			continue
		}
		condition := &merged[at]
		if values[at] == nil {
			values[at] = map[string]bool{condition.Value: true}
			for _, value := range condition.Alternatives {
				values[at][value] = true
			}
		}
		if len(condition.Alternatives) == 0 {
			condition.Alternatives = []string{condition.Value}
		}
		if !values[at][leaf.Value] {
			values[at][leaf.Value] = true
			b.node(1)
			condition.Alternatives = append(condition.Alternatives, leaf.Value)
		}
	}
	children := make([]*Expression, 0, len(merged))
	for _, condition := range merged {
		b.copyCondition(condition)
		children = append(children, leafExpression(condition))
	}
	return compactExpression(ExpressionOr, children)
}

// alternativeKey identifies conditions whose values can share one condition;
// comparisons, existence checks and field references stay separate.
func alternativeKey(c Condition) (conditionIdentity, bool) {
	if c.Expansion != nil || c.WildcardValue != nil || c.BinaryValue != nil || c.NumberText != "" || c.BoolValue != "" || comparisonOperators[c.Operator] || c.Operator == "exists" || c.ValueReference != "" {
		return conditionIdentity{}, false
	}
	return metadataIdentity(c), true
}

func leafExpression(condition Condition) *Expression {
	return &Expression{Kind: ExpressionCondition, Condition: &condition}
}

func negateIf(expression *Expression, negate bool) *Expression {
	if !negate || expression == nil {
		return expression
	}
	return &Expression{Kind: ExpressionNot, Children: []*Expression{expression}}
}

// formatScalar renders a YAML scalar as Sigma matches it.
func formatScalar(value any) string {
	switch v := value.(type) {
	case numberScalar:
		return v.legacy
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func isNumber(value any) bool {
	switch v := value.(type) {
	case numberScalar, int, int64, uint64, float64, *big.Int:
		return true
	case string:
		number, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return err == nil && !math.IsInf(number, 0) && !math.IsNaN(number)
	}
	return false
}

func isAuthoredNumber(value any) bool {
	switch value.(type) {
	case numberScalar, int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, uintptr,
		float32, float64, *big.Int:
		return true
	}
	return false
}

func parseBool(value any) (bool, bool) {
	v, ok := value.(bool)
	return v, ok
}
