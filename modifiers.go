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
	budget          *parseBudget
	field           string
	kind            valueKind
	compare         string // ">", ">=", "<" or "<=" for kindCompare
	datePart        string // minute, hour, day, week, month or year
	steps           []string
	openStart       bool // contains or endswith applies
	openEnd         bool // contains or startswith applies
	cased           bool
	reFlagI         bool
	reFlagM         bool
	reFlagS         bool
	allOf           bool
	negated         bool
	expand          bool
	expandStepIndex int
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
	spec := fieldSpec{field: parts[0], budget: b, expandStepIndex: -1}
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
			if !plain || spec.datePart != "" {
				fail("%s modifier needs a plain date value", modifier)
			}
			spec.datePart = modifier
		case modifier == "exists":
			if index > 0 || len(parts) > 2 {
				fail("exists modifier cannot be combined with other modifiers")
			}
			spec.kind = kindExists
		case modifier == "fieldref":
			// A reference may follow a comparison (gt|fieldref) or a match
			// position (endswith|fieldref, the same as fieldref|endswith).
			positioned := spec.kind == kindString && spec.datePart == "" && onlyPositionSteps(spec.steps)
			if !positioned && (spec.kind != kindCompare || spec.datePart != "") {
				fail("fieldref modifier only applies to an unmodified value")
			}
			spec.kind = kindFieldRef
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
		case modifier == "cased":
			if spec.kind != kindString && spec.kind != kindFieldRef {
				fail("cased modifier needs a string value")
			}
			spec.cased = true
		case modifier == "all":
			spec.allOf = true
		case modifier == "neq":
			spec.negated = true
		case modifier == "expand":
			if (spec.kind != kindString && spec.kind != kindRegex) || spec.datePart != "" {
				fail("expand requires a string or regular expression")
			}
			if !spec.expand {
				spec.expandStepIndex = len(spec.steps)
			}
			spec.expand = true
		default:
			fail("unsupported modifier %q", raw)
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

// expansionPlaceholders recognizes Sigma's percent-delimited placeholders.
func expansionPlaceholders(value string) []string {
	var placeholders []string
	for i := 0; i < len(value); {
		if value[i] != '%' {
			i++
			continue
		}
		if isEscapedPercent(value, i) {
			i++
			continue
		}
		end := i + 1
		for end < len(value) && (value[end] != '%' || isEscapedPercent(value, end)) {
			end++
		}
		if end == len(value) || end == i+1 {
			i++
			continue
		}
		name := value[i+1 : end]
		if !strings.ContainsAny(name, `\%`) {
			placeholders = append(placeholders, value[i:end+1])
			i = end + 1
			continue
		}
		// Match SigmaString.insert_placeholders: an invalid opening percent is
		// literal, and scanning resumes at the next character so a later percent
		// can still begin a valid placeholder.
		i++
	}
	return placeholders
}

func isEscapedPercent(value string, index int) bool {
	backslashes := 0
	for i := index - 1; i >= 0 && value[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 1
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func sigmaStringExpansionPlaceholders(value sigmaString) []string {
	var placeholders []string
	for _, part := range value {
		if part.wildcard == 0 {
			placeholders = append(placeholders, expansionPlaceholders(part.text)...)
		}
	}
	return placeholders
}

func authoredExpansionPlaceholders(value string, kind valueKind) []string {
	if kind == kindString {
		return sigmaStringExpansionPlaceholders(parseSigmaString(value))
	}
	return expansionPlaceholders(value)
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
	text := formatScalar(value)
	b.step(len(text))
	b.output(len(text))
	base := Condition{Field: spec.field, CaseSensitive: spec.cased, RequiresExpansion: spec.expand, DatePart: spec.datePart}
	expectedPlaceholders := authoredExpansionPlaceholders(text, spec.kind)
	base.RequiresExpansion = spec.expand && len(expectedPlaceholders) > 0
	base.NumberText = spec.numericOperandText(value)
	base.BoolValue = spec.booleanOperandText(value)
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
	binary := false
	expandedAtBoundary := false
	expansionMarkerRemains := false
	applyExpansionBoundary := func() string {
		expandedAtBoundary = true
		if len(expectedPlaceholders) == 0 {
			return ""
		}
		base.RequiresExpansion = false
		placeholderState := -1
		for _, variant := range variants {
			length := 0
			for _, part := range variant {
				length += len(part.text)
			}
			b.step(length)
			actual := sigmaStringExpansionPlaceholders(variant)
			if len(actual) == 0 {
				if placeholderState == 1 {
					return "a value-transform modifier produced inconsistent expansion placeholders"
				}
				placeholderState = 0
				continue
			}
			if !sameStrings(actual, expectedPlaceholders) {
				return "a value-transform modifier changed an expansion placeholder before expand"
			}
			if placeholderState == 0 {
				return "a value-transform modifier produced inconsistent expansion placeholders"
			}
			placeholderState = 1
			expansionMarkerRemains = true
			base.RequiresExpansion = true
		}
		return ""
	}
	for index, step := range spec.steps {
		if spec.expand && !expandedAtBoundary && index == spec.expandStepIndex {
			if message := applyExpansionBoundary(); message != "" {
				return nil, []string{b.formatError("field %q: %s", spec.field, message)}
			}
		}
		if expandedAtBoundary && expansionMarkerRemains && valueTransforms[step] {
			return nil, []string{b.formatError("field %q: expand cannot precede a value-transform modifier when the operand contains a placeholder", spec.field)}
		}
		next, err := applyStringStep(step, variants, b)
		if err != "" {
			return nil, []string{b.formatError("field %q: %s", spec.field, err)}
		}
		variants = next
		switch step {
		case "utf16le", "utf16be", "utf16":
			binary = true
		case "base64", "base64offset":
			binary = false
		}
	}
	if spec.expand && !expandedAtBoundary {
		if message := applyExpansionBoundary(); message != "" {
			return nil, []string{b.formatError("field %q: %s", spec.field, message)}
		}
	}
	b.node(len(variants))
	if len(variants) > b.limits.conditions-b.conditions {
		b.fail("conditions", b.limits.conditions)
	}
	leaves = make([]Condition, 0, len(variants))
	for _, variant := range variants {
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
		if binary {
			leaf.BinaryValue = binaryOperand(variant, positionOperator(spec.openStart, spec.openEnd), spec.steps, b)
		}
		leaf.Operator, leaf.Value = stringMatch(variant)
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
		if variant.hasWildcards() {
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
		if (step == "utf16le" || step == "utf16be" || step == "utf16") && !utf8.ValidString(literal) {
			return nil, step + " requires valid UTF-8 text before Unicode re-encoding"
		}
		switch step {
		case "utf16le":
			out = append(out, literalString(encodeUTF16LE(literal)))
		case "utf16be":
			out = append(out, literalString(encodeUTF16BE(literal)))
		case "utf16":
			out = append(out, literalString("\xff\xfe"+encodeUTF16LE(literal)))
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
	if c.WildcardValue != nil || c.BinaryValue != nil || c.NumberText != "" || c.BoolValue != "" || comparisonOperators[c.Operator] || c.Operator == "exists" || c.ValueReference != "" {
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

func parseBool(value any) (bool, bool) {
	v, ok := value.(bool)
	return v, ok
}
