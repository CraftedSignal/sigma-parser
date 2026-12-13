package sigma

import (
	"strconv"
	"strings"
)

// groupORConditions merges consecutive OR conditions on the same field and operator
// into a single Condition with Alternatives. Ported from spl-parser.
func groupORConditions(conditions []Condition, budgets ...*parseBudget) []Condition {
	b := budgetFrom(budgets)
	b.node(len(conditions))
	if len(conditions) == 0 {
		return conditions
	}

	result := make([]Condition, 0, len(conditions))

	for i := 0; i < len(conditions); i++ {
		b.step(1)
		cond := conditions[i]

		// Look ahead for OR conditions on the same field
		if i+1 < len(conditions) && conditions[i+1].LogicalOp == "OR" && sameConditionGroup(cond, conditions[i+1]) {
			alternatives := conditionAlternatives(cond, b)

			j := i + 1
			for j < len(conditions) {
				b.step(1)
				next := conditions[j]
				if next.LogicalOp == "OR" && sameConditionGroup(cond, next) {
					alternatives = append(alternatives, conditionAlternatives(next, b)...)
					j++
				} else {
					break
				}
			}

			if len(alternatives) > 1 {
				b.node(len(alternatives))
				cond.Alternatives = deduplicateStrings(alternatives)
				result = append(result, cond)
				i = j - 1
				continue
			}
		}

		result = append(result, cond)
	}

	return result
}

// groupORConditionsForExpression applies the legacy alternative projection
// only when the OR-connected leaves are in the same OR-only expression region.
// Leaves separated by AND, NOT, or a threshold remain independent even when
// their flat LogicalOp values happen to look adjacent.
func groupORConditionsForExpression(conditions []Condition, expression *Expression, budgets ...*parseBudget) ([]Condition, bool) {
	b := budgetFrom(budgets)
	regions, nestedOR, compoundRisk := expressionORRegions(expression, b)
	warn := expressionHasThreshold(expression, b)
	warn = warn || compoundRisk
	if len(regions) != len(conditions) {
		// If the expression and compatibility projection cannot be aligned, do
		// not make a semantic merge from the lossy projection.
		return conditions, warn
	}
	if len(conditions) == 0 {
		return conditions, false
	}

	result := make([]Condition, 0, len(conditions))
	warn = warn || hasUnrepresentedGroupedOR(conditions, regions, nestedOR, b)
	for i := 0; i < len(conditions); i++ {
		b.step(1)
		cond := conditions[i]
		if i+1 >= len(conditions) || conditions[i+1].LogicalOp != "OR" || !sameConditionGroup(cond, conditions[i+1]) {
			result = append(result, cond)
			continue
		}
		if regions[i] == 0 || regions[i] != regions[i+1] {
			warn = true
			result = append(result, cond)
			continue
		}

		alternatives := conditionAlternatives(cond, b)
		j := i + 1
		for j < len(conditions) {
			b.step(1)
			next := conditions[j]
			if next.LogicalOp != "OR" || regions[j] != regions[i] || !sameConditionGroup(cond, next) {
				if next.LogicalOp == "OR" && sameConditionGroup(cond, next) {
					warn = true
				}
				break
			}
			alternatives = append(alternatives, conditionAlternatives(next, b)...)
			j++
		}
		if len(alternatives) > 1 {
			b.node(len(alternatives))
			cond.Alternatives = deduplicateStrings(alternatives)
			result = append(result, cond)
			i = j - 1
			continue
		}
		result = append(result, cond)
	}
	return result, warn
}

func expressionORRegions(expression *Expression, budgets ...*parseBudget) ([]int, []bool, bool) {
	b := budgetFrom(budgets)
	var regions []int
	var nestedOR []bool
	regionID := 0
	compoundRisk := false
	var walk func(*Expression, int, bool, bool, bool, bool)
	walk = func(node *Expression, inheritedRegion int, grouped, negated, underAND, activeOR bool) {
		b.step(1)
		if node == nil {
			return
		}
		defer b.enter()()
		if node.Kind == ExpressionCondition {
			b.node(1)
			regions = append(regions, inheritedRegion)
			nestedOR = append(nestedOR, grouped)
			return
		}
		if node.Kind == ExpressionNot {
			for _, child := range node.Children {
				b.step(1)
				walk(child, inheritedRegion, grouped, !negated, underAND, activeOR)
			}
			return
		}
		if node.Kind == ExpressionThreshold {
			// Threshold predicates cannot be represented by the flat projection.
			for _, child := range node.Children {
				b.step(1)
				walk(child, 0, true, negated, false, false)
			}
			return
		}
		effectiveOR := (node.Kind == ExpressionOr) != negated
		childRegion := 0
		childGrouped := true
		if effectiveOR {
			childRegion = inheritedRegion
			if childRegion == 0 {
				regionID++
				childRegion = regionID
			}
			childGrouped = grouped
		}
		// Unary Boolean wrappers are transparent to this independent risk signal.
		meaningful := 0
		for _, child := range node.Children {
			b.step(1)
			if child != nil {
				meaningful++
				if meaningful == 2 {
					break
				}
			}
		}
		childUnderAND, childActiveOR := underAND, activeOR
		if meaningful >= 2 {
			if effectiveOR {
				childActiveOR = activeOR || underAND
			} else {
				compoundRisk = compoundRisk || activeOR
				childUnderAND, childActiveOR = true, false
			}
		}
		for _, child := range node.Children {
			b.step(1)
			walk(child, childRegion, childGrouped, negated, childUnderAND, childActiveOR)
		}
	}
	walk(expression, 0, false, false, false, false)
	return regions, nestedOR, compoundRisk
}

func hasUnrepresentedGroupedOR(conditions []Condition, regions []int, nestedOR []bool, budgets ...*parseBudget) bool {
	b := budgetFrom(budgets)
	for first := 0; first < len(regions); {
		b.step(1)
		region := regions[first]
		if region == 0 || !nestedOR[first] {
			first++
			continue
		}
		last := first + 1
		for last < len(regions) && regions[last] == region {
			b.step(1)
			last++
		}
		if last-first > 1 {
			mergeable := true
			for current := first + 1; current < last; current++ {
				b.step(1)
				if conditions[current].LogicalOp != "OR" || !sameConditionGroup(conditions[first], conditions[current]) {
					mergeable = false
					break
				}
			}
			if !mergeable {
				return true
			}
		}
		first = last
	}
	return false
}

func expressionHasThreshold(expression *Expression, budgets ...*parseBudget) bool {
	b := budgetFrom(budgets)
	b.step(1)
	if expression == nil {
		return false
	}
	defer b.enter()()
	if expression.Kind == ExpressionThreshold {
		return true
	}
	for _, child := range expression.Children {
		b.step(1)
		if expressionHasThreshold(child, b) {
			return true
		}
	}
	return false
}

// comparisonOperators are ordering operators for which OR-runs must NOT be
// folded into Alternatives: `f > a OR f > b` is not a membership test over
// {a, b}, so merging would silently drop a bound (and, because the merge is
// position-dependent, make extraction non-deterministic).
var comparisonOperators = map[string]bool{">": true, ">=": true, "<": true, "<=": true}

// conditionIdentity holds all non-operand leaf metadata. LogicalOp is a
// connection in the legacy flat projection, not part of a predicate's identity.
// Field identities retain their authored case, independently of value matching.
type conditionIdentity struct {
	Field, Operator, ValueReference, DatePart, SourceField, NumberText, BoolValue      string
	Negated, CaseSensitive, Multiline, DotAll, RequiresExpansion, IsComputed, NullTest bool
	BinaryData, BinaryOperator, BinaryTransforms, BinaryTokens                         string
	WildcardIdentity                                                                   string
	HasWildcard                                                                        bool
	HasBinary                                                                          bool
	ExpansionIdentity                                                                  string
	HasExpansion                                                                       bool
	PipeStage                                                                          int
}

func metadataIdentity(c Condition) conditionIdentity {
	identity := conditionIdentity{NumberText: c.NumberText, BoolValue: c.BoolValue, Field: c.Field, Operator: c.Operator, ValueReference: c.ValueReference,
		DatePart: c.DatePart, SourceField: c.SourceField, Negated: c.Negated,
		CaseSensitive: c.CaseSensitive, Multiline: c.Multiline, DotAll: c.DotAll,
		RequiresExpansion: c.RequiresExpansion, IsComputed: c.IsComputed, NullTest: c.NullTest, PipeStage: c.PipeStage}
	if c.BinaryValue != nil {
		identity.HasBinary = true
		identity.BinaryTokens = binaryTokenIdentity(c.BinaryValue.Tokens)
		identity.BinaryData, identity.BinaryOperator, identity.BinaryTransforms = c.BinaryValue.Base64, c.BinaryValue.Operator, c.BinaryValue.Transforms
	}
	return identity
}

// sameConditionGroup reports whether b, linked to a by OR, can join a's
// Alternatives. A negated condition's Alternatives mean that none of them
// match, so NOT x OR NOT y cannot become one negated condition.
func sameConditionGroup(a, b Condition) bool {
	ak, aok := alternativeKey(a)
	bk, bok := alternativeKey(b)
	if !aok || !bok || a.Negated || ak.Field != bk.Field {
		return false
	}
	ak.Field, bk.Field = "", ""
	return ak == bk
}

func conditionAlternatives(cond Condition, budgets ...*parseBudget) []string {
	b := budgetFrom(budgets)
	b.node(1 + len(cond.Alternatives))
	if len(cond.Alternatives) > 0 {
		return append([]string(nil), cond.Alternatives...)
	}
	return []string{cond.Value}
}

// deduplicateConditions removes duplicate conditions by field+operator+value.
func deduplicateConditions(conditions []Condition, budgets ...*parseBudget) []Condition {
	result, _ := deduplicateConditionsWithWarning(conditions, budgets...)
	return result
}

// Duplicate removal is safe for a homogeneous AND or OR, but in a mixed
// projection a repeated leaf can bridge groups and its removal can alter the
// represented formula. Keep the compatibility projection and warn callers.
func deduplicateConditionsWithWarning(conditions []Condition, budgets ...*parseBudget) ([]Condition, bool) {
	b := budgetFrom(budgets)
	b.node(2 * len(conditions))
	if len(conditions) == 0 {
		return conditions, false
	}

	seen := make(map[conditionKey]bool)
	result := make([]Condition, 0, len(conditions))
	var hasAnd, hasOr, duplicate bool

	for _, cond := range conditions {
		b.step(1)
		hasAnd = hasAnd || cond.LogicalOp == "AND"
		hasOr = hasOr || cond.LogicalOp == "OR"
		key := conditionDedupKey(cond, b)
		if !seen[key] {
			seen[key] = true
			result = append(result, cond)
		} else {
			duplicate = true
		}
	}

	return result, duplicate && hasAnd && hasOr
}

type conditionKey struct {
	Metadata            conditionIdentity
	Value, Alternatives string
}

// Length-prefixed alternatives preserve embedded separators, including NUL.
func conditionDedupKey(cond Condition, budgets ...*parseBudget) conditionKey {
	b := budgetFrom(budgets)
	if cond.BinaryValue != nil {
		for _, token := range cond.BinaryValue.Tokens {
			b.step(len(token.Kind) + len(token.Base64) + 1)
			b.output(len(token.Kind) + len(token.Base64) + 48)
		}
	}
	metadata := metadataIdentity(cond)
	if cond.Expansion != nil {
		metadata.HasExpansion = true
		metadata.ExpansionIdentity = expansionIdentity(cond.Expansion, b)
	}
	if cond.WildcardValue != nil {
		metadata.HasWildcard = true
		metadata.WildcardIdentity = wildcardIdentity(cond.WildcardValue, b)
	}
	if cond.BinaryValue != nil {
		b.step(len(cond.BinaryValue.Base64) + len(cond.BinaryValue.Operator) + len(cond.BinaryValue.Transforms))
	}
	b.step(len(cond.NumberText) + len(cond.BoolValue) + len(cond.Field) + len(cond.Value) + len(cond.Operator) + len(cond.ValueReference) + len(cond.DatePart) + len(cond.SourceField) + 1)
	var alternatives strings.Builder
	for _, value := range cond.Alternatives {
		b.step(len(value) + 1)
		b.output(len(value) + 24) // decimal length, separator, and value before allocation
		alternatives.WriteString(strconv.Itoa(len(value)))
		alternatives.WriteByte(':')
		alternatives.WriteString(value)
	}
	value := cond.Value
	if cond.NumberText != "" || cond.BinaryValue != nil || cond.WildcardValue != nil {
		value = ""
	} // exact numeric magnitude owns operand identity
	return conditionKey{Metadata: metadata, Value: value, Alternatives: alternatives.String()}
}
