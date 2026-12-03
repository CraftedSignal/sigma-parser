package sigma

import (
	"strconv"
	"strings"
)

func buildExpression(node condNode, items map[string]*detectionItem, budgets ...*parseBudget) *Expression {
	return buildExpressionWithPrivate(node, items, false, budgets...)
}

func buildExpressionWithPrivate(node condNode, items map[string]*detectionItem, includePrivate bool, budgets ...*parseBudget) *Expression {
	b := budgetFrom(budgets)
	b.step(1)
	b.node(1)
	defer b.enter()()
	switch typedNode := node.(type) {
	case condNodeRef:
		item, ok := items[typedNode.name]
		if !ok {
			return nil
		}
		return cloneExpression(item.expr, b)
	case condNodeAnd:
		return expressionGroupWithPrivate(ExpressionAnd, typedNode.children, items, includePrivate, b)
	case condNodeOr:
		return expressionGroupWithPrivate(ExpressionOr, typedNode.children, items, includePrivate, b)
	case condNodeNot:
		child := buildExpressionWithPrivate(typedNode.child, items, includePrivate, b)
		if child == nil {
			return nil
		}
		return &Expression{Kind: ExpressionNot, Children: []*Expression{child}}
	case condNodeQuantifier:
		names := matchDetectionItemsWithPrivate(typedNode.pattern, items, includePrivate, b)
		b.node(len(names))
		children := make([]*Expression, 0, len(names))
		for _, name := range names {
			if child := cloneExpression(items[name].expr, b); child != nil {
				children = append(children, child)
			}
		}
		if len(children) == 0 {
			return nil
		}
		if typedNode.quantifier == "all" {
			return compactExpression(ExpressionAnd, children)
		}
		threshold, err := strconv.Atoi(typedNode.quantifier)
		if err != nil || threshold <= 0 {
			return nil
		}
		if threshold == 1 {
			return compactExpression(ExpressionOr, children)
		}
		if len(names) == 1 && !isWildcardPattern(typedNode.pattern) && len(items[names[0]].units) > 1 {
			// One named selection can never satisfy "N of" for N > 1, so count
			// its values instead: "2 of flags" means at least two of the
			// values listed under flags match.
			children = children[:0]
			for _, unit := range items[names[0]].units {
				children = append(children, cloneExpression(unit, b))
			}
		}
		return &Expression{Kind: ExpressionThreshold, Children: children, Threshold: threshold}
	default:
		return nil
	}
}

func validateExpression(expression *Expression, budgets ...*parseBudget) []string {
	b := budgetFrom(budgets)
	b.step(1)
	defer b.enter()()
	if expression == nil {
		return nil
	}
	var errors []string
	if expression.Kind == ExpressionThreshold && expression.Threshold > len(expression.Children) {
		errors = append(errors, "threshold requires more matching selections than the condition pattern provides")
	}
	for _, child := range expression.Children {
		errors = append(errors, validateExpression(child, b)...)
	}
	return errors
}

func expressionGroupWithPrivate(kind ExpressionKind, nodes []condNode, items map[string]*detectionItem, includePrivate bool, budgets ...*parseBudget) *Expression {
	b := budgetFrom(budgets)
	b.node(len(nodes))
	children := make([]*Expression, 0, len(nodes))
	for _, node := range nodes {
		child := buildExpressionWithPrivate(node, items, includePrivate, b)
		if child != nil {
			children = append(children, child)
		}
	}
	return compactExpression(kind, children)
}

func isWildcardPattern(pattern string) bool {
	return pattern == "them" || strings.Contains(pattern, "*")
}

func cloneExpression(expression *Expression, budgets ...*parseBudget) *Expression {
	b := budgetFrom(budgets)
	b.step(1)
	b.node(1)
	defer b.enter()()
	if expression == nil {
		return nil
	}
	clone := &Expression{Kind: expression.Kind, Threshold: expression.Threshold}
	if expression.Condition != nil {
		b.copyCondition(*expression.Condition)
		condition := *expression.Condition
		condition.BinaryValue = cloneBinaryOperand(condition.BinaryValue)
		condition.WildcardValue = cloneWildcardOperand(condition.WildcardValue)
		condition.Expansion = cloneExpansionOperand(condition.Expansion)
		condition.Alternatives = append([]string(nil), condition.Alternatives...)
		clone.Condition = &condition
	}
	for _, child := range expression.Children {
		clone.Children = append(clone.Children, cloneExpression(child, b))
	}
	return clone
}

func compactExpression(kind ExpressionKind, children []*Expression) *Expression {
	if len(children) == 0 {
		return nil
	}
	if len(children) == 1 {
		return children[0]
	}
	return &Expression{Kind: kind, Children: children}
}

// expressionResolutionIncomplete follows only the authored condition's references.
// Diagnostics from unused selectors cannot make a resolved predicate partial.
func expressionResolutionIncomplete(node condNode, items map[string]*detectionItem, b *parseBudget) bool {
	b.step(1)
	defer b.enter()()
	switch n := node.(type) {
	case condNodeRef:
		item := items[n.name]
		return item == nil || item.incomplete || item.expr == nil
	case condNodeQuantifier:
		names := matchDetectionItems(n.pattern, items, b)
		if len(names) == 0 {
			return true
		}
		for _, name := range names {
			b.step(1)
			if items[name].incomplete || items[name].expr == nil {
				return true
			}
		}
		return false
	case condNodeNot:
		return expressionResolutionIncomplete(n.child, items, b)
	case condNodeAnd:
		for _, child := range n.children {
			if expressionResolutionIncomplete(child, items, b) {
				return true
			}
		}
		return len(n.children) == 0
	case condNodeOr:
		for _, child := range n.children {
			if expressionResolutionIncomplete(child, items, b) {
				return true
			}
		}
		return len(n.children) == 0
	default:
		return true
	}
}
