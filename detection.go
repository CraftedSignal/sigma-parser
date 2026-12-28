package sigma

// detectionItem holds the resolved match logic of a named search identifier.
type detectionItem struct {
	incomplete bool
	name       string
	expr       *Expression   // lossless match logic
	conditions []Condition   // flat view of expr for legacy consumers
	isKeyword  bool          // every successfully resolved predicate is unfielded
	units      []*Expression // per-value logic of single-field or keyword-list items, for "N of" thresholds
}

// resolveDetectionItems resolves every search identifier of a detection block
// (everything except "condition" and "timeframe").
func resolveDetectionItems(detection orderedMap, budgets ...*parseBudget) (map[string]*detectionItem, []string, bool) {
	b := budgetFrom(budgets)
	b.node(len(detection))
	items := make(map[string]*detectionItem)
	var errors []string
	detectionKeyTypesRejected := false
	for _, entry := range detection {
		b.step(1)
		if entry.keyTag != "!!str" || entry.keyTagConflict {
			detectionKeyTypesRejected = true
			errors = append(errors, b.formatError("detection selector %q must be an unambiguous YAML string", entry.key))
			continue
		}
		if entry.key == "condition" || entry.key == "timeframe" {
			continue
		}
		item, errs := resolveDetectionEntry(entry.key, entry.value, b)
		items[entry.key] = item
		errors = append(errors, errs...)
	}
	return items, errors, detectionKeyTypesRejected
}

// resolveDetectionEntry resolves one search identifier: a map of fields
// (ANDed), a list of maps (ORed), or keywords (a list or a plain value).
func resolveDetectionEntry(name string, raw any, budgets ...*parseBudget) (*detectionItem, []string) {
	b := budgetFrom(budgets)
	b.step(1)
	item := &detectionItem{name: name}
	var errs []string
	switch v := raw.(type) {
	case orderedMap:
		item.expr, item.units, errs = resolveFieldMap(v, b)
	case []any:
		item.expr, item.isKeyword, item.units, errs = resolveListWithUnits(v, b)
	case nil:
		errs = []string{b.formatError("detection '%s' is empty", name)}
	default:
		item.isKeyword = true
		item.expr, item.units, errs = fieldExpression("", raw, b)
	}
	item.incomplete = len(errs) != 0 || item.expr == nil
	item.conditions = flattenExpression(item.expr, false, b)
	// Keyword status describes the resolved predicate, including modifier-only
	// mappings such as Sigma's '|all' keyword-AND example and lists of them.
	// A named-field member makes the entire selection mixed rather than keyword.
	item.isKeyword = len(errs) == 0 && len(item.conditions) > 0
	for _, condition := range item.conditions {
		b.step(1)
		if condition.Field != "" {
			item.isKeyword = false
			break
		}
	}
	return item, errs
}

// resolveFieldMap ANDs the fields of a map in their authored order.
func resolveFieldMap(m orderedMap, budgets ...*parseBudget) (*Expression, []*Expression, []string) {
	b := budgetFrom(budgets)
	b.node(len(m))
	if len(m) == 0 {
		return nil, nil, []string{b.formatError("empty detection mapping is not a Sigma selection")}
	}
	children := make([]*Expression, 0, len(m))
	var units []*Expression
	var errs []string
	for _, entry := range m {
		b.step(1)
		if entry.keyTag != "" && entry.keyTag != "!!str" || entry.keyTagConflict {
			errs = append(errs, b.formatError("field name %q must be an unambiguous YAML string", entry.key))
			continue
		}
		if entry.key == "" {
			errs = append(errs, b.formatError("field name cannot be empty"))
			continue
		}
		expr, fieldUnits, fieldErrs := fieldExpression(entry.key, entry.value, b)
		errs = append(errs, fieldErrs...)
		if expr != nil {
			children = append(children, expr)
		}
		if len(m) == 1 {
			units = fieldUnits
		}
	}
	return compactExpression(ExpressionAnd, children), units, errs
}

// resolveList ORs detection members, retaining the compact all-keyword path.
func resolveList(list []any, budgets ...*parseBudget) (*Expression, bool, []string) {
	expr, isKeyword, _, errs := resolveListWithUnits(list, budgets...)
	return expr, isKeyword, errs
}

func resolveListWithUnits(list []any, budgets ...*parseBudget) (*Expression, bool, []*Expression, []string) {
	b := budgetFrom(budgets)
	b.node(len(list))
	if len(list) == 0 {
		return nil, false, nil, []string{b.formatError("empty detection list is not a Sigma selection")}
	}
	hasMap := false
	for _, element := range list {
		b.step(1)
		if _, ok := element.(orderedMap); ok {
			hasMap = true
			break
		}
	}
	if !hasMap {
		expr, units, errs := fieldExpression("", list, b)
		return expr, true, units, errs
	}
	children := make([]*Expression, 0, len(list))
	var errs []string
	for _, element := range list {
		b.step(1)
		var expr *Expression
		var memberErrs []string
		switch member := element.(type) {
		case orderedMap:
			expr, _, memberErrs = resolveFieldMap(member, b)
		case []any:
			memberErrs = []string{b.formatError("nested detection list is not a valid Sigma selection")}
		case nil:
			memberErrs = []string{b.formatError("field %q: null is not allowed in a value list", "")}
		default:
			expr, _, memberErrs = fieldExpression("", member, b)
		}
		errs = append(errs, memberErrs...)
		if expr != nil {
			children = append(children, expr)
		}
	}
	return compactExpression(ExpressionOr, children), false, nil, errs
}

// isNestedValue reports a mapping, or a list holding mappings or lists. Sigma
// values are scalars or flat scalar lists, so these cannot be matched.
func isNestedValue(raw any) bool {
	switch value := raw.(type) {
	case orderedMap:
		return true
	case []any:
		for _, item := range value {
			switch item.(type) {
			case orderedMap, []any:
				return true
			}
		}
	}
	return false
}

// flattenExpression lists an expression's conditions with the logical
// operator linking each to the previous one, pushing negation down with De
// Morgan's laws. Grouping is lost; Expression carries the exact logic.
func flattenExpression(expression *Expression, negated bool, budgets ...*parseBudget) []Condition {
	b := budgetFrom(budgets)
	b.step(1)
	defer b.enter()()
	if expression == nil {
		return nil
	}
	switch expression.Kind {
	case ExpressionCondition:
		if expression.Condition == nil {
			return nil
		}
		condition := *expression.Condition
		b.copyCondition(condition)
		condition.BinaryValue = cloneBinaryOperand(condition.BinaryValue)
		condition.WildcardValue = cloneWildcardOperand(condition.WildcardValue)
		condition.Expansion = cloneExpansionOperand(condition.Expansion)
		condition.LogicalOp = ""
		if negated {
			condition.Negated = !condition.Negated
		}
		return []Condition{condition}
	case ExpressionNot:
		var out []Condition
		for _, child := range expression.Children {
			conditions := flattenExpression(child, !negated, b)
			b.node(len(conditions))
			out = append(out, conditions...)
		}
		return out
	}
	operator := "OR"
	if (expression.Kind == ExpressionAnd) != negated {
		operator = "AND"
	}
	var out []Condition
	for _, child := range expression.Children {
		conditions := flattenExpression(child, negated, b)
		if len(out) > 0 && len(conditions) > 0 {
			conditions[0].LogicalOp = operator
		}
		b.node(len(conditions))
		out = append(out, conditions...)
	}
	return out
}
