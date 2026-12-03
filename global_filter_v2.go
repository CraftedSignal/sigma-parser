package sigma

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// GlobalFilterV2 is an unapplied filter document. Rules are exact unresolved
// references; RulesScalar preserves authored scalar targets. AnyRule summarizes
// pySigma applicability for scalar any (case-insensitive) and empty lists;
// this representation never applies a filter.
// Expression has the authored condition's polarity; no negation is implied.
// ConditionMode records the filter-selector policy used to resolve Expression.
type GlobalFilterV2 struct {
	Title, ID, Description, Date, Modified, Taxonomy string
	Name, Author                                     string  `json:",omitempty"`
	License                                          *string `json:",omitempty"`
	References, Tags                                 []string
	RulesScalar                                      *string `json:",omitempty"`
	LogSource                                        map[string]string
	Rules                                            []string
	AnyRule                                          bool
	Condition                                        string
	ConditionMode                                    GlobalFilterConditionMode
	Selections                                       []GlobalFilterSelectionV2
	Expression                                       *Expression
}

// GlobalFilterSelectionV2 retains a named selection independently of the
// complete filter expression, including selections not referenced by it.
type GlobalFilterSelectionV2 struct {
	Name       string
	Expression *Expression
}

func isGlobalFilterDocument(document orderedMap) bool {
	_, ok := document.get("filter")
	return ok
}

const globalFilterLegacyError = "global filter documents require the opt-in ExtractFileV2 API"

func parseGlobalFilterV2(document orderedMap, b *parseBudget) (*GlobalFilterV2, []string) {
	fail := func(message string) (*GlobalFilterV2, []string) {
		return nil, []string{b.formatError("global filter: %s", message)}
	}
	b.node(1)
	out := &GlobalFilterV2{ConditionMode: b.globalFilterConditionMode}
	for _, entry := range document {
		b.step(1)
		if entry.keyTag != "!!str" || entry.keyTagConflict {
			return fail("metadata keys must be strings")
		}
		switch entry.key {
		case "title", "id", "name", "author", "description", "date", "modified", "taxonomy":
			text, ok := entry.value.(string)
			date := entry.key == "date" || entry.key == "modified"
			tagOK := entry.valueTag == "!!str" || date && entry.valueTag == "!!timestamp"
			if !ok || !tagOK {
				return fail("metadata values must be strings")
			}
			b.step(len(text) + 1)
			b.output(len(text))
			switch entry.key {
			case "title":
				if strings.TrimSpace(text) == "" || utf8.RuneCountInString(text) > 256 {
					return fail("title must contain 1 to 256 characters")
				}
				out.Title = text
			case "id":
				out.ID = text
			case "name":
				out.Name = text
			case "author":
				out.Author = text
			case "description":
				if utf8.RuneCountInString(text) > 65535 {
					return fail("description exceeds 65535 characters")
				}
				out.Description = text
			case "taxonomy":
				if utf8.RuneCountInString(text) > 256 {
					return fail("taxonomy exceeds 256 characters")
				}
				out.Taxonomy = text
			case "date", "modified":
				if _, err := time.Parse("2006-01-02", text); err != nil {
					return fail("date and modified must use YYYY-MM-DD")
				}
				if entry.key == "date" {
					out.Date = text
				} else {
					out.Modified = text
				}
			}
		case "license":
			text, ok := entry.value.(string)
			if !ok || entry.valueTag != "!!str" || entry.valueTagConflict {
				return fail("license must be a string")
			}
			b.step(len(text) + 1)
			b.node(1)
			b.output(len(text))
			out.License = &text
		case "references", "tags":
			values, ok := entry.value.([]any)
			if !ok || entry.valueTag != "!!seq" || entry.valueTagConflict || len(entry.sequenceTags) != len(values) {
				return fail(entry.key + " must be a string list")
			}
			b.node(1 + len(values))
			b.output(2 + len(values)*2)
			list := make([]string, 0, len(values))
			for i, raw := range values {
				b.step(1)
				text, ok := raw.(string)
				if !ok || entry.sequenceTags[i] != "!!str" {
					return fail(entry.key + " entries must be strings")
				}
				b.step(len(text) + 1)
				b.output(len(text))
				list = append(list, text)
			}
			if entry.key == "references" {
				out.References = list
			} else {
				out.Tags = list
			}
		case "logsource":
			source, ok := entry.value.(orderedMap)
			if !ok || entry.valueTag != "!!map" || entry.valueTagConflict {
				return fail("logsource must be a mapping")
			}
			b.node(len(source))
			out.LogSource = make(map[string]string, len(source))
			for _, attribute := range source {
				b.step(1)
				value, ok := attribute.value.(string)
				if attribute.keyTag != "!!str" || attribute.keyTagConflict || !ok || attribute.valueTag != "!!str" {
					return fail("logsource attributes must have string keys and values")
				}
				b.output(len(attribute.key) + len(value))
				out.LogSource[attribute.key] = value
			}
		case "filter":
			if _, ok := entry.value.(orderedMap); !ok || entry.valueTag != "!!map" || entry.valueTagConflict {
				return fail("filter must be a mapping")
			}
		default:
			return fail("unsupported metadata field " + entry.key)
		}
	}
	if out.Title == "" || out.LogSource == nil {
		return fail("title and logsource are required")
	}
	bodyValue, _ := document.get("filter")
	body := bodyValue.(orderedMap)
	targets, ok := body.entry("rules")
	if !ok || targets.keyTag != "!!str" || targets.keyTagConflict {
		return fail("rules are required")
	}
	switch value := targets.value.(type) {
	case string:
		if targets.valueTag != "!!str" || strings.TrimSpace(value) == "" {
			return fail("rules must be a nonempty string reference or a string list")
		}
		b.step(len(value) + 1)
		b.node(1)
		b.output(len(value))
		out.RulesScalar = &value
		out.AnyRule = strings.EqualFold(value, "any")
		if !out.AnyRule {
			b.node(1)
			b.output(len(value))
			out.Rules = []string{value}
		}
	case []any:
		if targets.valueTag != "!!seq" || targets.valueTagConflict {
			return fail("rules must be a string list")
		}
		b.node(2 * len(value))
		out.Rules = make([]string, 0, len(value))
		out.AnyRule = len(value) == 0
		seen := make(map[string]bool, len(value))
		for i, raw := range value {
			b.step(1)
			name, ok := raw.(string)
			if !ok || i >= len(targets.sequenceTags) || targets.sequenceTags[i] != "!!str" {
				return fail("rule references must be strings")
			}
			b.step(len(name))
			if strings.TrimSpace(name) == "" || seen[name] {
				return fail("rule references must be nonempty and unique")
			}
			seen[name] = true
			b.output(len(name))
			out.Rules = append(out.Rules, name)
		}
	default:
		return fail("rules must be a nonempty string reference or a string list")
	}
	condition, ok := body.entry("condition")
	if !ok || condition.keyTag != "!!str" || condition.keyTagConflict || condition.valueTag != "!!str" {
		return fail("condition must be a string")
	}
	out.Condition, ok = condition.value.(string)
	if !ok {
		return fail("condition must be a string")
	}
	b.output(len(out.Condition))
	b.node(2 * len(body))
	items := make(map[string]*detectionItem, len(body))
	out.Selections = make([]GlobalFilterSelectionV2, 0, len(body))
	for _, entry := range body {
		b.step(1)
		if entry.keyTag != "!!str" || entry.keyTagConflict {
			return fail("filter keys must be strings")
		}
		if entry.key == "rules" || entry.key == "condition" {
			continue
		}
		switch entry.value.(type) {
		case orderedMap:
			if entry.valueTag != "!!map" {
				return fail("selection mappings must have a map tag")
			}
		case []any:
			if entry.valueTag != "!!seq" {
				return fail("selection lists must have a sequence tag")
			}
		default:
			return fail("selections must be mappings or lists")
		}
		item, errs := resolveDetectionEntry(entry.key, entry.value, b)
		if len(errs) > 0 {
			return nil, errs
		}
		if item.expr == nil {
			return fail("selection has no expression")
		}
		items[entry.key] = item
		b.output(len(entry.key))
		out.Selections = append(out.Selections, GlobalFilterSelectionV2{Name: entry.key, Expression: cloneExpression(item.expr, b)})
	}
	if len(items) == 0 {
		return fail("at least one named selection is required")
	}
	ast, aggregation, errs := parseConditionExpr(out.Condition, b)
	if aggregation != "" {
		return fail("condition aggregations are unsupported")
	}
	if len(errs) > 0 {
		return nil, errs
	}
	if ast == nil {
		return fail("condition is empty")
	}
	includePrivate := out.ConditionMode == GlobalFilterConditionModePySigma
	if errs = conditionReferenceErrorsWithPrivate(ast, items, includePrivate, b); len(errs) > 0 {
		return nil, errs
	}
	out.Expression = buildExpressionWithPrivate(ast, items, includePrivate, b)
	if errs = validateExpression(out.Expression, b); len(errs) > 0 {
		return nil, errs
	}
	if out.Expression == nil {
		return fail("condition has no expression")
	}
	if conditionHasPrivateSelectorDifference(ast, items, b) {
		warning := fmt.Sprintf("global filter %q: condition quantifiers can resolve underscore-prefixed selections differently in legacy and pySigma modes; Expression uses %s mode", out.Title, out.ConditionMode)
		b.step(1)
		b.node(1)
		b.output(len(warning))
		b.globalFilterWarnings = append(b.globalFilterWarnings, warning)
	}
	for _, warning := range singletonAllWarnings(body, b) {
		warning = fmt.Sprintf("global filter %q: %s", out.Title, warning)
		b.step(1)
		b.node(1)
		b.output(len(warning))
		b.globalFilterWarnings = append(b.globalFilterWarnings, warning)
	}
	return out, nil
}

func conditionHasPrivateSelectorDifference(node condNode, items map[string]*detectionItem, budgets ...*parseBudget) bool {
	b := budgetFrom(budgets)
	hasPrivate := false
	for name := range items {
		b.step(len(name) + 1)
		if strings.HasPrefix(name, "_") {
			hasPrivate = true
		}
	}
	if !hasPrivate {
		return false
	}
	return conditionHasPrivateSelectorDifferenceNode(node, items, b)
}

func conditionHasPrivateSelectorDifferenceNode(node condNode, items map[string]*detectionItem, budgets ...*parseBudget) bool {
	b := budgetFrom(budgets)
	b.step(1)
	defer b.enter()()
	switch n := node.(type) {
	case condNodeQuantifier:
		found := false
		for name := range items {
			b.step(b.product(len(n.pattern)+1, len(name)+1, b.limits.work-b.work, "work"))
			if strings.HasPrefix(name, "_") && !strings.HasPrefix(n.pattern, "_") && selectorMatches(n.pattern, name) {
				found = true
			}
		}
		return found
	case condNodeAnd:
		return childHasPrivateSelectorDifference(n.children, items, b)
	case condNodeOr:
		return childHasPrivateSelectorDifference(n.children, items, b)
	case condNodeNot:
		return conditionHasPrivateSelectorDifferenceNode(n.child, items, b)
	}
	return false
}

func childHasPrivateSelectorDifference(children []condNode, items map[string]*detectionItem, budgets ...*parseBudget) bool {
	b := budgetFrom(budgets)
	for _, child := range children {
		if conditionHasPrivateSelectorDifferenceNode(child, items, b) {
			return true
		}
	}
	return false
}

func (b *parseBudget) globalFilterOutput(filter *GlobalFilterV2) {
	b.step(1)
	b.node(1 + len(filter.LogSource) + len(filter.Selections))
	b.output(len(filter.Name) + len(filter.Author) + len(filter.Title) + len(filter.ID) + len(filter.Description) + len(filter.Date) + len(filter.Modified) + len(filter.Taxonomy) + len(filter.Condition) + len(filter.ConditionMode))
	if filter.RulesScalar != nil {
		b.node(1)
		b.output(len(*filter.RulesScalar))
	}
	b.stringsOutput(filter.Rules)
	for key, value := range filter.LogSource {
		b.step(1)
		b.output(len(key) + len(value))
	}
	for _, selection := range filter.Selections {
		b.step(1)
		b.output(len(selection.Name))
		b.expressionOutput(selection.Expression)
	}
	b.expressionOutput(filter.Expression)
}
