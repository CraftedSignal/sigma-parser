package sigma

import (
	"context"
	"fmt"
	"strings"
	"time"
)

var (
	maxParseTime = 5 * time.Second
	extractHook  func(string)
)

// ExtractConditions parses a Sigma YAML rule and returns structured conditions.
// This is the main entry point, matching the API of spl-parser and leql-parser.
// A rule collection is extracted as the OR of its rules (see ExtractFile).
// Includes cooperative cancellation, resource bounds, and panic recovery.
func ExtractConditions(yamlContent string) *ParseResult {
	return ExtractConditionsContext(context.Background(), yamlContent)
}

// ExtractConditionsContext parses with caller cancellation and a cooperative
// five-second deadline. It never leaves a parse worker running.
func ExtractConditionsContext(ctx context.Context, yamlContent string) *ParseResult {
	return guarded(ctx, yamlContent, func(b *parseBudget) *ParseResult {
		return extractConditionsInternal(yamlContent, b)
	}, func(message string) *ParseResult {
		return &ParseResult{ExpressionIncomplete: true, ComputedFields: make(map[string]string), Errors: []string{message}}
	})
}

func guarded[T any](ctx context.Context, input string, extract func(*parseBudget) T, failed func(string) T) T {
	return guardedWithLimits(ctx, input, defaultParseLimits(), extract, failed)
}

func guardedWithLimits[T any](ctx context.Context, input string, limits parseLimits, extract func(*parseBudget) T, failed func(string) T) (result T) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if abort, ok := recovered.(parseAbort); ok {
				result = failed(abortMessage(abort.err))
			} else {
				result = failed(fmt.Sprintf("panic during parsing: %v", recovered))
			}
		}
	}()
	if ctx == nil {
		ctx = context.Background()
	}
	b := newParseBudget(ctx, limits)
	b.input(input)
	ctx, cancel := context.WithTimeout(ctx, maxParseTime)
	defer cancel()
	b.ctx = ctx
	b.check()
	if extractHook != nil {
		extractHook(input)
	}
	b.check()
	result = extract(b)
	b.check()
	return result
}

// extractConditionsInternal does the actual parsing work.
func extractConditionsInternal(yamlContent string, budgets ...*parseBudget) *ParseResult {
	b := budgetFrom(budgets)
	b.input(yamlContent)
	rules, err := parseSigmaRules(yamlContent, b)
	if err != nil {
		return &ParseResult{ExpressionIncomplete: true, ComputedFields: make(map[string]string), Errors: []string{err.Error()}}
	}
	return extractConditionsFromRules(rules, b)
}

type ruleResolution struct {
	rule                      *sigmaRule
	items                     map[string]*detectionItem
	condition                 condNode
	aggregations              []string
	multipleConditions        bool
	detectionKeyTypesRejected bool
	acquisitionErrors         []string
	conditionErrors           []string
}

func resolveRule(rule *sigmaRule, b *parseBudget) ruleResolution {
	items, errs, detectionKeyTypesRejected := resolveDetectionItems(rule.Detection, b)
	condition, _ := rule.Detection.get("condition")
	ast, aggregations, multiple, conditionErrors := parseDetectionCondition(condition, b)
	return ruleResolution{rule: rule, items: items, condition: ast, aggregations: aggregations, multipleConditions: multiple, detectionKeyTypesRejected: detectionKeyTypesRejected, acquisitionErrors: errs, conditionErrors: conditionErrors}
}

func extractConditionsFromRules(rules []*sigmaRule, budgets ...*parseBudget) *ParseResult {
	return extractConditionsFromRulesOwned(rules, nil, budgetFrom(budgets))
}

func extractConditionsFromRulesOwned(rules []*sigmaRule, capture *[]ruleResolution, b *parseBudget) *ParseResult {
	if capture != nil {
		b.node(len(rules))
		*capture = make([]ruleResolution, 0, len(rules))
	}
	extract := func(rule *sigmaRule) *ParseResult {
		result, outcome := extractRuleResolved(rule, b)
		if capture != nil {
			*capture = append(*capture, outcome)
		}
		return result
	}
	if len(rules) == 0 {
		return &ParseResult{ExpressionIncomplete: true, ComputedFields: make(map[string]string), Errors: []string{"sigma rule missing 'detection' block"}}
	}
	result := extract(rules[0])
	if len(rules) == 1 {
		return result
	}
	// Resolve every selector inside its authored rule before combining results.
	b.node(2 * len(rules))
	expressions := []*Expression{result.Expression}
	for _, rule := range rules[1:] {
		b.step(1)
		next := extract(rule)
		expressions = append(expressions, next.Expression)
		result.ExpressionIncomplete = result.ExpressionIncomplete || next.ExpressionIncomplete
		result.DetectionKeyTypesRejected = result.DetectionKeyTypesRejected || next.DetectionKeyTypesRejected
		if rule.LogSource != rules[0].LogSource {
			result.LogSource = nil
		}
		if len(next.Conditions) > 0 {
			next.Conditions[0].LogicalOp = "OR"
		}
		b.copyConditions(next.Conditions)
		b.stringsOutput(next.GroupByFields)
		b.stringsOutput(next.Commands)
		b.stringsOutput(next.Errors)
		b.stringsOutput(next.Warnings)
		result.Conditions = append(result.Conditions, next.Conditions...)
		result.GroupByFields = append(result.GroupByFields, next.GroupByFields...)
		result.Commands = append(result.Commands, next.Commands...)
		result.Errors = append(result.Errors, next.Errors...)
		result.Warnings = append(result.Warnings, next.Warnings...)
	}
	var children []*Expression
	for _, expression := range expressions {
		b.step(1)
		if expression != nil {
			children = append(children, expression)
		}
	}
	result.Expression = compactExpression(ExpressionOr, children)
	var projectionWarning bool
	result.Conditions, projectionWarning = groupORConditionsForExpression(result.Conditions, result.Expression, b)
	var dedupWarning bool
	result.Conditions, dedupWarning = deduplicateConditionsWithWarning(result.Conditions, b)
	projectionWarning = projectionWarning || dedupWarning
	if projectionWarning {
		appendFlatProjectionWarning(result, b)
	}
	return result
}

// extractRule extracts the conditions of one parsed rule.
func extractRule(rule *sigmaRule, budgets ...*parseBudget) *ParseResult {
	result, _ := extractRuleResolved(rule, budgetFrom(budgets))
	return result
}

func extractRuleResolved(rule *sigmaRule, b *parseBudget) (*ParseResult, ruleResolution) {
	b.step(1)
	result := &ParseResult{
		ComputedFields: make(map[string]string),
	}

	// Copy metadata
	result.Title = rule.Title
	result.ID = rule.ID
	result.Name = rule.Name
	result.Level = rule.Level
	result.Status = rule.Status
	result.Tags = rule.Tags
	result.Scope = rule.Scope
	if rule.LogSource.Category != "" || rule.LogSource.Product != "" || rule.LogSource.Service != "" {
		result.LogSource = &LogSource{
			Category: rule.LogSource.Category,
			Product:  rule.LogSource.Product,
			Service:  rule.LogSource.Service,
		}
	}

	// Phase 2: Resolve detection items
	outcome := resolveRule(rule, b)
	items, ast, aggExprs, multipleConditions, conditionErrs := outcome.items, outcome.condition, outcome.aggregations, outcome.multipleConditions, outcome.conditionErrors
	result.DetectionKeyTypesRejected = outcome.detectionKeyTypesRejected
	result.Errors = append(result.Errors, outcome.acquisitionErrors...)

	// Phase 3: Parse condition expression
	condition, _ := rule.Detection.get("condition")
	result.Errors = append(result.Errors, conditionErrs...)
	result.ExpressionIncomplete = len(conditionErrs) != 0 && conditionPredicateIncomplete(condition, b)
	if ast == nil {
		result.ExpressionIncomplete = true
		result.Errors = append(result.Errors, "empty condition expression")
		return result, outcome
	}
	result.Errors = append(result.Errors, conditionReferenceErrors(ast, items, b)...)
	result.Expression = buildExpression(ast, items, b)
	expressionErrors := validateExpression(result.Expression, b)
	result.Errors = append(result.Errors, expressionErrors...)
	result.ExpressionIncomplete = result.ExpressionIncomplete || result.Expression == nil || len(expressionErrors) != 0 || expressionResolutionIncomplete(ast, items, b)
	result.Warnings = commandLineWarnings(result.Expression, b)
	result.Warnings = append(result.Warnings, singletonAllWarnings(rule.Detection, b)...)

	// Phase 4: Evaluate AST → conditions
	conditions := evaluateAST(ast, items, false, b)
	detectionConditionCount := len(conditions)

	// Phase 4b: Parse aggregation if present
	timeframe := ""
	if tf, ok := rule.Detection.get("timeframe"); ok {
		timeframe = b.formatValue(tf)
	}
	result.Timeframe = timeframe
	if multipleConditions && len(aggExprs) > 0 {
		result.Errors = append(result.Errors, "multiple condition strings with aggregation cannot be represented losslessly")
	}
	for _, aggExpr := range aggExprs {
		b.step(len(aggExpr) + 1)
		agg, aggErrs := parseAggregation(aggExpr, timeframe, b)
		result.Errors = append(result.Errors, aggErrs...)
		if agg == nil {
			continue
		}
		aggConds, groupBy, commands := agg.toConditions()
		b.copyConditions(aggConds)
		conditions = append(conditions, aggConds...)
		result.GroupByFields = append(result.GroupByFields, groupBy...)
		result.Commands = append(result.Commands, commands...)
	}

	// Phase 5: Post-process
	var projectionWarning bool
	detectionConditions := conditions[:detectionConditionCount]
	aggregationConditions := conditions[detectionConditionCount:]
	detectionConditions, projectionWarning = groupORConditionsForExpression(detectionConditions, result.Expression, b)
	conditions = append(detectionConditions, aggregationConditions...)
	var dedupWarning bool
	conditions, dedupWarning = deduplicateConditionsWithWarning(conditions, b)
	projectionWarning = projectionWarning || dedupWarning

	result.Conditions = conditions
	if projectionWarning {
		appendFlatProjectionWarning(result, b)
	}
	return result, outcome
}

const flatProjectionGroupingWarning = "legacy flat Conditions projection cannot faithfully represent all Boolean grouping; use Expression to preserve detection semantics"

func appendFlatProjectionWarning(result *ParseResult, b *parseBudget) {
	b.stringsOutput([]string{flatProjectionGroupingWarning})
	result.Warnings = append(result.Warnings, flatProjectionGroupingWarning)
}

func parseDetectionCondition(raw any, budgets ...*parseBudget) (condNode, []string, bool, []string) {
	b := budgetFrom(budgets)
	switch v := raw.(type) {
	case string:
		node, aggExpr, errs := parseConditionExpr(v, b)
		return node, nonEmptyAggExprs(aggExpr), false, errs
	case []any:
		b.node(len(v))
		children := make([]condNode, 0, len(v))
		var aggExprs []string
		var errors []string
		for i, item := range v {
			b.step(1)
			condition, ok := item.(string)
			if !ok {
				errors = append(errors, b.formatError("condition list item %d must be a string, got %s", i+1, fmt.Sprintf("%T", item)))
				continue
			}
			node, aggExpr, errs := parseConditionExpr(b.formatValue(condition), b)
			errors = append(errors, errs...)
			if node != nil {
				children = append(children, node)
			}
			aggExprs = append(aggExprs, nonEmptyAggExprs(aggExpr)...)
		}
		switch len(children) {
		case 0:
			return nil, aggExprs, len(v) > 1, errors
		case 1:
			return children[0], aggExprs, len(v) > 1, errors
		default:
			return condNodeOr{children: children}, aggExprs, true, errors
		}
	default:
		return nil, nil, false, []string{fmt.Sprintf("unsupported condition expression type %T", raw)}
	}
}

func nonEmptyAggExprs(expr string) []string {
	if expr == "" {
		return nil
	}
	return []string{expr}
}

// conditionPredicateIncomplete separates predicate diagnostics from aggregation
// lexer diagnostics. Only erroneous conditions need this extra budgeted pass.
func conditionPredicateIncomplete(raw any, b *parseBudget) bool {
	b.step(1)
	defer b.enter()()
	switch v := raw.(type) {
	case string:
		predicate, _, _ := strings.Cut(v, "|")
		node, _, errs := parseConditionExpr(predicate, b)
		return node == nil || len(errs) != 0
	case []any:
		if len(v) == 0 {
			return true
		}
		for _, member := range v {
			// Condition lists accept strings only; nested lists are rejected by
			// parseDetectionCondition even if every nested value is a string.
			condition, ok := member.(string)
			if !ok || conditionPredicateIncomplete(condition, b) {
				return true
			}
		}
		return false
	default:
		return true
	}
}
