package sigma

import (
	"sort"
	"strconv"
	"strings"
)

// condNode is the interface for condition AST nodes.
type condNode interface {
	condNode()
}

// condNodeRef references a named detection item.
type condNodeRef struct {
	name string
}

func (condNodeRef) condNode() {}

// condNodeAnd represents an AND expression.
type condNodeAnd struct {
	children []condNode
}

func (condNodeAnd) condNode() {}

// condNodeOr represents an OR expression.
type condNodeOr struct {
	children []condNode
}

func (condNodeOr) condNode() {}

// condNodeNot represents a NOT expression.
type condNodeNot struct {
	child condNode
}

func (condNodeNot) condNode() {}

// condNodeQuantifier represents "X of Y" expressions.
type condNodeQuantifier struct {
	quantifier string // "1", "all", or a number
	pattern    string // detection name pattern (may contain wildcards) or "them"
}

func (condNodeQuantifier) condNode() {}

// conditionParser is a recursive descent parser for Sigma condition expressions.
type conditionParser struct {
	budget *parseBudget
	tokens []token
	pos    int
	errors []string
}

// parseConditionExpr parses a condition expression string and returns the AST
// plus any aggregation expression (text after |).
func parseConditionExpr(condStr string, budgets ...*parseBudget) (condNode, string, []string) {
	b := budgetFrom(budgets)
	// The lexer reads the aggregation after | too, and reports its characters.
	lexer := newConditionLexer(condStr, b)
	p := &conditionParser{tokens: lexer.tokens, budget: b, errors: lexer.errors}
	node := p.parseOr()
	if next := p.peek(); next.typ != tokEOF && next.typ != tokPipe {
		p.errors = append(p.errors, b.formatError("unexpected token after condition expression: %q", next.val))
	}

	// Check for aggregation after pipe
	var aggExpr string
	if p.peek().typ == tokPipe {
		p.advance() // consume |
		// Collect rest of tokens as aggregation expression
		start := p.peek().pos
		aggExpr = strings.TrimSpace(condStr[start:])
		if aggExpr == "" {
			p.errors = append(p.errors, b.formatError("expected aggregation expression after '|'"))
		}
	}

	return node, aggExpr, p.errors
}

func (p *conditionParser) peek() token {
	if p.pos >= len(p.tokens) {
		return token{typ: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *conditionParser) advance() token {
	if p.budget != nil {
		p.budget.step(1)
	}
	t := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return t
}

// parseOr: orExpr := andExpr ("or" andExpr)*
func (p *conditionParser) parseOr() condNode {
	left := p.parseAnd()
	children := []condNode{left}

	for p.peek().typ == tokOr {
		p.advance()
		children = append(children, p.parseAnd())
	}

	if len(children) == 1 {
		return children[0]
	}
	return condNodeOr{children: children}
}

// parseAnd: andExpr := notExpr ("and" notExpr)*
func (p *conditionParser) parseAnd() condNode {
	left := p.parseNot()
	children := []condNode{left}

	for p.peek().typ == tokAnd {
		p.advance()
		children = append(children, p.parseNot())
	}

	if len(children) == 1 {
		return children[0]
	}
	return condNodeAnd{children: children}
}

// parseNot: notExpr := "not" notExpr | atom
func (p *conditionParser) parseNot() condNode {
	if p.budget == nil {
		p.budget = budgetFrom(nil)
	}
	defer p.budget.enter()()
	if p.peek().typ == tokNot {
		t := p.advance()
		// A complete bare "not" is a reference; otherwise unary NOT keeps
		// priority. This bounded lookahead never depends on detection names.
		switch p.peek().typ {
		case tokEOF, tokRParen, tokPipe:
			return condNodeRef{name: t.val}
		}
		return condNodeNot{child: p.parseNot()}
	}
	return p.parseAtom()
}

// parseAtom: atom := "(" orExpr ")" | quantifier "of" pattern | identifier
func (p *conditionParser) parseAtom() condNode {
	t := p.peek()

	switch t.typ {
	case tokLParen:
		p.advance()
		node := p.parseOr()
		if p.peek().typ == tokRParen {
			p.advance()
		} else {
			p.errors = append(p.errors, "expected closing parenthesis")
		}
		return node

	case tokAll:
		// "all of ..."
		p.advance()
		if p.peek().typ == tokOf {
			p.advance()
			pattern := p.parsePattern()
			return condNodeQuantifier{quantifier: "all", pattern: pattern}
		}
		// If no "of", treat as identifier
		return condNodeRef{name: t.val}

	case tokNumber:
		// Could be "N of ..." quantifier
		num := t.val
		p.advance()
		if p.peek().typ == tokOf {
			p.advance()
			threshold, err := strconv.Atoi(num)
			if err != nil {
				p.errors = append(p.errors, "quantifier threshold exceeds supported integer range")
			} else if threshold == 0 {
				p.errors = append(p.errors, "quantifier threshold must be greater than zero")
			}
			pattern := p.parsePattern()
			return condNodeQuantifier{quantifier: num, pattern: pattern}
		}
		// Just a number reference (unusual but handle)
		return condNodeRef{name: num}

	case tokFloat:
		if p.numericIdentifier(t) {
			p.advance()
			return condNodeRef{name: t.val}
		}
		p.errors = append(p.errors, p.budget.formatError("unexpected token: %q", t.val))
		p.advance()
		return condNodeRef{name: ""}

	case tokBy, tokThem, tokOf, tokAnd, tokOr:
		p.advance()
		return condNodeRef{name: t.val}

	case tokIdent:
		p.advance()
		// "any of" is the same selector as "1 of"; any other word before "of"
		// is an identifier, and the dangling "of" fails the parse.
		if strings.EqualFold(t.val, "any") && p.peek().typ == tokOf {
			p.advance()
			return condNodeQuantifier{quantifier: "1", pattern: p.parsePattern()}
		}
		return condNodeRef{name: t.val}

	case tokEOF:
		p.errors = append(p.errors, "unexpected end of condition expression")
		return condNodeRef{name: ""}

	default:
		p.errors = append(p.errors, p.budget.formatError("unexpected token: %q", t.val))
		p.advance()
		return condNodeRef{name: ""}
	}
}

// parsePattern parses the pattern after "of": "them", or a search identifier
// pattern with * anywhere, such as sel_*_x or *_filter. Like pySigma's
// identifier_pattern it is one word, so it joins the tokens written without
// a space between them.
func (p *conditionParser) parsePattern() string {
	first := p.peek()
	var pattern strings.Builder
	for end := first.pos; p.peek().pos == end && (patternTokens[p.peek().typ] || p.numericIdentifier(p.peek())); {
		t := p.advance()
		pattern.WriteString(t.val)
		end = t.pos + len(t.val)
	}
	if pattern.Len() == 0 {
		p.errors = append(p.errors, p.budget.formatError("expected pattern after 'of', got %q", first.val))
	}
	// Patterns retain authored case, including keyword-shaped names. Only the
	// exact lowercase "them" has special meaning when selectors are matched.
	return pattern.String()
}

// numericIdentifier admits a numeric token as a reference only when its entire
// spelling uses pySigma's identifier alphabet. Decimal points and plus signs
// remain numeric-only; the lexer still classifies aggregation thresholds.
func (p *conditionParser) numericIdentifier(t token) bool {
	if t.typ != tokFloat || t.val == "" {
		return false
	}
	for i := 0; i < len(t.val); i++ {
		p.budget.step(1)
		c := t.val[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') &&
			(c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// patternTokens are the tokens a selector pattern joins: words, numbers and
// wildcards, and keywords written inside a pattern, as in *and*.
var patternTokens = map[tokenType]bool{
	tokIdent: true, tokNumber: true, tokStar: true, tokAnd: true, tokOr: true, tokNot: true,
	tokOf: true, tokNear: true, tokBy: true, tokThem: true, tokAll: true,
}

// evaluateAST walks the condition AST and emits Conditions by looking up
// detection items. The logicalOp and negated parameters are propagated down.
func evaluateAST(node condNode, items map[string]*detectionItem, negated bool, budgets ...*parseBudget) []Condition {
	b := budgetFrom(budgets)
	b.step(1)
	defer b.enter()()
	switch n := node.(type) {
	case condNodeRef:
		item, ok := items[n.name]
		if !ok {
			return nil
		}
		b.copyConditions(item.conditions)
		conds := make([]Condition, len(item.conditions))
		copy(conds, item.conditions)
		for i := range conds {
			conds[i].Expansion = cloneExpansionOperand(conds[i].Expansion)
		}
		if negated {
			negateConditions(conds)
		}
		return conds

	case condNodeAnd:
		var result []Condition
		logicalOp := "AND"
		if negated {
			logicalOp = "OR"
		}
		for i, child := range n.children {
			childConds := evaluateAST(child, items, negated, b)
			b.node(len(childConds))
			if i > 0 && len(childConds) > 0 {
				childConds[0].LogicalOp = logicalOp
			}
			result = append(result, childConds...)
		}
		return result

	case condNodeOr:
		var result []Condition
		logicalOp := "OR"
		if negated {
			logicalOp = "AND"
		}
		for i, child := range n.children {
			childConds := evaluateAST(child, items, negated, b)
			b.node(len(childConds))
			if i > 0 && len(childConds) > 0 {
				childConds[0].LogicalOp = logicalOp
			}
			result = append(result, childConds...)
		}
		return result

	case condNodeNot:
		return evaluateAST(n.child, items, !negated, b)

	case condNodeQuantifier:
		return evaluateQuantifier(n, items, negated, b)

	default:
		return nil
	}
}

// evaluateQuantifier handles "X of Y" by glob-matching detection item names.
func evaluateQuantifier(q condNodeQuantifier, items map[string]*detectionItem, negated bool, budgets ...*parseBudget) []Condition {
	b := budgetFrom(budgets)
	// Find matching detection items
	matchingNames := matchDetectionItems(q.pattern, items, b)

	if len(matchingNames) == 0 {
		return nil
	}

	isAll := q.quantifier == "all"

	var result []Condition
	for i, name := range matchingNames {
		b.step(1)
		item := items[name]
		b.copyConditions(item.conditions)
		conds := make([]Condition, len(item.conditions))
		copy(conds, item.conditions)
		for i := range conds {
			conds[i].Expansion = cloneExpansionOperand(conds[i].Expansion)
		}

		if negated {
			negateConditions(conds)
		}

		// Connect items: "all of" → AND, "1 of" / "N of" → OR.
		// Under NOT, apply De Morgan for the compatibility Conditions slice.
		if i > 0 && len(conds) > 0 {
			if isAll != negated {
				conds[0].LogicalOp = "AND"
			} else {
				conds[0].LogicalOp = "OR"
			}
		}

		result = append(result, conds...)
	}

	return result
}

// negateConditions negates a selection's flat conditions with De Morgan's
// laws, as flattenExpression does under NOT: each condition flips Negated
// and each AND or OR linking it to the previous condition swaps.
func negateConditions(conditions []Condition) {
	for i := range conditions {
		conditions[i].Negated = !conditions[i].Negated
		switch conditions[i].LogicalOp {
		case "AND":
			conditions[i].LogicalOp = "OR"
		case "OR":
			conditions[i].LogicalOp = "AND"
		}
	}
}

// matchDetectionItems returns detection item names matching a pattern, sorted
// for determinism. Without the sort, map iteration order made quantifier
// evaluation ("N of selection_*", "all of them") non-deterministic, which
// could reorder — and in turn drop — extracted conditions across runs.
//
// Per the Sigma specification, `*` matches any characters at any position,
// and identifiers starting with `_` are excluded unless the pattern itself
// starts with `_`.
func matchDetectionItems(pattern string, items map[string]*detectionItem, budgets ...*parseBudget) []string {
	return matchDetectionItemsWithPrivate(pattern, items, false, budgets...)
}

// matchDetectionItemsWithPrivate is the filter-only policy hook for pySigma's
// namespaced filter selections. Ordinary Sigma conditions always use the
// underscore exclusion in matchDetectionItems above.
func matchDetectionItemsWithPrivate(pattern string, items map[string]*detectionItem, includePrivate bool, budgets ...*parseBudget) []string {
	b := budgetFrom(budgets)
	b.step(b.product(len(pattern)+1, len(items)+1, b.limits.work-b.work, "work"))
	b.node(strings.Count(pattern, "*") + len(items) + 1)
	b.output(b.product(len(pattern)+1, 2, b.limits.outputBytes-b.outputBytes, "output bytes"))
	var names []string
	for name := range items {
		b.step(b.product(len(pattern)+1, len(name)+1, b.limits.work-b.work, "work"))
		if !includePrivate && strings.HasPrefix(name, "_") && !strings.HasPrefix(pattern, "_") {
			continue
		}
		if selectorMatches(pattern, name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func selectorMatches(pattern, name string) bool {
	if pattern == "them" {
		pattern = "*"
	}

	patternIndex, nameIndex := 0, 0
	lastStar, retryNameIndex := -1, 0
	for nameIndex < len(name) {
		if patternIndex < len(pattern) && pattern[patternIndex] != '*' && pattern[patternIndex] == name[nameIndex] {
			patternIndex++
			nameIndex++
			continue
		}
		if patternIndex < len(pattern) && pattern[patternIndex] == '*' {
			lastStar = patternIndex
			patternIndex++
			retryNameIndex = nameIndex
			continue
		}
		if lastStar < 0 {
			return false
		}
		retryNameIndex++
		nameIndex = retryNameIndex
		patternIndex = lastStar + 1
	}
	for patternIndex < len(pattern) && pattern[patternIndex] == '*' {
		patternIndex++
	}
	return patternIndex == len(pattern)
}

// conditionReferenceErrors reports identifiers and selectors in a condition
// that match no search identifier. Sigma rejects such rules; dropping the
// reference would silently change what the rule matches.
func conditionReferenceErrors(node condNode, items map[string]*detectionItem, budgets ...*parseBudget) []string {
	return conditionReferenceErrorsWithPrivate(node, items, false, budgets...)
}

func conditionReferenceErrorsWithPrivate(node condNode, items map[string]*detectionItem, includePrivate bool, budgets ...*parseBudget) []string {
	b := budgetFrom(budgets)
	b.step(1)
	defer b.enter()()
	switch n := node.(type) {
	case condNodeRef:
		if _, ok := items[n.name]; !ok && n.name != "" {
			return []string{b.formatError("condition references undefined search identifier %q", n.name)}
		}
	case condNodeQuantifier:
		if len(matchDetectionItemsWithPrivate(n.pattern, items, includePrivate, b)) == 0 {
			return []string{b.formatError("condition selector %q of %q matches no search identifier", n.quantifier, n.pattern)}
		}
	case condNodeNot:
		return conditionReferenceErrorsWithPrivate(n.child, items, includePrivate, b)
	case condNodeAnd:
		return childReferenceErrorsWithPrivate(n.children, items, includePrivate, b)
	case condNodeOr:
		return childReferenceErrorsWithPrivate(n.children, items, includePrivate, b)
	}
	return nil
}

func childReferenceErrorsWithPrivate(children []condNode, items map[string]*detectionItem, includePrivate bool, budgets ...*parseBudget) []string {
	b := budgetFrom(budgets)
	var errs []string
	for _, child := range children {
		errs = append(errs, conditionReferenceErrorsWithPrivate(child, items, includePrivate, b)...)
	}
	return errs
}
