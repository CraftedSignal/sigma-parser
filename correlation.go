package sigma

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// timespanRe is a correlation timespan: a number and a unit.
var timespanRe = regexp.MustCompile(`^[1-9][0-9]*[smhd]$`)

// correlationOperators are the comparisons a correlation condition may use.
var correlationOperators = []string{"gt", "gte", "lt", "lte", "eq", "neq"}

// ExtractFile parses a Sigma file: one rule, a Sigma 1.0 rule collection, or
// Sigma correlation rules with the rules they reference, which may be
// referenced by name or id. Includes the parse timeout and panic recovery.
func ExtractFile(yamlContent string) *File {
	return ExtractFileContext(context.Background(), yamlContent)
}

// ExtractFileContext shares resource bounds and cooperative cancellation
// across the rules and correlations of a file.
func ExtractFileContext(ctx context.Context, yamlContent string) *File {
	return guarded(ctx, yamlContent, func(b *parseBudget) *File {
		return extractFile(yamlContent, b)
	}, func(message string) *File {
		return &File{Errors: []string{message}}
	})
}

// fileNode is a rule or correlation of a file while references resolve.
type fileNode struct {
	rule        *ParseResult
	correlation *Correlation
	refs        []string // the rules a correlation document references
}

func (n *fileNode) key() string {
	if n.rule != nil {
		return firstNonEmpty(n.rule.Name, n.rule.ID, n.rule.Title)
	}
	return firstNonEmpty(n.correlation.Name, n.correlation.ID, n.correlation.Title)
}

func extractFile(yamlContent string, budgets ...*parseBudget) *File {
	b := budgetFrom(budgets)
	b.input(yamlContent)
	documents, err := yamlDocuments(yamlContent, b)
	if err != nil {
		return &File{Errors: []string{fmt.Sprintf("YAML parse error: %v", err)}}
	}
	documents, err = collectionDocuments(documents, b)
	if err != nil {
		return &File{Errors: []string{err.Error()}}
	}
	file := &File{}
	var nodes []*fileNode
	hasCorrelations := false
	for _, document := range documents {
		b.step(1)
		if isCorrelationDocument(document) {
			hasCorrelations = true
			break
		}
	}
	for _, document := range documents {
		b.step(1)
		if isGlobalFilterDocument(document) {
			b.globalFiltersSeen = true
			if b.globalFilters == nil {
				file.Errors = append(file.Errors, b.formatError("%s", globalFilterLegacyError))
				continue
			}
			filter, errs := parseGlobalFilterV2(document, b)
			file.Errors = append(file.Errors, errs...)
			if filter != nil {
				b.node(1)
				b.globalFilters = append(b.globalFilters, filter)
			}
			continue
		}
		if hasCorrelations {
			if identityErrors := invalidIdentityStrings(document, b); len(identityErrors) > 0 {
				file.Errors = append(file.Errors, identityErrors...)
				continue
			}
		}
		if isCorrelationDocument(document) {
			correlation, refs, errs := parseCorrelation(document, b)
			file.Errors = append(file.Errors, errs...)
			nodes = append(nodes, &fileNode{correlation: correlation, refs: refs})
			continue
		}
		rule, err := ruleFromDocument(document, b)
		if err != nil {
			file.Errors = append(file.Errors, err.Error())
			continue
		}
		result := extractRule(rule, b)
		correlation, errs := nearCorrelation(rule, result, b)
		file.Errors = append(file.Errors, errs...)
		if correlation != nil {
			nodes = append(nodes, &fileNode{correlation: correlation})
			continue
		}
		nodes = append(nodes, &fileNode{rule: result})
	}
	if len(nodes) == 0 && len(file.Errors) == 0 && len(b.globalFilters) == 0 {
		file.Errors = append(file.Errors, "sigma rule missing 'detection' block")
	}
	file.Errors = append(file.Errors, resolveReferences(nodes, b)...)
	if len(file.Errors) > 0 {
		return file
	}

	suppressed := map[*ParseResult]bool{}
	suppressedCorrelations := map[*Correlation]bool{}
	for _, n := range nodes {
		if n.correlation == nil {
			continue
		}
		if !n.correlation.Generate {
			for _, ref := range n.correlation.Rules {
				if ref.Rule != nil {
					suppressed[ref.Rule] = true
				}
				if ref.Correlation != nil {
					suppressedCorrelations[ref.Correlation] = true
				}
			}
		}
	}
	// Match pySigma's monotonic disable_output: any parent with generate:false
	// suppresses its direct targets, independently of document order and kind.
	for _, n := range nodes {
		b.step(1)
		if n.correlation != nil && !suppressedCorrelations[n.correlation] {
			file.Correlations = append(file.Correlations, n.correlation)
		}
	}
	var ruleNodes []*fileNode
	for _, n := range nodes {
		if n.rule == nil {
			continue
		}
		ruleNodes = append(ruleNodes, n)
		if !suppressed[n.rule] {
			file.Rules = append(file.Rules, n.rule)
		}
	}
	// Report the rules' own errors too, naming the rule when there are several.
	for _, n := range ruleNodes {
		if len(ruleNodes) == 1 {
			file.Errors = append(file.Errors, n.rule.Errors...)
			continue
		}
		file.Errors = append(file.Errors, prefixed(n.key(), n.rule.Errors, b)...)
	}
	b.checkFileOutput(file)
	file.Warnings = fileWarnings(file.DetectionRules(), b)
	file.Warnings = append(file.Warnings, correlationWarnings(file.Correlations, b)...)
	return file
}

// invalidIdentityStrings prevents coercion from turning malformed YAML names
// or IDs into valid correlation lookup keys. It is used only by file-level
// correlation resolution; standalone rule metadata keeps its existing behavior.
func invalidIdentityStrings(document orderedMap, budgets ...*parseBudget) []string {
	b := budgetFrom(budgets)
	var errs []string
	for _, field := range []string{"name", "id"} {
		b.step(1)
		if entry, present := document.entry(field); present {
			if _, isString := entry.value.(string); !isString || entry.valueTag != "!!str" {
				diagnostic := b.formatError("correlation identity field %q must be a string", field)
				errs = append(errs, diagnostic)
			}
		}
	}
	return errs
}

func correlationWarnings(correlations []*Correlation, budgets ...*parseBudget) []string {
	b := budgetFrom(budgets)
	seenCorrelations := map[*Correlation]bool{}
	seenWarnings := map[string]bool{}
	var warnings []string
	var visit func(*Correlation)
	visit = func(correlation *Correlation) {
		if correlation == nil || seenCorrelations[correlation] {
			return
		}
		seenCorrelations[correlation] = true
		for _, condition := range correlation.Conditions {
			b.step(1)
			if condition.NumberText == "" {
				continue
			}
			legacyText := strconv.FormatFloat(condition.Value, 'g', -1, 64)
			if canonicalDecimal(legacyText, b) == condition.NumberText {
				continue
			}
			label := firstNonEmpty(correlation.Name, correlation.ID, correlation.Title, "correlation")
			warning := b.formatError("correlation %q: %s threshold differs from Value's decimal projection; use NumberText for exact comparison", label, condition.Operator)
			if !seenWarnings[warning] {
				seenWarnings[warning] = true
				warnings = append(warnings, warning)
			}
		}
		for _, ref := range correlation.Rules {
			visit(ref.Correlation)
		}
	}
	for _, correlation := range correlations {
		visit(correlation)
	}
	return warnings
}

// fileWarnings collects the warnings of a file's detection rules, naming the
// rule when the file holds several.
func fileWarnings(rules []*ParseResult, budgets ...*parseBudget) []string {
	b := budgetFrom(budgets)
	b.node(len(rules))
	keys := map[string]bool{}
	for _, rule := range rules {
		keys[firstNonEmpty(rule.Name, rule.ID, rule.Title)] = true
	}
	var warnings []string
	seen := map[string]bool{}
	for _, rule := range rules {
		ruleWarnings := rule.Warnings
		if len(keys) > 1 {
			ruleWarnings = prefixed(firstNonEmpty(rule.Name, rule.ID, rule.Title), ruleWarnings, b)
		}
		for _, warning := range ruleWarnings {
			b.step(1)
			b.output(len(warning))
			if !seen[warning] {
				seen[warning] = true
				warnings = append(warnings, warning)
			}
		}
	}
	return warnings
}

// DetectionRules returns every detection rule of the file: the rules that
// match on their own and the rules its correlations reference.
func (f *File) DetectionRules() []*ParseResult {
	rules := append([]*ParseResult(nil), f.Rules...)
	seenRules := make(map[*ParseResult]bool, len(rules))
	for _, rule := range rules {
		seenRules[rule] = true
	}
	seenCorrelations := map[*Correlation]bool{}
	var collect func(c *Correlation)
	collect = func(c *Correlation) {
		if c == nil || seenCorrelations[c] {
			return
		}
		seenCorrelations[c] = true
		for _, ref := range c.Rules {
			switch {
			case ref.Correlation != nil:
				collect(ref.Correlation)
			case ref.Rule != nil && !seenRules[ref.Rule]:
				seenRules[ref.Rule] = true
				rules = append(rules, ref.Rule)
			}
		}
	}
	for _, c := range f.Correlations {
		collect(c)
	}
	return rules
}

// isCorrelationDocument reports whether a document is a correlation rule.
func isCorrelationDocument(document orderedMap) bool {
	_, ok := document.get("correlation")
	return ok
}

// parseCorrelation reads a correlation document. It returns the correlation,
// the names or ids of the rules it references, and what is wrong with it.
func parseCorrelation(document orderedMap, budgets ...*parseBudget) (*Correlation, []string, []string) {
	b := budgetFrom(budgets)
	c := &Correlation{
		Title:  documentString(document, "title", b),
		ID:     documentString(document, "id", b),
		Name:   documentString(document, "name", b),
		Level:  documentString(document, "level", b),
		Status: documentString(document, "status", b),
		Tags:   documentStrings(document, "tags", b),
	}
	label := firstNonEmpty(c.Name, c.ID, c.Title, "correlation")
	var errs []string
	fail := func(format string, args ...any) {
		errs = append(errs, b.formatError("correlation %q: ", label)+b.formatError(format, args...))
	}
	checkKeys := func(scope orderedMap, prefix string, keys []string) {
		for _, entry := range scope {
			b.step(1)
			if slices.Contains(keys, entry.key) && (entry.keyTag != "!!str" || entry.keyTagConflict) {
				fail("%s%s key must be a string", prefix, entry.key)
			}
		}
	}
	checkKeys(document, "", []string{"correlation", "generate"})
	sectionEntry, hasSection := document.entry("correlation")
	section, ok := sectionEntry.value.(orderedMap)
	if !hasSection || !ok || sectionEntry.valueTag != "!!map" || sectionEntry.valueTagConflict {
		fail("correlation must be a mapping")
		return c, nil, errs
	}

	checkKeys(section, "correlation.", []string{"type", "timespan", "rules", "group-by", "condition", "field", "aliases", "generate"})
	if conditionEntry, present := section.entry("condition"); present {
		if condition, isMap := conditionEntry.value.(orderedMap); isMap && conditionEntry.valueTag == "!!map" && !conditionEntry.valueTagConflict {
			checkKeys(condition, "correlation.condition.", []string{"field", "percentile", "gt", "gte", "lt", "lte", "eq", "neq"})
		}
	}
	if len(errs) != 0 {
		return c, nil, errs
	}

	typeEntry, typePresent := section.entry("type")
	typeText, typeValid := correlationRequiredText(typeEntry, b)
	if typePresent && !typeValid {
		fail("type must be a string")
	}
	c.Type = CorrelationType(typeText)
	switch {
	case typePresent && !typeValid:
	case c.Type == CorrelationEventCount || c.Type == CorrelationValueCount || c.Type == CorrelationValueSum || c.Type == CorrelationValueAvg ||
		c.Type == CorrelationValuePercentile || c.Type == CorrelationTemporal || c.Type == CorrelationTemporalOrdered:
	case c.Type == "":
		fail("missing type")
	default:
		fail("unknown type %q", c.Type)
	}

	refsEntry, refsPresent := section.entry("rules")
	var refs []string
	refsValid := true
	if refsPresent {
		refs, refsValid = correlationStringValues(refsEntry, b)
		if refsValid {
			for _, ref := range refs {
				if ref == "" {
					refsValid = false
					break
				}
			}
		}
		if !refsValid {
			fail("rules must be a string or a list of non-empty strings")
			refs = nil
		}
	}
	if !refsPresent || (refsValid && len(refs) == 0) {
		fail("references no rules")
	}
	if groupEntry, present := section.entry("group-by"); present {
		var valid bool
		c.GroupBy, valid = correlationStringValues(groupEntry, b)
		if !valid {
			fail("group-by must be a string or a list of strings")
		}
	}
	timespanEntry, timespanPresent := section.entry("timespan")
	var timespanValid bool
	c.Timespan, timespanValid = correlationRequiredText(timespanEntry, b)
	if timespanPresent && !timespanValid {
		fail("timespan must be a string")
	} else if !timespanRe.MatchString(c.Timespan) {
		fail("timespan %q is not a number followed by s, m, h or d", c.Timespan)
	}
	// Both the schema's document-level spelling and the correlation-local
	// spelling used by pySigma are supported. Validate each independently:
	// a true value in one location must not hide an invalid value in the other.
	for _, scope := range []orderedMap{document, section} {
		b.step(1)
		if raw, present := scope.get("generate"); present {
			if generate, isBool := raw.(bool); isBool {
				c.Generate = c.Generate || generate
			} else {
				fail("generate must be a Boolean")
			}
		}
	}

	fieldListRejected := false
	readField := func(entry mapEntry, label string) {
		field, valid := entry.value.(string)
		if !valid || field == "" || entry.valueTag != "!!str" {
			fieldListRejected = true
			fail("%s must be a non-empty string", label)
			return
		}
		b.output(len(field))
		c.Field = field
	}
	if entry, present := section.entry("field"); present {
		readField(entry, "field")
	}
	if conditionEntry, ok := section.entry("condition"); ok {
		raw := conditionEntry.value
		condition, isMap := raw.(orderedMap)
		if !isMap || conditionEntry.valueTag != "!!map" || conditionEntry.valueTagConflict {
			fail("condition must be a mapping of comparisons")
		}
		seenConditionField := false
		seenPercentile := false
		for _, entry := range condition {
			b.step(1)
			if entry.key == "percentile" && b.percentiles != nil {
				if seenPercentile {
					fail("condition has duplicate percentile entries")
				}
				seenPercentile = true
				value, ok := entry.value.(numberScalar)
				if c.Type != CorrelationValuePercentile {
					fail("condition.percentile is supported only for value_percentile")
				} else if !ok || !value.integer || value.nonfinite {
					fail("condition.percentile supports only YAML integer values")
				} else {
					b.node(1)
					b.step(len(value.legacy) + 1)
					b.output(len(value.legacy))
					b.percentiles[c] = value.legacy
				}
				continue
			}
			if entry.key == "field" {
				if seenConditionField {
					fail("condition has duplicate field entries")
				}
				seenConditionField = true
				if fields, isList := entry.value.([]any); c.Type == CorrelationValueCount && isList {
					if entry.valueTag != "!!seq" {
						fieldListRejected = true
						fail("value_count condition.field list must have a YAML sequence tag")
						continue
					}
					valid := len(fields) > 0
					for i, rawField := range fields {
						b.step(1)
						field, isString := rawField.(string)
						if !isString || field == "" || i >= len(entry.sequenceTags) || entry.sequenceTags[i] != "!!str" {
							valid = false
						}
					}
					switch {
					case !valid:
						fieldListRejected = true
						fail("value_count condition.field list must contain non-empty strings")
					case len(fields) > 1:
						if b.metricFields == nil {
							fieldListRejected = true
							fail("multi-field value_count condition.field is unsupported")
						} else {
							b.node(len(fields))
							values := make([]string, len(fields))
							for i, value := range fields {
								b.step(1)
								values[i] = b.formatValue(value)
							}
							b.metricFields[c] = values
							c.Field = ""
						}
					default:
						c.Field = b.formatValue(fields[0])
					}
					continue
				}
				readField(mapEntry{value: entry.value, valueTag: entry.valueTag}, "condition.field")
				continue
			}
			if !slices.Contains(correlationOperators, entry.key) {
				fail("unknown condition operator %q", entry.key)
				continue
			}
			value, numberText, isNumber := correlationNumber(entry.value, b)
			if !isNumber {
				fail("condition %s needs a number", entry.key)
				continue
			}
			c.Conditions = append(c.Conditions, CorrelationCondition{Operator: entry.key, Value: value, NumberText: numberText})
		}
	}
	switch c.Type {
	case CorrelationTemporal, CorrelationTemporalOrdered:
		if len(c.Conditions) > 2 {
			fail("a condition holds one comparison, or two for a range")
		}
	default:
		if len(c.Conditions) == 0 {
			fail("missing condition")
		}
		if len(c.Conditions) > 2 {
			fail("a condition holds one comparison, or two for a range")
		}
	}
	needsField := c.Type == CorrelationValueCount || c.Type == CorrelationValueSum ||
		c.Type == CorrelationValueAvg || c.Type == CorrelationValuePercentile
	if needsField && c.Field == "" && len(b.metricFields[c]) == 0 && !fieldListRejected {
		fail("%s needs a field", c.Type)
	}
	if !needsField && c.Field != "" {
		fail("%s takes no field", c.Type)
	}

	if aliasesEntry, ok := section.entry("aliases"); ok {
		raw := aliasesEntry.value
		aliases, isMap := raw.(orderedMap)
		if !isMap || aliasesEntry.valueTag != "!!map" || aliasesEntry.valueTagConflict {
			fail("aliases must be a mapping")
		}
		c.Aliases = map[string]map[string]string{}
		for _, alias := range aliases {
			b.step(1)
			if alias.keyTag != "!!str" || alias.keyTagConflict {
				fail("alias keys must be strings")
			}
			fields, isMap := alias.value.(orderedMap)
			if !isMap || alias.valueTag != "!!map" || alias.valueTagConflict {
				fail("alias %q must map rule names to fields", alias.key)
				continue
			}
			c.Aliases[alias.key] = map[string]string{}
			for _, field := range fields {
				b.step(1)
				value, isString := field.value.(string)
				if field.keyTag != "!!str" || field.keyTagConflict {
					fail("alias %q rule names must be strings", alias.key)
				}
				if !isString || field.valueTag != "!!str" {
					fail("alias %q field %q must be a string", alias.key, field.key)
					continue
				}
				b.output(len(value))
				c.Aliases[alias.key][field.key] = value
			}
		}
	}
	return c, refs, errs
}

func correlationRequiredText(entry mapEntry, budgets ...*parseBudget) (string, bool) {
	b := budgetFrom(budgets)
	b.step(1)
	value, ok := entry.value.(string)
	if !ok || entry.valueTag != "!!str" || entry.valueTagConflict {
		return "", false
	}
	b.output(len(value))
	return value, true
}

// correlationStringValues retains the accepted scalar-or-list shorthand while
// refusing to stringify malformed YAML values into authored field names.
func correlationStringValues(entry mapEntry, budgets ...*parseBudget) ([]string, bool) {
	b := budgetFrom(budgets)
	b.step(1)
	switch value := entry.value.(type) {
	case string:
		if entry.valueTag != "!!str" {
			return nil, false
		}
		b.output(len(value))
		return []string{value}, true
	case []any:
		if entry.valueTag != "!!seq" {
			return nil, false
		}
		b.node(len(value))
		fields := make([]string, 0, len(value))
		valid := true
		for i, item := range value {
			b.step(1)
			field, isString := item.(string)
			if !isString || i >= len(entry.sequenceTags) || entry.sequenceTags[i] != "!!str" {
				valid = false
				continue
			}
			b.output(len(field))
			fields = append(fields, field)
		}
		return fields, valid
	default:
		return nil, false
	}
}

// resolveReferences links each correlation to the rules and correlations it
// references by name or id, and checks explicit names, aliases and cycles.
func resolveReferences(nodes []*fileNode, budgets ...*parseBudget) []string {
	b := budgetFrom(budgets)
	var errs []string
	// Rules of a Sigma 1.0 collection often share the id of their global
	// document, so a key only has to be unique when a correlation uses it.
	byKey := map[string][]*fileNode{}
	for _, n := range nodes {
		b.step(1)
		for _, key := range n.keys() {
			byKey[key] = append(byKey[key], n)
		}
	}
	for _, n := range nodes {
		b.step(1)
		c := n.correlation
		if c == nil {
			continue
		}
		// Name uniqueness is local to distinct direct targets, not authored
		// reference occurrences. A nil value marks a name shared by targets.
		byName := map[string]*fileNode{}
		for _, ref := range n.refs {
			b.step(1)
			b.node(1)
			targets := byKey[ref]
			if len(targets) != 1 {
				problem := "is not defined in this file"
				if len(targets) > 1 {
					problem = "names more than one rule"
				}
				errs = append(errs, b.formatError("correlation %q references rule %q, which %s", n.key(), ref, problem))
				continue
			}
			target := targets[0]
			c.Rules = append(c.Rules, CorrelationRule{Name: target.key(), Rule: target.rule, Correlation: target.correlation})
			b.step(1)
			name := ""
			if target.rule != nil {
				name = target.rule.Name
			} else {
				name = target.correlation.Name
			}
			if name != "" {
				if previous, exists := byName[name]; !exists {
					b.node(1)
					byName[name] = target
				} else if previous != target {
					byName[name] = nil
				}
			}
		}
		var ambiguousNames []string
		for name, target := range byName {
			b.step(1)
			if target == nil {
				b.node(1)
				ambiguousNames = append(ambiguousNames, name)
			}
		}
		slices.SortFunc(ambiguousNames, func(a, c string) int {
			b.step(1)
			return strings.Compare(a, c)
		})
		for _, name := range ambiguousNames {
			b.step(1)
			errs = append(errs, b.formatError("correlation %q: rule name %q identifies more than one referenced rule", n.key(), name))
		}
		var aliasErrs []string
		for alias, fields := range c.Aliases {
			for rule := range fields {
				b.step(1)
				// Only explicit names are indexed, never ID/title fallbacks.
				if _, exists := byName[rule]; !exists {
					aliasErrs = append(aliasErrs, b.formatError("correlation %q: alias %q maps rule %q, which the correlation does not reference", n.key(), alias, rule))
				}
			}
		}
		slices.Sort(aliasErrs) // by alias and rule, not in the map's random order
		errs = append(errs, aliasErrs...)
	}
	for _, n := range nodes {
		if n.correlation != nil && referencesItself(n.correlation, n.correlation, map[*Correlation]bool{}, b) {
			errs = append(errs, b.formatError("correlation %q references itself", n.key()))
		}
	}
	return errs
}

func (n *fileNode) keys() []string {
	var name, id string
	if n.rule != nil {
		name, id = n.rule.Name, n.rule.ID
	} else {
		name, id = n.correlation.Name, n.correlation.ID
	}
	var keys []string
	for _, key := range []string{name, id} {
		if key != "" && (len(keys) == 0 || keys[0] != key) {
			keys = append(keys, key)
		}
	}
	return keys
}

func referencesItself(root, c *Correlation, seen map[*Correlation]bool, budgets ...*parseBudget) bool {
	b := budgetFrom(budgets)
	b.step(1)
	defer b.enter()()
	if seen[c] {
		return false
	}
	seen[c] = true
	for _, ref := range c.Rules {
		if ref.Correlation == root || (ref.Correlation != nil && referencesItself(root, ref.Correlation, seen, b)) {
			return true
		}
	}
	return false
}

// nearCorrelation reads a Sigma 1 "near" aggregation (condition: A | near B
// and not C) as a temporal correlation: within the timeframe, events match
// the condition before the pipe and each search after "near", and none match
// a search after "and not". Like other Sigma 1 aggregations, a rule without a
// timeframe spans the query's time range. It returns nil for rules without
// "near".
func nearCorrelation(rule *sigmaRule, result *ParseResult, budgets ...*parseBudget) (*Correlation, []string) {
	b := budgetFrom(budgets)
	b.step(1)
	condition, _ := rule.Detection.get("condition")
	if list, ok := condition.([]any); ok && len(list) == 1 {
		condition = list[0] // a one-element list is that condition
	}
	text, _ := condition.(string)
	anchor, aggregation, found := strings.Cut(text, "|")
	aggregation = strings.TrimSpace(aggregation)
	if !found || !strings.EqualFold(firstWord(aggregation), "near") {
		return nil, nil
	}
	c := &Correlation{
		Title:    rule.Title,
		ID:       rule.ID,
		Name:     rule.Name,
		Level:    rule.Level,
		Status:   rule.Status,
		Tags:     rule.Tags,
		Type:     CorrelationTemporal,
		Timespan: result.Timeframe,
	}
	label := firstNonEmpty(rule.Name, rule.ID, rule.Title, "rule")
	var errs []string
	if c.Timespan != "" && !timespanRe.MatchString(c.Timespan) {
		errs = append(errs, b.formatError("rule %q: near timeframe %q is not a number followed by s, m, h or d", label, c.Timespan))
	}

	anchorName := "anchor"
	for _, exists := rule.Detection.get(anchorName); exists; _, exists = rule.Detection.get(anchorName) {
		b.step(len(rule.Detection) + 1)
		anchorName = "_" + anchorName
	}
	b.node(2 * len(rule.Detection))
	main := extractRule(withCondition(rule, strings.TrimSpace(anchor)), b)
	errs = append(errs, prefixed(label, main.Errors, b)...)
	c.Rules = append(c.Rules, CorrelationRule{Name: anchorName, Rule: main})

	for _, item := range splitOnAnd(strings.TrimSpace(aggregation[len("near"):]), b) {
		b.step(1)
		b.node(2 * len(rule.Detection))
		name := strings.TrimSpace(item)
		absent := len(name) >= len("not ") && strings.EqualFold(name[:len("not ")], "not ")
		if absent {
			name = strings.TrimSpace(name[len("not "):])
		}
		if _, defined := rule.Detection.get(name); !defined || name == "condition" || name == "timeframe" {
			errs = append(errs, b.formatError("rule %q: near references %q, which is not a search identifier of the rule", label, item))
			continue
		}
		search := extractRule(withCondition(rule, name), b)
		errs = append(errs, prefixed(label, search.Errors, b)...)
		c.Rules = append(c.Rules, CorrelationRule{Name: name, Rule: search, Absent: absent})
	}
	if len(c.Rules) < 2 {
		errs = append(errs, b.formatError("rule %q: near needs at least one search", label))
	}
	return c, errs
}

func withCondition(rule *sigmaRule, condition string) *sigmaRule {
	copied := *rule
	copied.Detection = rule.Detection.with("condition", condition).without("timeframe")
	return &copied
}

func prefixed(label string, errs []string, budgets ...*parseBudget) []string {
	b := budgetFrom(budgets)
	b.node(len(errs))
	out := make([]string, len(errs))
	for i, err := range errs {
		out[i] = b.formatError("rule %q: %s", label, err)
	}
	return out
}

func firstWord(s string) string {
	s = strings.TrimSpace(s)
	for i, r := range s {
		if unicode.IsSpace(r) {
			return s[:i]
		}
	}
	return s
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func mustGet(m orderedMap, key string) any {
	value, _ := m.get(key)
	return value
}

// documentStrings reads a string or a list of strings.
func documentStrings(m orderedMap, key string, budgets ...*parseBudget) []string {
	b := budgetFrom(budgets)
	switch value := mustGet(m, key).(type) {
	case nil:
		return nil
	case []any:
		b.node(len(value))
		out := make([]string, 0, len(value))
		for _, item := range value {
			out = append(out, b.formatValue(item))
		}
		return out
	default:
		return []string{b.formatValue(value)}
	}
}

func correlationNumber(value any, budgets ...*parseBudget) (float64, string, bool) {
	b := budgetFrom(budgets)
	switch v := value.(type) {
	case numberScalar:
		if v.nonfinite {
			return 0, "", false
		}
		if v.integer {
			b.step(b.product(len(v.legacy), len(v.legacy), b.limits.work-b.work, "work"))
			b.output(b.product(len(v.legacy)+1, 2, b.limits.outputBytes-b.outputBytes, "output bytes"))
			integer, ok := new(big.Int).SetString(v.legacy, 10)
			if !ok {
				return 0, "", false
			}
			converted, exact := exactIntegerFloat64(integer)
			if !exact {
				return 0, "", false
			}
			return converted, v.text, true
		}
		converted, err := strconv.ParseFloat(v.legacy, 64)
		if math.IsInf(converted, 0) || math.IsNaN(converted) {
			return 0, "", false
		}
		// ParseFloat may report ErrRange when a finite decimal underflows to
		// zero. NumberText remains authoritative for consumers in that case.
		if err != nil && !(converted == 0 && errors.Is(err, strconv.ErrRange)) {
			return 0, "", false
		}
		return converted, v.text, true
	case int:
		converted, ok := exactIntegerFloat64(big.NewInt(int64(v)))
		return converted, "", ok
	case int64:
		converted, ok := exactIntegerFloat64(big.NewInt(v))
		return converted, "", ok
	case uint64:
		converted, ok := exactIntegerFloat64(new(big.Int).SetUint64(v))
		return converted, "", ok
	case float64:
		if math.IsInf(v, 0) || math.IsNaN(v) {
			return 0, "", false
		}
		return v, "", true
	case *big.Int:
		converted, ok := exactIntegerFloat64(v)
		return converted, "", ok
	}
	return 0, "", false
}

func exactIntegerFloat64(value *big.Int) (float64, bool) {
	if value == nil {
		return 0, false
	}
	converted, accuracy := value.Float64()
	if accuracy != big.Exact || math.IsInf(converted, 0) || math.IsNaN(converted) {
		return 0, false
	}
	return converted, true
}
