package sigma

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// numericTextRe is a number written as text: an optional sign, digits with an
// optional fraction, and an optional exponent.
var numericTextRe = regexp.MustCompile(`^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)

// sigmaRule is the internal representation of a parsed Sigma YAML rule.
type sigmaRule struct {
	Title     string
	ID        string
	Name      string
	Status    string
	Level     string
	Tags      []string
	Scope     []string
	LogSource logSource
	// Detection is the detection block with its key order preserved.
	Detection orderedMap
}

// logSource maps the Sigma logsource block.
type logSource struct {
	Category string `yaml:"category"`
	Product  string `yaml:"product"`
	Service  string `yaml:"service"`
}

// parseSigmaRules parses the detection rules of a Sigma rule file. A file may
// be a Sigma 1.0 rule collection: YAML documents where "action: global" sets
// attributes shared by the rules that follow, "action: reset" clears them,
// and "action: repeat" repeats the previous rule with its keys changed.
// Correlation documents are not detection rules and are skipped.
func parseSigmaRules(yamlContent string, budgets ...*parseBudget) ([]*sigmaRule, error) {
	b := budgetFrom(budgets)
	documents, err := yamlDocuments(yamlContent, b)
	if err != nil {
		return nil, fmt.Errorf("YAML parse error: %w", err)
	}
	documents, err = collectionDocuments(documents, b)
	if err != nil {
		return nil, err
	}
	var rules []*sigmaRule
	for _, document := range documents {
		b.step(1)
		if isGlobalFilterDocument(document) {
			return nil, fmt.Errorf("%s", globalFilterLegacyError)
		}
		if isCorrelationDocument(document) {
			continue
		}
		rule, err := ruleFromDocument(document, b)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("sigma rule missing 'detection' block")
	}
	return rules, nil
}

func yamlDocuments(content string, budgets ...*parseBudget) ([]orderedMap, error) {
	b := budgetFrom(budgets)
	b.input(content)
	decoder := yaml.NewDecoder(budgetReader{reader: strings.NewReader(content), budget: b})
	var documents []orderedMap
	for {
		b.check()
		var node yaml.Node
		err := decoder.Decode(&node)
		if errors.Is(err, io.EOF) {
			return documents, nil
		}
		if err != nil {
			return nil, err
		}
		b.take(&b.documents, 1, b.limits.documents, "documents")
		value, err := decodeOrdered(&node, b)
		if err != nil {
			return nil, err
		}
		document, ok := value.(orderedMap)
		if !ok {
			if value == nil {
				continue
			}
			return nil, fmt.Errorf("document is not a mapping")
		}
		documents = append(documents, document)
	}
}

// collectionDocuments applies Sigma collection actions and returns the rule
// and meta documents. Authored correlation/filter documents do not inherit
// detection-rule globals or replace the previous detection used by repeat,
// matching pySigma's collection dispatch. Detection-rule action behavior is
// otherwise unchanged.
func collectionDocuments(documents []orderedMap, budgets ...*parseBudget) ([]orderedMap, error) {
	b := budgetFrom(budgets)
	var global, previous orderedMap
	var rules []orderedMap
	for _, document := range documents {
		b.step(len(document) + 1)
		action, _ := document.get("action")
		body := document.without("action")
		switch action {
		case nil:
			if isCorrelationDocument(body) || isGlobalFilterDocument(body) {
				rules = append(rules, body)
				continue
			}
			previous = mergeDocuments(global, body, b)
			rules = append(rules, previous)
		case "global":
			global = mergeDocuments(global, body, b)
		case "reset":
			global = nil
		case "repeat":
			if previous == nil {
				return nil, fmt.Errorf("sigma collection repeats a rule before defining one")
			}
			previous = mergeDocuments(previous, body, b)
			rules = append(rules, previous)
		default:
			return nil, fmt.Errorf("unsupported sigma collection action %v", action)
		}
	}
	return rules, nil
}

// mergeDocuments overlays update on base, merging nested mappings key by key.
func mergeDocuments(base, update orderedMap, budgets ...*parseBudget) orderedMap {
	out, _ := mergeDocumentsWithInheritance(base, update, budgetFrom(budgets))
	return out
}

// mergeDocumentsWithInheritance reports whether any base entries remain in
// the result. This lets callers retain the provenance of mapping identities
// when a recursive overlay inherits values from an earlier document.
func mergeDocumentsWithInheritance(base, update orderedMap, b *parseBudget) (orderedMap, bool) {
	defer b.enter()()
	b.node(len(base))
	out := append(orderedMap(nil), base...)
	retainsBase := false
	for _, entry := range update {
		b.step(len(out) + 1)
		b.node(len(out) + 1)
		existingEntry, found := out.entry(entry.key)
		existing := existingEntry.value
		baseMap, baseIsMap := existing.(orderedMap)
		updateMap, updateIsMap := entry.value.(orderedMap)
		value := entry.value
		if found && baseIsMap && updateIsMap {
			var nestedRetains bool
			value, nestedRetains = mergeDocumentsWithInheritance(baseMap, updateMap, b)
			retainsBase = retainsBase || nestedRetains
			if nestedRetains {
				entry.keyTagConflict = entry.keyTagConflict || existingEntry.keyTagConflict || existingEntry.keyTag != entry.keyTag
				entry.keyTag = existingEntry.keyTag
				entry.valueTagConflict = entry.valueTagConflict || existingEntry.valueTagConflict || existingEntry.valueTag != entry.valueTag
			}
		}
		entry.value = value
		out = out.withEntry(entry)
	}
	for _, entry := range base {
		b.step(1)
		if _, updated := update.get(entry.key); !updated {
			retainsBase = true
		}
	}
	return out, retainsBase
}

func ruleFromDocument(document orderedMap, budgets ...*parseBudget) (*sigmaRule, error) {
	b := budgetFrom(budgets)
	rule := &sigmaRule{}
	if detection, ok := document.entry("detection"); ok {
		b.step(1)
		if detection.keyTag != "!!str" || detection.keyTagConflict {
			const diagnostic = "sigma rule 'detection' key must be a string"
			b.output(len(diagnostic))
			return nil, errors.New(diagnostic)
		}
		rule.Detection, _ = detection.value.(orderedMap)
	}
	if rule.Detection == nil {
		return nil, fmt.Errorf("sigma rule missing 'detection' block")
	}
	condition, ok := rule.Detection.entry("condition")
	if !ok {
		return nil, fmt.Errorf("sigma rule missing 'detection.condition'")
	}
	if timeframe, present := rule.Detection.entry("timeframe"); present {
		b.step(1)
		if timeframe.keyTag != "!!str" || timeframe.keyTagConflict {
			const diagnostic = "sigma rule 'detection.timeframe' key must be a string"
			b.output(len(diagnostic))
			return nil, errors.New(diagnostic)
		}
		text, ok := timeframe.value.(string)
		if !ok || timeframe.valueTag != "!!str" || timeframe.valueTagConflict {
			const diagnostic = "sigma rule 'detection.timeframe' must be a string"
			b.output(len(diagnostic))
			return nil, errors.New(diagnostic)
		}
		b.step(len(text)) // Account for the trim scan before inspecting the string.
		trimmed := strings.TrimSpace(text)
		if trimmed == "" {
			const diagnostic = "sigma rule 'detection.timeframe' must not be empty"
			b.output(len(diagnostic))
			return nil, errors.New(diagnostic)
		}
		b.step(len(trimmed)) // Account for complete numeric recognition before matching.
		if numericTextRe.MatchString(trimmed) {
			const diagnostic = "sigma rule 'detection.timeframe' must include a time unit"
			b.output(len(diagnostic))
			return nil, errors.New(diagnostic)
		}
	}
	if err := validateDetectionConditionSource(condition, b); err != nil {
		return nil, err
	}
	rule.Title = documentString(document, "title", b)
	rule.ID = documentString(document, "id", b)
	rule.Name = documentString(document, "name", b)
	rule.Status = documentString(document, "status", b)
	rule.Level = documentString(document, "level", b)
	rule.Tags = documentStrings(document, "tags", b)
	scope, err := scopeStringsFromDocument(document, b)
	if err != nil {
		return nil, err
	}
	rule.Scope = scope
	if value, ok := document.get("logsource"); ok {
		source, ok := value.(orderedMap)
		if !ok {
			const diagnostic = "sigma rule 'logsource' must be a mapping"
			b.output(len(diagnostic))
			return nil, errors.New(diagnostic)
		}
		rule.LogSource = logSource{
			Category: documentString(source, "category", b),
			Product:  documentString(source, "product", b),
			Service:  documentString(source, "service", b),
		}
	}
	return rule, nil
}

// scopeStringsFromDocument reads the Sigma 2.1 scope list without coercing authored YAML
// values. Scope is an optional sequence of strings, each at least two Unicode
// code points long.
func scopeStringsFromDocument(document orderedMap, b *parseBudget) ([]string, error) {
	entry, present := document.entry("scope")
	if !present {
		return nil, nil
	}
	fail := func(message string) ([]string, error) {
		b.output(len(message))
		return nil, errors.New(message)
	}
	if entry.keyTag != "!!str" {
		return fail("sigma rule 'scope' key must be a string")
	}
	if entry.keyTagConflict {
		return fail("sigma rule 'scope' key has conflicting YAML tags")
	}
	values, ok := entry.value.([]any)
	if entry.valueTag != "!!seq" || !ok {
		return fail("sigma rule 'scope' must be a sequence of strings")
	}
	if len(entry.sequenceTags) != len(values) {
		return fail("sigma rule 'scope' must be a sequence of strings")
	}
	b.node(len(values))
	out := make([]string, len(values))
	for i, value := range values {
		b.step(1)
		text, isString := value.(string)
		if !isString || entry.sequenceTags[i] != "!!str" {
			return fail("sigma rule 'scope' entries must be strings")
		}
		b.step(len(text))
		if utf8.RuneCountInString(text) < 2 {
			return fail("sigma rule 'scope' entries must contain at least 2 Unicode characters")
		}
		b.output(len(text))
		out[i] = text
	}
	return out, nil
}

func documentString(document orderedMap, key string, budgets ...*parseBudget) string {
	value, ok := document.get(key)
	if !ok || value == nil {
		return ""
	}
	return budgetFrom(budgets).formatValue(value)
}

func validateDetectionConditionSource(entry mapEntry, b *parseBudget) error {
	b.step(1)
	if entry.keyTag != "!!str" || entry.keyTagConflict {
		const diagnostic = "sigma rule 'detection.condition' key must be a string"
		b.output(len(diagnostic))
		return errors.New(diagnostic)
	}
	switch value := entry.value.(type) {
	case string:
		if entry.valueTag != "!!str" || entry.valueTagConflict {
			const diagnostic = "sigma rule 'detection.condition' must be a YAML string"
			b.output(len(diagnostic))
			return errors.New(diagnostic)
		}
	case []any:
		if entry.valueTag != "!!seq" || entry.valueTagConflict {
			const diagnostic = "sigma rule 'detection.condition' list must be a YAML sequence"
			b.output(len(diagnostic))
			return errors.New(diagnostic)
		}
		for i, item := range value {
			b.step(1)
			if _, ok := item.(string); ok && (i >= len(entry.sequenceTags) || entry.sequenceTags[i] != "!!str") {
				return errors.New(b.formatError("sigma rule 'detection.condition' list item %d must be a YAML string", i+1))
			}
		}
	}
	return nil
}
