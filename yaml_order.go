package sigma

import (
	"fmt"
	"math/big"
	"strings"

	"gopkg.in/yaml.v3"
)

// mapEntry is one key/value pair of a YAML mapping.
type mapEntry struct {
	key              string
	value            any
	keyTag           string
	valueTag         string
	sequenceTags     []string
	pendingSequence  *yaml.Node
	keyTagConflict   bool
	valueTagConflict bool
}

// orderedMap is a YAML mapping decoded in document order. Sigma ANDs the
// fields of a selection, and keeping the authored order makes extraction and
// compiled queries deterministic instead of following Go map iteration.
type orderedMap []mapEntry

func (m orderedMap) get(key string) (any, bool) {
	for _, entry := range m {
		if entry.key == key {
			return entry.value, true
		}
	}
	return nil, false
}

func (m orderedMap) entry(key string) (mapEntry, bool) {
	for _, entry := range m {
		if entry.key == key {
			return entry, true
		}
	}
	return mapEntry{}, false
}

// decodeOrdered converts a YAML node into plain Go values, decoding mappings
// as orderedMap. Timestamps keep their source text: a detection value such as
// 2024-01-02 is a string to match, not a time. An integer too large for
// int64 and uint64 is a *big.Int, as yaml.v3's float64 would lose digits.
func decodeOrdered(node *yaml.Node, budgets ...*parseBudget) (any, error) {
	return decodeOrderedScope(node, budgetFrom(budgets), documentScope)
}

type yamlScope int

const (
	ordinaryScope yamlScope = iota
	documentScope
	detectionScope
	numericScope
	correlationScope
	correlationConditionScope
	correlationAliasesScope
	correlationAliasFieldsScope
	globalFilterScope
	globalFilterLogSourceScope
)

func decodeOrderedScope(node *yaml.Node, b *parseBudget, scope yamlScope) (any, error) {
	defer b.visitYAML(node)()
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) == 0 {
			return nil, nil
		}
		return decodeOrderedScope(node.Content[0], b, scope)
	case yaml.AliasNode:
		return decodeOrderedScope(node.Alias, b, scope)
	case yaml.MappingNode:
		b.node(len(node.Content) / 2)
		out := make(orderedMap, 0, len(node.Content)/2)
		outIndex := make(map[yamlMapIndexKey]int, len(node.Content)/2)
		seen := make(map[string]struct{}, len(node.Content)/2)
		seenCondition, seenTimeframe := false, false
		for i := 0; i+1 < len(node.Content); i += 2 {
			keyNode := node.Content[i]
			key, err := decodeOrderedKey(keyNode, b)
			if err != nil {
				return nil, err
			}
			if keyNode.Tag == "!!merge" {
				if _, duplicate := seen[key]; duplicate {
					return nil, fmt.Errorf("duplicate YAML mapping key %q", key)
				}
				seen[key] = struct{}{}
				if err := validateYAMLMergeSourceTags(node.Content[i+1], scope, b); err != nil {
					return nil, err
				}
				value, err := decodeOrderedScope(node.Content[i+1], b, scope)
				if err != nil {
					return nil, err
				}
				sources, err := yamlMergeMappings(value)
				if err != nil {
					return nil, err
				}
				rootSourceTags := rootCorrelationMergeSourceTags(node.Content[i+1], sources, scope, b)
				for sourceIndex, source := range sources {
					if scope == documentScope && sourceIndex < len(rootSourceTags) && rootSourceTags[sourceIndex] {
						if index, contributes := sourceIndexForKey(source, "correlation", b); contributes {
							source[index].valueTagConflict = true
						}
						if index, contributes := sourceIndexForKey(source, "filter", b); contributes {
							source[index].valueTagConflict = true
						}
					}
					for _, entry := range source {
						b.step(1)
						indexKey := orderedMapIndexKey(entry.key, scope)
						if index, exists := outIndex[indexKey]; exists {
							if tracksEntryKeyTagConflicts(scope, entry.key) && out[index].keyTag != entry.keyTag {
								out[index].keyTagConflict = true
							}
							out[index].keyTagConflict = out[index].keyTagConflict || entry.keyTagConflict
						} else {
							outIndex[indexKey] = len(out)
							out = append(out, entry)
						}
					}
				}
				continue
			}
			_, duplicate := seen[key]
			if scope == detectionScope {
				switch key {
				case "condition":
					duplicate = seenCondition
					seenCondition = true
				case "timeframe":
					duplicate = seenTimeframe
					seenTimeframe = true
				}
			}
			if duplicate && (scope != correlationConditionScope || key != "field") {
				return nil, fmt.Errorf("duplicate YAML mapping key %q", key)
			}
			seen[key] = struct{}{}
			childScope := scope
			switch scope {
			case documentScope:
				childScope = ordinaryScope
				switch key {
				case "detection":
					childScope = detectionScope
				case "correlation":
					childScope = correlationScope
				case "filter":
					childScope = globalFilterScope
				case "logsource":
					childScope = globalFilterLogSourceScope
				}
			case globalFilterScope:
				childScope = numericScope
				if key == "condition" || key == "rules" {
					childScope = ordinaryScope
				}
			case globalFilterLogSourceScope:
				childScope = ordinaryScope
			case detectionScope:
				childScope = numericScope
				if key == "condition" || key == "timeframe" {
					childScope = ordinaryScope
				}
			case correlationScope:
				childScope = ordinaryScope
				switch key {
				case "condition":
					childScope = correlationConditionScope
				case "aliases":
					childScope = correlationAliasesScope
				}
			case correlationConditionScope:
				childScope = numericScope
				if key == "field" {
					childScope = ordinaryScope
				}
			case correlationAliasesScope:
				childScope = correlationAliasFieldsScope
			case correlationAliasFieldsScope:
				childScope = ordinaryScope
			}
			value, err := decodeOrderedScope(node.Content[i+1], b, childScope)
			if err != nil {
				return nil, err
			}
			entry := mapEntry{key: key, value: value, keyTag: effectiveYAMLTag(keyNode), valueTag: effectiveYAMLTag(node.Content[i+1])}
			sequenceNode := node.Content[i+1]
			for sequenceNode != nil && sequenceNode.Kind == yaml.AliasNode {
				sequenceNode = sequenceNode.Alias
			}
			if scope == documentScope && (key == "references" || key == "tags") && sequenceNode != nil && sequenceNode.Kind == yaml.SequenceNode {
				// Defer item-tag inventory until the complete root is known to be a
				// global-filter document. Ordinary rules can have large tag lists,
				// and should not pay filter-only provenance costs.
				entry.pendingSequence = sequenceNode
			} else if (scope == documentScope && key == "scope" || retainSequenceTags(scope, key)) && sequenceNode != nil && sequenceNode.Kind == yaml.SequenceNode {
				b.node(len(sequenceNode.Content))
				entry.sequenceTags = make([]string, len(sequenceNode.Content))
				for j, item := range sequenceNode.Content {
					b.step(1)
					entry.sequenceTags[j] = effectiveYAMLTag(item)
				}
			}
			indexKey := orderedMapIndexKey(key, scope)
			if duplicate && scope == correlationConditionScope && key == "field" {
				out = append(out, entry)
			} else if index, exists := outIndex[indexKey]; exists {
				if tracksEntryKeyTagConflicts(scope, key) {
					entry.keyTagConflict = entry.keyTagConflict || out[index].keyTagConflict || out[index].keyTag != entry.keyTag
				}
				out[index] = entry
			} else {
				outIndex[indexKey] = len(out)
				out = append(out, entry)
			}
		}
		if scope == documentScope && isGlobalFilterDocument(out) {
			for i := range out {
				sequenceNode := out[i].pendingSequence
				if sequenceNode == nil {
					continue
				}
				b.node(len(sequenceNode.Content))
				out[i].sequenceTags = make([]string, len(sequenceNode.Content))
				for j, item := range sequenceNode.Content {
					b.step(1)
					out[i].sequenceTags[j] = effectiveYAMLTag(item)
				}
				out[i].pendingSequence = nil
			}
		}
		return out, nil
	case yaml.SequenceNode:
		b.node(len(node.Content))
		out := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			value, err := decodeOrderedScope(child, b, scope)
			if err != nil {
				return nil, err
			}
			out = append(out, value)
		}
		return out, nil
	default:
		if scope == numericScope && (node.Tag == "!!int" || node.Tag == "!!float") {
			return decodeNumber(node, b)
		}
		if node.Tag == "!!timestamp" {
			return node.Value, nil
		}
		if node.Tag == "!!float" && node.Style == 0 {
			if integer, ok := new(big.Int).SetString(strings.ReplaceAll(node.Value, "_", ""), 10); ok {
				return integer, nil
			}
		}
		var value any
		if err := node.Decode(&value); err != nil {
			return nil, err
		}
		return value, nil
	}
}

func rootCorrelationMergeSourceTags(node *yaml.Node, sources []orderedMap, scope yamlScope, b *parseBudget) []bool {
	if scope != documentScope {
		return nil
	}
	resolved := resolvedYAMLNode(node)
	badContainer := resolved == nil || resolved.Tag != "!!map"
	if resolved != nil && resolved.Kind == yaml.SequenceNode {
		badContainer = resolved.Tag != "!!seq"
	}
	bad := make([]bool, len(sources))
	if resolved != nil && resolved.Kind == yaml.SequenceNode {
		for i := range sources {
			b.step(1)
			itemTagBad := i >= len(resolved.Content)
			if !itemTagBad {
				item := resolvedYAMLNode(resolved.Content[i])
				itemTagBad = item == nil || item.Kind != yaml.MappingNode || item.Tag != "!!map"
			}
			bad[i] = badContainer || itemTagBad
		}
	} else {
		for i := range sources {
			b.step(1)
			bad[i] = badContainer
		}
	}
	return bad
}

func sourceIndexForKey(source orderedMap, key string, b *parseBudget) (int, bool) {
	for i := range source {
		b.step(1)
		if source[i].key == key {
			return i, true
		}
	}
	return 0, false
}

func validateYAMLMergeSourceTags(node *yaml.Node, scope yamlScope, b *parseBudget) error {
	if !tracksKeyTagConflicts(scope) && scope != correlationScope && scope != correlationConditionScope {
		return nil
	}
	node = resolvedYAMLNode(node)
	if node == nil {
		return fmt.Errorf("invalid YAML merge source")
	}
	if node.Kind == yaml.SequenceNode {
		if node.Tag != "!!seq" {
			return fmt.Errorf("YAML merge source sequence must have a !!seq tag")
		}
		for _, item := range node.Content {
			b.step(1)
			resolved := resolvedYAMLNode(item)
			if resolved == nil || resolved.Kind != yaml.MappingNode || resolved.Tag != "!!map" {
				return fmt.Errorf("YAML merge sequence entries must have a !!map tag")
			}
		}
		return nil
	}
	if node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return fmt.Errorf("YAML merge source must have a !!map tag")
	}
	return nil
}

func resolvedYAMLNode(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	return node
}

func tracksKeyTagConflicts(scope yamlScope) bool {
	return scope == correlationAliasesScope || scope == correlationAliasFieldsScope || scope == globalFilterScope || scope == globalFilterLogSourceScope
}

func tracksEntryKeyTagConflicts(scope yamlScope, key string) bool {
	return tracksKeyTagConflicts(scope) || (scope == detectionScope && key != "condition" && key != "timeframe") || (scope == documentScope && key == "scope")
}

func retainSequenceTags(scope yamlScope, key string) bool {
	if scope == detectionScope && key == "condition" {
		return true
	}
	if scope == globalFilterScope {
		return key == "rules"
	}
	if scope == correlationConditionScope {
		return key == "field"
	}
	if scope == correlationScope {
		return key == "rules" || key == "group-by"
	}
	return false
}

func effectiveYAMLTag(node *yaml.Node) string {
	node = resolvedYAMLNode(node)
	if node == nil {
		return ""
	}
	return node.Tag
}

func yamlMergeMappings(value any) ([]orderedMap, error) {
	switch source := value.(type) {
	case orderedMap:
		return []orderedMap{source}, nil
	case []any:
		mappings := make([]orderedMap, 0, len(source))
		for _, value := range source {
			mapping, ok := value.(orderedMap)
			if !ok {
				return nil, fmt.Errorf("YAML merge sequence entries must be mappings")
			}
			mappings = append(mappings, mapping)
		}
		return mappings, nil
	default:
		return nil, fmt.Errorf("YAML merge key value must be a mapping or sequence of mappings")
	}
}

type yamlMapIndexKey struct {
	key     string
	control string
}

func orderedMapIndexKey(key string, scope yamlScope) yamlMapIndexKey {
	if scope == detectionScope {
		switch key {
		case "condition":
			return yamlMapIndexKey{control: "condition"}
		case "timeframe":
			return yamlMapIndexKey{control: "timeframe"}
		}
	}
	return yamlMapIndexKey{key: key}
}

func (b *parseBudget) visitYAML(node *yaml.Node) func() {
	b.step(1)
	b.node(1)
	leave := b.enter()
	if node == nil {
		panic(parseAbort{fmt.Errorf("invalid YAML alias target")})
	}
	if b.active[node] {
		panic(parseAbort{fmt.Errorf("cyclic YAML alias")})
	}
	b.active[node] = true
	if node.Kind == yaml.ScalarNode {
		b.decoded(len(node.Value))
	}
	return func() { delete(b.active, node); leave() }
}

func decodeOrderedKey(node *yaml.Node, b *parseBudget) (string, error) {
	defer b.visitYAML(node)()
	if node.Kind == yaml.AliasNode {
		return decodeOrderedKey(node.Alias, b)
	}
	var key string
	err := node.Decode(&key)
	return key, err
}

func (m orderedMap) without(key string) orderedMap {
	out := make(orderedMap, 0, len(m))
	for _, entry := range m {
		if entry.key != key {
			out = append(out, entry)
		}
	}
	return out
}

// with sets key to value, replacing an existing entry in place.
func (m orderedMap) with(key string, value any) orderedMap {
	return m.withEntry(mapEntry{key: key, value: value, keyTag: "!!str", valueTag: "!!str"})
}

func (m orderedMap) withEntry(replacement mapEntry) orderedMap {
	for i, entry := range m {
		if entry.key == replacement.key {
			out := append(orderedMap(nil), m...)
			out[i] = replacement
			return out
		}
	}
	return append(m, replacement)
}
