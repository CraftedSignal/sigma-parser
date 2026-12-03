package sigma

import "context"

// FileV2 is the opt-in file representation with lossless correlation metrics
// and separate, unapplied global filters.
type FileV2 struct {
	Filters      []*GlobalFilterV2 `json:",omitempty"`
	Rules        []*ParseResult
	Correlations []*CorrelationV2
	Errors       []string
	Warnings     []string
}

// GlobalFilterConditionMode selects how underscore-prefixed filter selections
// participate in global-filter quantifiers. The zero value preserves this
// parser's existing selector behavior.
type GlobalFilterConditionMode string

const (
	// GlobalFilterConditionModeLegacy preserves the selector behavior that
	// predates this option: broad quantifiers omit private names, while an
	// explicit pattern starting with _ can select them.
	GlobalFilterConditionModeLegacy GlobalFilterConditionMode = "legacy"
	// GlobalFilterConditionModePySigma applies pySigma filter-name namespace
	// matching, which may include underscore-prefixed selections in quantifiers.
	GlobalFilterConditionModePySigma GlobalFilterConditionMode = "pysigma"
)

// FileV2Options contains opt-in compatibility policies for global filters.
// These options never change ordinary detection-rule semantics.
type FileV2Options struct {
	GlobalFilterConditionMode GlobalFilterConditionMode
}

// CorrelationV2 preserves a metric's complete field list. MetricFields is nil
// when no metric field is specified, and otherwise holds every field in authored
// order. It is not a set of alternative correlation conditions.
type CorrelationV2 struct {
	Title, ID, Name, Level, Status string
	Tags                           []string
	Type                           CorrelationType
	Rules                          []CorrelationRuleV2
	GroupBy                        []string
	Aliases                        map[string]map[string]string
	Timespan                       string
	MetricFields                   []string
	Conditions                     []CorrelationCondition
	Generate                       bool
	// Percentile is the exact decimal integer option from condition.percentile,
	// or nil when absent. Its presence identifies the newer percentile-of-values
	// form; it is distinct from the optionless formal-specification form.
	// Consumers must validate any bounds required by their target.
	Percentile *string `json:"percentile,omitempty"`
}

// CorrelationRuleV2 refers to a detection rule or another V2 correlation.
type CorrelationRuleV2 struct {
	Name        string
	Rule        *ParseResult
	Correlation *CorrelationV2
	Absent      bool
}

// ExtractFileV2 preserves complete correlation metrics and unapplied filters.
// Global-filter conditions use this parser's legacy selector behavior.
func ExtractFileV2(yamlContent string) *FileV2 {
	return ExtractFileV2Context(context.Background(), yamlContent)
}

// ExtractFileV2Context shares parsing and conversion limits and cancellation.
// Global-filter conditions use this parser's legacy selector behavior.
func ExtractFileV2Context(ctx context.Context, yamlContent string) *FileV2 {
	return ExtractFileV2ContextWithOptions(ctx, yamlContent, FileV2Options{})
}

// ExtractFileV2WithOptions parses a file using explicit V2 compatibility
// options. The zero-value options preserve the parser's legacy selector mode.
func ExtractFileV2WithOptions(yamlContent string, options FileV2Options) *FileV2 {
	return ExtractFileV2ContextWithOptions(context.Background(), yamlContent, options)
}

// ExtractFileV2ContextWithOptions shares parsing, conversion limits and
// cancellation while applying explicit V2 compatibility options.
func ExtractFileV2ContextWithOptions(ctx context.Context, yamlContent string, options FileV2Options) *FileV2 {
	return guarded(ctx, yamlContent, func(b *parseBudget) *FileV2 {
		return extractFileV2WithOptions(yamlContent, b, options)
	}, func(message string) *FileV2 { return &FileV2{Errors: []string{message}} })
}

func extractFileV2(yamlContent string, b *parseBudget) *FileV2 {
	return extractFileV2WithOptions(yamlContent, b, FileV2Options{})
}

func extractFileV2WithOptions(yamlContent string, b *parseBudget, options FileV2Options) *FileV2 {
	b.input(yamlContent)
	mode := options.GlobalFilterConditionMode
	if mode == "" {
		mode = GlobalFilterConditionModeLegacy
	}
	if mode != GlobalFilterConditionModeLegacy && mode != GlobalFilterConditionModePySigma {
		return &FileV2{Errors: []string{b.formatError("unsupported global-filter condition mode %q", mode)}}
	}
	b.node(1)
	b.globalFilters = make([]*GlobalFilterV2, 0)
	b.globalFilterConditionMode = mode
	b.metricFields = make(map[*Correlation][]string)
	b.percentiles = make(map[*Correlation]string)
	return fileToV2(extractFile(yamlContent, b), b)
}

func fileToV2(f *File, b *parseBudget) *FileV2 {
	b.node(1 + len(f.Correlations))
	if b.globalFiltersSeen && len(f.Errors) > 0 {
		return &FileV2{Errors: f.Errors}
	}

	out := &FileV2{Rules: f.Rules, Errors: f.Errors, Warnings: f.Warnings}
	if len(b.globalFilterWarnings) > 0 {
		b.stringsOutput(b.globalFilterWarnings)
		b.node(len(out.Warnings) + len(b.globalFilterWarnings))
		seen := make(map[string]bool, len(out.Warnings)+len(b.globalFilterWarnings))
		for _, warning := range out.Warnings {
			seen[warning] = true
		}
		for _, warning := range b.globalFilterWarnings {
			if !seen[warning] {
				seen[warning] = true
				out.Warnings = append(out.Warnings, warning)
			}
		}
	}
	if len(b.globalFilters) > 0 {
		b.node(len(b.globalFilters))
		out.Filters = append([]*GlobalFilterV2(nil), b.globalFilters...)
		for _, filter := range out.Filters {
			b.globalFilterOutput(filter)
		}
	}
	memo := make(map[*Correlation]*CorrelationV2)
	var convert func(*Correlation) *CorrelationV2
	convert = func(c *Correlation) *CorrelationV2 {
		b.step(1)
		if c == nil {
			return nil
		}
		if result := memo[c]; result != nil {
			return result
		}
		defer b.enter()()
		b.node(1 + len(c.Tags) + len(c.GroupBy) + len(c.Conditions) + len(c.Rules) + len(c.Aliases))
		result := &CorrelationV2{Title: c.Title, ID: c.ID, Name: c.Name, Level: c.Level, Status: c.Status,
			Tags: append([]string(nil), c.Tags...), Type: c.Type, GroupBy: append([]string(nil), c.GroupBy...),
			Timespan: c.Timespan, Conditions: append([]CorrelationCondition(nil), c.Conditions...), Generate: c.Generate}
		memo[c] = result
		if percentile, ok := b.percentiles[c]; ok {
			b.node(1)
			b.step(len(percentile) + 1)
			b.output(len(percentile))
			result.Percentile = &percentile
		}
		fields := b.metricFields[c]
		if len(fields) == 0 && c.Field != "" {
			fields = []string{c.Field}
		}
		b.node(len(fields))
		for _, name := range fields {
			b.step(1)
			b.output(len(name))
			result.MetricFields = append(result.MetricFields, name)
		}
		if c.Aliases != nil {
			result.Aliases = make(map[string]map[string]string, len(c.Aliases))
			for alias, rules := range c.Aliases {
				b.step(1)
				b.node(len(rules))
				copied := make(map[string]string, len(rules))
				for name, value := range rules {
					b.step(1)
					copied[name] = value
				}
				result.Aliases[alias] = copied
			}
		}
		if c.Rules != nil {
			result.Rules = make([]CorrelationRuleV2, 0, len(c.Rules))
		}
		for _, ref := range c.Rules {
			b.step(1)
			result.Rules = append(result.Rules, CorrelationRuleV2{Name: ref.Name, Rule: ref.Rule, Correlation: convert(ref.Correlation), Absent: ref.Absent})
		}
		return result
	}
	if f.Correlations != nil {
		out.Correlations = make([]*CorrelationV2, 0, len(f.Correlations))
	}
	for _, correlation := range f.Correlations {
		out.Correlations = append(out.Correlations, convert(correlation))
	}
	return out
}

// GroupByFor resolves correlation group aliases for a referenced rule.
func (c *CorrelationV2) GroupByFor(rule string) []string {
	fields := make([]string, len(c.GroupBy))
	for i, field := range c.GroupBy {
		fields[i] = field
		if resolved, ok := c.Aliases[field][rule]; ok {
			fields[i] = resolved
		}
	}
	return fields
}

// DetectionRules returns standalone and referenced detection rules once each.
func (f *FileV2) DetectionRules() []*ParseResult {
	rules := append([]*ParseResult(nil), f.Rules...)
	seenRules := make(map[*ParseResult]bool, len(rules))
	for _, rule := range rules {
		seenRules[rule] = true
	}
	seen := make(map[*CorrelationV2]bool)
	var visit func(*CorrelationV2)
	visit = func(c *CorrelationV2) {
		if c == nil || seen[c] {
			return
		}
		seen[c] = true
		for _, ref := range c.Rules {
			if ref.Correlation != nil {
				visit(ref.Correlation)
			} else if ref.Rule != nil && !seenRules[ref.Rule] {
				seenRules[ref.Rule] = true
				rules = append(rules, ref.Rule)
			}
		}
	}
	for _, c := range f.Correlations {
		visit(c)
	}
	return rules
}
