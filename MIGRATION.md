# Global-filter condition modes

`ExtractFileV2` and `ExtractFileV2Context` preserve this parser's existing
global-filter selector behavior, now named `GlobalFilterConditionModeLegacy`
and serialized as `legacy`. It excludes private identifiers from `them` and
from patterns that do not start with `_`, while explicit underscore-prefixed
patterns can select them; Sigma v2.1 clearly excludes private identifiers from
`them` but does not clearly settle that explicit-pattern case. New options-based
V2 APIs allow callers to select `GlobalFilterConditionModePySigma` for
pySigma's filter-selector behavior, which includes private identifiers in
`them` and wildcard quantifiers. `GlobalFilterV2.ConditionMode` identifies the
parser mode used to produce `Expression`; divergent matches add a
`FileV2.Warnings` diagnostic naming `legacy` and `pySigma`. A private-only
`them` filter still fails under the default legacy mode and resolves only when
the pySigma mode is explicitly chosen. Ordinary detection rules are unaffected.
Adding `ConditionMode` to the exported `GlobalFilterV2` struct changes unkeyed
Go composite literals; use keyed literals.

# Explicit percentile metadata

`FileV2` correlations can carry an authoritative `percentile` JSON field
(`CorrelationV2.Percentile` in Go), containing the exact decimal integer option
from `condition.percentile`. A non-nil option identifies the newer
percentile-of-numeric-values form; nil retains the formal optionless
percentage-of-occurrences form. Consumers must check the field before choosing
an interpretation. Other option scalar forms remain unsupported and receive an
error; the parser does not enforce a percentile range. `ExtractFile` and
`ExtractFileContext` still reject the explicit option. Adding this field to
`CorrelationV2` changes unkeyed Go composite literals; use keyed literals.

# Opt-in multi-field correlation metadata

`ExtractFileV2` and `ExtractFileV2Context` expose `MetricFields` on a separate
correlation graph, preserving all value-count fields. A scalar metric field is
a one-element list. The original APIs and `Correlation.Field` remain unchanged
and still reject multi-field lists, so existing consumers cannot silently drop
fields. V2 consumers must handle the complete list as one metric and determine
how their target implements the Sigma AND wording; see the README for the
specification ambiguity and the tuple-count motivation.

# Modifier and null preservation

Conditions using `expand` now include `expansion.source` and ordered
`expansion.modifiers`, preserving the YAML-decoded scalar before Sigma escape
processing. Use these fields for placeholder processing: legacy `Value` and
`WildcardValue` can collapse different authored escapes. Expansion values no
longer fold into legacy flat `Alternatives`; consumers relying on that grouping
should use the separate conditions or `Expression`. `RequiresExpansion` and
legacy match fields remain available. The parser does not resolve placeholders;
Sigma's specification and current pySigma documentation describe different
percent-escape handling, so select a processing policy explicitly.

Legacy flat `Conditions` now retain authored field-name case when grouping or
deduplicating. Conditions on `User` and `user` no longer merge, even if their
values match. Consumers that previously relied on case-folded names should
apply target-specific field mapping themselves. Value case behavior is
unchanged. Mixed-connector duplicate removal can additionally produce a flat
projection warning; use `Expression` for complete Boolean semantics.

`contains|fieldref`, `startswith|fieldref`, and `endswith|fieldref` now report
errors, including when other modifiers intervene. These previously produced a
field reference even though the position modifier introduced wildcards. Use
`fieldref` before the position modifier when that is the intended match.
Numeric comparison and `fieldref` combinations remain supported in either order
as a parser extension. As with other invalid entries, callers must check
`Errors` before consuming results, which may contain valid sibling entries.

Unfielded keyword values consisting only of `*` characters (and the empty
keyword string) now produce `Operator == "matches"`, `Value == ".*"`,
`DotAll == true`, and authoritative `WildcardValue` tokens. Previously they
incorrectly produced an existence test on an empty field name. An empty
`Field` still means search the full event; consumers must retain that scope
when lowering the wildcard operand. Fielded `User: '*'` retains its legacy
existence-test representation. Negation applies to the event-wide predicate.

Rules that previously accepted textual `exists` values, scalar `|all`, null
members of field-value lists, empty selections or field-value lists, and
non-string inputs to string-only modifiers now report `Errors`. Check errors
before using a parsed rule. A nonempty authored singleton list remains valid
for `|all`, regardless of duplicate removal. Generic numeric values remain
valid for `contains`, `startswith`, `endswith`, and `cased`.

Authored `Field: null` now sets `Condition.NullTest == true` in the flat and
resolved models, including semantic output. `Field|exists: false` has
`NullTest == false`. Both retain `Operator == "exists"` and `Value == "false"`
for existing readers. Consumers lowering Sigma to a target should check
`NullTest` first and decide how that target represents a Sigma null test.
`Field|neq: null` and `condition: not sel` retain whole-entry negation.

Correlation thresholds now expose `CorrelationCondition.NumberText` and JSON's
`number_text` field with the exact canonical number from the YAML source.
`CorrelationCondition.Value` remains a `float64` compatibility projection and
can be rounded; use `NumberText` whenever it is non-empty. Precision-changing
thresholds whose normalized decimal differs from the float projection add a
file warning to help existing consumers find places where they still rely on
`Value`. Implicit integer-form thresholds that cannot be represented exactly
as `float64` remain errors; explicitly tagged `!!float` values retain float
semantics even when their source digits look like an integer. Adding
`NumberText` is additive for JSON and keyed Go
literals, but callers using unkeyed `CorrelationCondition` literals must add
the new field or switch to keyed literals.

For Boolean groups, use `ParseResult.Expression` or
`SemanticQuery.Expression`. The legacy `Conditions` projections cannot encode
arbitrary parentheses, though they retain each leaf's modifier metadata.

Modifier chains that combine `expand` with `base64`, `base64offset`, a UTF
encoding, or `windash` now report an error in either order. The current condition
model cannot preserve the ordered placeholder processing those chains require.
