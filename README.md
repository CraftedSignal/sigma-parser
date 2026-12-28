# Sigma Parser

[![Go Reference](https://pkg.go.dev/badge/github.com/craftedsignal/sigma-parser.svg)](https://pkg.go.dev/github.com/craftedsignal/sigma-parser)
[![Go Report Card](https://goreportcard.com/badge/github.com/craftedsignal/sigma-parser)](https://goreportcard.com/report/github.com/craftedsignal/sigma-parser)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)

A production-ready Go parser for [Sigma](https://sigmahq.io/) detection rules. Extracts conditions, fields, and detection logic from YAML-based Sigma rules. Uses `yaml.v3` and a recursive descent condition parser (no ANTLR needed).

## Features

- **Full Detection Resolution**: Maps, lists, keyword lists, null values, wildcards
- **Every Sigma Modifier** (modifiers appendix v2.1.0): contains, startswith, endswith, all, exists, cased, neq, windash, re with i/m/s, base64, base64offset, utf16le/wide, utf16be, utf16, gt/gte/lt/lte, minute/hour/day/week/month/year, cidr, expand, fieldref
- **Condition Parser**: Recursive descent for AND/OR/NOT, parentheses, quantifiers (`all of them`, `1 of selection_*`)
- **Full Aggregation Support**: count/sum/min/max/avg with group-by and comparison operators, near with timeframe
- **SigmaHQ Rule Corpus**: Tested against the bundled rule repository
- **Fuzz Tested**: No panics on arbitrary input

## Installation

```bash
go get github.com/craftedsignal/sigma-parser
```

## Usage

### Basic Condition Extraction

```go
package main

import (
    "fmt"
    sigma "github.com/craftedsignal/sigma-parser"
)

func main() {
    rule := `
title: Mimikatz Usage
status: stable
level: critical
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\mimikatz.exe'
        CommandLine|contains:
            - 'sekurlsa::'
            - 'kerberos::'
    condition: selection
tags:
    - attack.credential_access
    - attack.t1003.001
`

    result := sigma.ExtractConditions(rule)

    fmt.Printf("Title: %s (Level: %s)\n", result.Title, result.Level)
    fmt.Printf("Found %d conditions:\n", len(result.Conditions))
    for _, cond := range result.Conditions {
        fmt.Printf("  Field: %s, Operator: %s, Value: %s\n",
            cond.Field, cond.Operator, cond.Value)
        if len(cond.Alternatives) > 0 {
            fmt.Printf("    Alternatives: %v\n", cond.Alternatives)
        }
    }
}
```

### Output

```
Title: Mimikatz Usage (Level: critical)
Found 2 conditions:
  Field: Image, Operator: endswith, Value: \mimikatz.exe
  Field: CommandLine, Operator: contains, Value: sekurlsa::
    Alternatives: [sekurlsa:: kerberos::]
```

### Aggregation Rules

```go
rule := `
title: Brute Force
detection:
    selection:
        EventID: 4625
    timeframe: 5m
    condition: selection | count() by SourceIP > 10
`

result := sigma.ExtractConditions(rule)

if len(result.Errors) > 0 {
    // Reject or report the invalid rule before consuming its conditions.
}
fmt.Println(result.GroupByFields) // [SourceIP]
fmt.Println(result.Commands)      // [count]
```

Selector patterns preserve authored case. Only exact lowercase `them` expands
all public search identifiers: `1 of Them` selects the identifier `Them`, and
`1 of Them*` selects names matching that case-sensitive pattern. A mixed or
uppercase literal pattern that matches no identifier produces a diagnostic.

The `detection` and `detection.condition` keys must have YAML string
provenance. A condition expressed as a string, or as a list of strings, must
also retain YAML string provenance for each string value; aliases and merge
winners are checked. Non-string condition shapes keep their existing errors.

When present, the winning `detection.timeframe` key and value must have YAML
string provenance, including through aliases and merges. Non-string keys or values
produce a parse error in `Errors`. Blank strings and strings containing only a
decimal number (including signed, fractional, and exponent forms) also produce
an error because they supply no time unit. Other strings are preserved as
authored; the parser does not fully validate duration syntax.

## Supported Sigma Features

| Feature | Status |
|---------|--------|
| Field:value maps | Supported |
| List of maps (OR) | Supported |
| Keyword lists | Supported |
| Null values | Supported |
| Wildcards (*, ?) and \ escapes | Supported; values reach Condition as literals or, for inner wildcards, regexes |
| All modifiers, v2.1.0 | Supported, with pySigma's chaining rules |
| Condition expressions | Supported |
| Quantifiers (1 of, any of, all of) | Supported; `them` excludes `_` identifiers; explicit patterns beginning with `_` can select them in this parser |
| Threshold quantifiers (N of) | Extension; `N of selection` on one named selection counts its values |
| Aggregation (count/sum/min/max/avg) | Supported |
| Near aggregation | Supported; `ExtractFile` reads it as a temporal correlation |
| Timeframe | Supported |
| LogSource metadata | Supported |
| Tags (MITRE ATT&CK) | Supported |
| Rule scope | Preserved as an optional list of strings |
| Multiple condition strings | Supported |
| Rule collections (action global/reset/repeat) | Supported; `ExtractFile` returns each rule |
| Correlation rules, v2.1.0 (all types, aliases, chaining) | Supported with the field-list boundary below; `ExtractFile` resolves references by name or id within the file |
| Warnings | `Warnings` flags exact command-line values that can only be a parameter, such as `CommandLine: -NoProfile` |

Collection `global` attributes apply to detection documents. Authored
`correlation` and `filter` documents retain their own metadata and do not replace
the detection document used by a following `repeat`. This follows the pinned
[pySigma collection dispatcher](https://github.com/SigmaHQ/pySigma/blob/2b8f7ede906e3037c98c8b2e4b850c5a98d900a3/sigma/collection.py#L202).
The optional [rule scope](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#scope)
is returned in `Scope` on extraction and semantic results. It must be a list of
strings with at least two Unicode characters per entry; the parser preserves
the values without interpreting how to apply them.
The legacy collection specification predates these meta rules and describes
globals as applying to all following rule documents; their interaction is
ambiguous in that wording. Earlier versions of this parser merged globals into
meta documents too, which could fabricate correlation identities or contaminate
filter log sources. Define correlation aliases and other meta attributes directly
on the meta document. Accumulated detection globals, recursive overlays, and
`reset` behavior remain unchanged.

Detection search identifiers retain their exact case. Only lowercase `condition`
and legacy `timeframe` are control keys; `Condition` and `Timeframe` are ordinary
selectors, including in `all of them` and YAML merges. Differently cased names
remain distinct, while identical repeated YAML keys are rejected.

Correlation `type` and `timespan` must be YAML text scalars. Recognized
correlation keys must also be YAML text, including keys within the condition
mapping; nontext tags are not promoted into correlation syntax. Unknown
extension keys and ordinary rule metadata retain their existing handling.

Correlation rule references may use IDs or explicit names. When explicit names
are present, distinct directly referenced targets must use different names,
including when references use IDs and no aliases are declared. Unnamed targets
remain valid when referenced by ID without aliases.
Repeated references to the same target preserve their order and multiplicity;
unused documents and transitive targets do not create a local name collision.
Names are case-sensitive. Alias keys require explicit target names, while their
event field names need not occur in detection predicates. Name collisions and
invalid aliases return file-level `Errors` with no `Rules` or `Correlations` in
both legacy and V2 file APIs. These checks do not execute correlations.

Temporal and ordered temporal correlations preserve one comparison or a
two-comparison range from `condition` in source order. The formal Sigma
correlation specification defines the two entries as an AND range. The parser
retains their numeric text and does not evaluate whether the range is
satisfiable or execute the correlation.

For correlation `value_count`, `condition.field: [User]` has the same field
identity as scalar `User`. The existing `ExtractFile` and `ExtractFileContext`
reject multi-field lists with `Errors` and no `Rules` or `Correlations`, so
consumers of the legacy singular `Correlation.Field` never see a partial field.
Empty lists, empty field names, and non-string list members also produce field
shape diagnostics. A scalar literal such as `'[User Workstation]'` remains a
literal field name.

To preserve multiple fields, explicitly opt in with `ExtractFileV2` or
`ExtractFileV2Context`. Their `FileV2` and recursively linked `CorrelationV2`
results use `MetricFields` for the whole metric: a scalar or singleton becomes
one element, and a multi-field list retains its order, spelling and duplicates.
These are not alternative conditions, and `CorrelationV2` intentionally has no
singular `Field` projection. Grouping, per-rule aliases, threshold conditions,
references, diagnostics and resource limits remain available. Check `Errors`
before using either result. The [Sigma specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md#value-count-value_count)
says multiple fields are linked by AND, without spelling out the full counting
algorithm; the [specification change](https://github.com/SigmaHQ/sigma-specification/pull/163)
identifies distinct field-value tuples as its motivation. This API preserves the
fields and does not resolve that interpretation or execute a correlation.

For `value_percentile`, V2 also preserves the newer SigmaHQ guide's explicit
integer `condition.percentile` as `CorrelationV2.Percentile` (JSON `percentile`):
a decimal integer string, or absent when the option was not authored. V2
consumers **must** check it: the explicit option specifies the percentile of a
numeric field, whereas the optionless form follows the formal specification's
percentage-of-occurrences example. The exact option is separate from the
comparison thresholds in `Conditions`; it is never converted to a float. V2
supports YAML integer values for this option and diagnoses other scalar forms as
unsupported; it does not validate the percentile's range or execute it. A target
must validate the range and its interpretation. The existing `ExtractFile`
APIs continue to reject the explicit option. See the [SigmaHQ guide](https://sigmahq.io/docs/meta/correlations.html)
and [formal specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md#value-percentile-value_percentile)
for the differing descriptions.

Correlation `generate` accepts a YAML Boolean at either the document level or
inside `correlation`. A true value in either location permits referenced
rules to match independently, including referenced correlation rules. If any other
correlation references the same rule with `generate: false` (the default), that
rule remains suppressed as an independent output, matching pySigma. This replaces
the previous behavior where any true parent exposed a shared detection rule.
Generation applies to direct references; a child correlation controls generation of its own references.
Non-Boolean values produce an error instead of silently
behaving as false. Explicit nulls (including an empty `generate:`) are invalid;
omitting the attribute retains the default false behavior.

UTF-16 transformations retain an authoritative `Condition.BinaryValue` byte operand.
This preserves already-accepted terminal charset transformations structurally;
it does not guarantee backend support or Sigma validity. The SigmaHQ modifier
guide advises against ending modifier chains with charset encoders.
For operands without `tokens`, its `base64` data is lossless through JSON,
including empty byte strings, and its `operator` is one of `=`, `contains`, `startswith`, or `endswith` on the decoded
bytes. `transforms` records canonical string modifiers in authored order. When
this operand is present, consumers must use it instead of legacy `Value`,
`Operator`, and regex flags; `Negated` and `CaseSensitive` still apply. Legacy
fields remain available, but raw UTF-16 bytes in legacy strings can be replaced
by JSON encoding and must not be used as the authoritative match operand.


When a charset encoder encounters wildcards (including position modifiers applied
before encoding), `BinaryValue.operator` is `tokens`, `base64` is empty, and
`tokens` is the authoritative whole-value sequence. Each `BinaryToken` has a
`kind` of `literal`, `star`, or `any`; literal fragments carry lossless `base64`
bytes. Charset encoders transform literal fragments only and retain wildcard
order; `utf16` prepends one BOM before the entire sequence, including a leading
wildcard. Wildcards remain abstract Sigma operators: their matching unit and
encoding interpretation are the downstream backend's responsibility.
Consumers must support `tokens` or reject this unknown operator. Older clients
that fail to validate operators cannot safely consume these newly accepted
operands. Previously accepted operands retain their existing fields and JSON
shape, including positional modifiers applied after charset encoding.
Base64 and Base64offset still reject wildcard-bearing inputs; Unicode
re-encoding rejects invalid UTF-8 intermediate fragments explicitly.
UTF-16 encoding also supports non-ASCII text. The pinned pySigma oracle rejects
some such values because its intermediate representation requires valid UTF-8,
so the differential wildcard cases cover the shared ASCII domain.

Binary leaves remain separate from plain string leaves and OR alternatives.
Later Base64 transformations return ordinary text operands; Unicode re-encoding
requires valid UTF-8 intermediate text rather than silently replacing invalid
bytes. Modifiers still apply in order: `utf16le|windash` can expand a dash that
appears in the transformed bytes, matching pySigma. Encoded keyword modifiers
are unsupported; this byte representation applies to named fields.

`SemanticDetection.Keyword` is true when every successfully resolved predicate
searches the full event rather than a named field. This includes ordinary keyword
lists, modifier-only keyword mappings such as `'|all'`, and lists of keyword-only
maps. A selection containing any named-field predicate is mixed and has `Keyword`
false. This classification does not change its resolved Boolean expression.

`ParseResult.Expression` and `SemanticQuery.Expression` carry the resolved
Boolean groups, including OR between maps in a list and whole-group NOT.
Check `ExpressionIncomplete` before using either tree: when true, the tree is
partial or unavailable and consumers must reject it as an authoritative detection
predicate. Best-effort `Expression` and flat `Conditions` remain available for
diagnostics and compatibility. The flag propagates through collections and the
detection results inside `File` and `FileV2`; semantic JSON uses
`expression_incomplete`. Referenced malformed selectors, unresolved references,
and invalid conditions set it; unused malformed selectors, warnings, and errors
confined to aggregation do not. `Errors` must still be checked for overall rule
validity; a false flag only describes detection-predicate completeness.
`DetectionKeyTypesRejected` is a separate positive fact: true means at least one
selector key was rejected because its YAML tag was non-string or its merged key
tags were ambiguous. False means this specific rejection was not produced; it
does not establish source validity or predicate completeness. The fact is
available on `ParseResult` and `SemanticQuery`, and remains per-rule in `File`
and `FileV2`. Semantic JSON uses `detection_key_types_rejected`. The producer
sets it only in `resolveDetectionItems` at the selector key-tag check.
`Conditions` and `SemanticDetection.Conditions` are legacy flat projections;
their `LogicalOp` fields cannot reconstruct arbitrary grouping. Use the root
`Expression` for the whole predicate and each `SemanticDetection.Expression`
for that named selection, including selections unused by the root condition.
A selection's `ExpressionIncomplete` marks its expression as partial or
unavailable. `ConditionsMayLoseGrouping` marks structural risk in that
selection's flat projection; the named warning directs consumers to its
expression. This flag indicates risk, not proof of unequal Boolean meaning.
The root projection has its own grouping warning in `ParseResult.Warnings`
and `SemanticQuery.Warnings`.

Flat condition grouping and deduplication preserve the exact authored field
name, including case. This can produce more conditions than earlier versions
for names such as `User` and `user`. It does not change value case matching;
downstream field mapping remains the consumer's responsibility. The projection
also warns when deduplication across mixed AND/OR connectors may lose grouping.

Generated wildcard regex projections and all-star fielded string matches carry authoritative `Condition.WildcardValue`
(`wildcard_value` in JSON). Its ordered `tokens` describe a whole-value Sigma
string match: `kind: literal` matches `value` exactly without escape processing,
`kind: star` matches zero or more Unicode characters, and `kind: any` matches
exactly one Unicode character. Wildcards include line breaks. Literal `*`, `?`,
and backslashes remain literal token text. Repeated wildcard tokens retain their
authored order; positional modifiers and keyword matching appear as edge star
tokens. `CaseSensitive` and `Negated` still apply. `RequiresExpansion` still requires a processing pipeline before matching;
string tokens do not resolve placeholders. The parser does not choose a Unicode
case-folding policy for target engines.

Consumers must prefer these tokens over legacy `Value`, `Operator`, and regex
flags when present, lowering them to their own wildcard or regex dialect with
strict whole-value boundaries. Legacy regex projections are unchanged: in PCRE,
for example, a generated `$` also accepts the position before a final newline,
so using it directly can broaden a Sigma match. `\z` is strict in PCRE and Go
but is not portable to JavaScript or Lucene. Authored `|re` patterns receive no
wildcard operand and retain their explicit regex semantics. Byte operands remain
separate and do not receive string tokens. Wildcard operands remain separate
from authored regex leaves and legacy OR alternatives. JSON and projection
copies preserve token kind, literal contents, and ordering.

A fielded `'*'`, `'**'`, or an empty string transformed by a positional
modifier is a string wildcard match. Its legacy `Operator` and `Value` remain
`exists` and `true`, but its `WildcardValue` tokens are authoritative. An
explicit `Field|exists: true` has no such tokens and tests field presence,
including a present null value. The target decides how to lower a wildcard
string match for nulls. Existing consumers that interpret only the legacy
fields must adopt `WildcardValue` to distinguish these predicates; old output
without the metadata cannot be disambiguated retrospectively.

This additive parser representation does not repair downstream evaluators or
translators that ignore it. Such consumers must adopt the token contract or
reject predicates they cannot preserve before claiming faithful evaluation.

Sigma string wildcards `*` and `?` include line breaks. When a wildcard
requires a `matches` regex, the generated condition sets `DotAll`; consumers
must preserve this flag along with the pattern. Authored `Field|re` patterns
keep ordinary regex newline behavior unless the `s` modifier is supplied.
When `startswith` or `endswith` is chained with `re`, the regex projection adds
absolute field boundaries as `\A(?:pattern)` or `(?:pattern)\z`. These remain
absolute when `m` makes authored `^` and `$` anchors match line breaks. Sigma's
regex modifier specifies PCRE, and Go regexp also supports these anchors.
JavaScript support is experimental and requires Unicode-aware mode; Lucene
does not support these assertions. Consumers using another regex flavor must
verify support, translate the boundaries, or reject the condition rather than
use an incompatible pattern unchanged.

An authored `Field: null` sets `Condition.NullTest` in both expressions and
flat conditions. This flag is authoritative: it denotes a symbolic Sigma null
test for a target to lower. For compatibility, its `Operator` remains `exists`
and `Value` remains `false`; explicit `Field|exists: false` has the same legacy
fields with `NullTest == false`. The parser does not choose target-specific
null matching behavior. An empty string remains an ordinary equality value.

An authored Boolean equality such as `Flag: false` carries `BoolValue` as the
string `"false"` (or `"true"`); this is authoritative over the legacy
`Value`. A quoted `'false'` has no `BoolValue` and remains a string. The JSON
field is `bool_value` and is omitted when Boolean provenance is absent. Boolean
values consumed by keyword searches, `exists`, or string modifiers retain their
existing text or operator semantics. Consumers must use this metadata to
distinguish Boolean equality from string equality.

Modifier input is checked before scalar conversion. `exists` takes a YAML
Boolean and requires a field; it may precede the list-level `all` and `neq`
modifiers, while `all`/`neq` before `exists` remains invalid. Regex, CIDR,
field references, `expand`, and string transformations take authored strings.
Generic `contains`,
`startswith`, `endswith`, and `cased` still accept numeric scalars.
An active `cased` constraint cannot enter a numeric comparison or time-part
transform, and those numeric results cannot receive `cased`. This applies in
both modifier orders, including compared field references and intervening
`all`/`neq`. The supported `hour|gte` numeric chain remains valid. Existing
transforms that clear an earlier case marker retain that ordered behavior;
standalone scalar `cased` and the `fieldref|cased` extension remain supported.

`all` requires an authored nonempty list. For compatibility, a singleton list is
still parsed, but rule and semantic results and file-level warnings (including
standalone global filters in `FileV2`) report that the
[Sigma specification v2.1.0](https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html#generic-modifiers)
disallows one-item values with `all`. The warning uses the authored list
length: `[alpha, alpha]` does not trigger it even if later semantic
normalization removes the duplicate. Field references reject unescaped
wildcard patterns and resolve escaped literal `*`, `?`, and backslashes. Empty
selections, empty field-value lists, and null elements in field-value lists
produce diagnostics in `Errors`. Position modifiers (`contains`, `startswith`,
and `endswith`) cannot follow a time modifier, whose result is numeric.
Comparison modifier chains accept at most one of `gt`, `gte`, `lt`, and `lte`;
a second comparison diagnoses an invalid chain rather than replacing the first.
Numeric comparisons and time-part modifiers require authored YAML numbers:
for example, `EventID|gt: 15` is valid, while `EventID|gt: '15'` is not.
Position modifiers before `fieldref` now report an error because they introduce
wildcards into the field name. Put `fieldref` first to match a referenced field
with `contains`, `startswith`, or `endswith`. Single numeric comparisons with
`fieldref` in either order remain supported as a parser extension.
Placeholder expansion applies to strings and regular expressions: `expand|fieldref`
is accepted, while `fieldref|expand` diagnoses an incompatible converted type.
Each condition with `RequiresExpansion` also carries `Expansion.Source`, the
YAML-decoded scalar before Sigma string escaping and modifiers, and
`Expansion.Modifiers`, the authored modifier names in order. Use these fields
to perform placeholder processing before relying on `Value`, `ValueReference`,
or `WildcardValue`: those projections may have already resolved escapes and
cannot distinguish all authored inputs. The expression tree already represents
list logic and negation from `all` and `neq`; do not apply those a second time
to a condition. Expansion operands stay separate in flat OR projections rather
than being folded into legacy string alternatives. The parser preserves this
input; it does not resolve placeholders or choose an expansion policy.

The [Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html#placeholders)
describes backslash-escaped percent characters, while
[pySigma's current documentation](https://sigmahq-pysigma.readthedocs.io/en/stable/reference/types.html#sigma.types.SigmaString.insert_placeholders)
describes a different interpretation. Consumers must select the policy for
their processing pipeline; preservation does not assert compatibility with
either implementation's placeholder scanner.
For safety, `expand` cannot be combined with encoding or `windash` value
transforms in either order; those chains need an ordered placeholder pipeline
that this parser does not represent.
Invalid ordinary entries can leave other valid entries in a partial result,
so callers should check `Errors`.

## Unapplied global filters (FileV2)

`ExtractFileV2` and `ExtractFileV2Context` preserve dedicated Sigma global-filter
documents in `FileV2.Filters`. Filters remain separate from event rules and
correlations, including in filter-only or interleaved files. `DetectionRules()`
does not include them. They are **not applied**: detection/correlation graphs,
conditions and outputs are unchanged.

Each `GlobalFilterV2` retains ordered, exact unresolved `Rules` references.
`RulesScalar` is non-nil only for an authored scalar and preserves its decoded
text/casing; a scalar reference also appears as a singleton in `Rules`.
An authored empty list remains a non-nil empty `Rules` slice, including through
JSON. `AnyRule` summarizes pySigma applicability for a case-insensitive scalar
`any` or an empty list; it does not apply the filter. A list containing the
literal name `any` remains a reference list (`AnyRule=false`). Referenced rules
need not be present. No rule-name/ID
resolution, logsource matching, taxonomy conversion or implicit negation is
performed. Consumers must implement those separate conversion policies.

`Condition` retains the authored string. `Expression` resolves that condition
against ordered named `Selections`, each of which also owns its independent
expression tree, including unused selections. Existing typed `Condition` operands
preserve numbers, Boolean/null tests, wildcards, field references and expansion
requirements. Inclusion and exclusion follow the authored condition's polarity;
the parser adds no extra `not`.

The zero-value global-filter mode, serialized as `legacy`, preserves this
parser's existing selector behavior. It excludes underscore-prefixed
selections from `them` and from patterns that do not begin with `_`, while an
explicit underscore-prefixed pattern can select those names. Sigma v2.1's
[condition specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html)
explicitly excludes underscore-prefixed identifiers from `them`; its wording
does not clearly settle whether an explicit wildcard pattern beginning with
`_` may select them. Accordingly, `legacy` describes the parser's behavior and
does not claim complete Sigma-spec interpretation for that pattern case.

The [pySigma filter guide](https://sigmahq-pysigma.readthedocs.io/en/stable/guides/filters.html)
and runtime include underscore-prefixed filter
selections in `them` and wildcard quantifiers. To opt into that filter-specific
behavior, use `ExtractFileV2WithOptions` or `ExtractFileV2ContextWithOptions`
with `FileV2Options{GlobalFilterConditionMode: GlobalFilterConditionModePySigma}`.
The selected mode is serialized as `GlobalFilterV2.ConditionMode` and controls
that filter's `Expression` only; it does not change ordinary detection rules or
apply the filter. When a quantifier can reach private selections differently,
`FileV2.Warnings` identifies the difference between `legacy` and `pySigma`
modes and states which mode produced `Expression`. The legacy mode continues
to reject a private-only `them` selector as unresolved; the explicit pySigma
mode resolves it. This option models only selector resolution, not pySigma's
filter application or backend behavior.

The supported formal metadata is `title`, optional `id`, `name`, `author`, `description`,
`date`, `modified`, and `taxonomy`, plus mandatory string-valued `logsource`
attributes (including `definition` or custom names). IDs are preserved strings;
UUID v4 is recommended by the specification, not required here. Dates use
`YYYY-MM-DD`.

For pySigma interoperability, filters also preserve optional `license` as a
string and `references` and `tags` as ordered string lists. These are extensions
beyond the metadata fields enumerated by the formal [Sigma Filter specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md).
Their authored strings and order are retained without URL, tag, or license
validation or backend interpretation. Unknown/custom metadata fields and
unsupported types diagnose rather than disappear.
Selections are mappings or lists; arbitrary and multiple selection names are
supported. Conditions must be Boolean selector strings: condition lists and
aggregation pipes are unsupported. Malformed filter-bearing files return only
diagnostics, with no partial rules, correlations or filters. Legacy APIs
`ExtractConditions`, `AnalyzeQuery` and `ExtractFile` explicitly reject filter
files atomically; opt in to FileV2 to preserve them.

The formal [filter specification](https://sigmahq.io/sigma-specification/specification/sigma-filters-specification.html)
and [JSON schema](https://github.com/SigmaHQ/sigma-specification/blob/main/json-schema/sigma-filters-schema.json)
define the nonempty unique string target list and mapping/list selections.
The [SigmaHQ guide](https://sigmahq.io/docs/meta/filters) additionally documents
scalar `rules: any`, arbitrary selection names and authored inclusion/exclusion.
The [pySigma filter guide](https://sigmahq-pysigma.readthedocs.io/en/stable/guides/filters.html)
additionally accepts a single string reference, treats an empty target list like
`any`, and permits common string `name`/`author` metadata. The parser preserves
these variants distinctly rather than restricting them to the formal schema
or silently applying pySigma matching/evaluation policies. Scalar `any` is
recognized [case-insensitively](https://sigmahq-pysigma.readthedocs.io/en/stable/_modules/sigma/filters.html#SigmaGlobalFilter.from_dict)
while its authored casing remains in `RulesScalar`. YAML merge/alias handling, duplicate-key diagnostics,
shared cancellation and cumulative work/condition/output limits apply to filters;
named and resolved trees are charged separately per published occurrence.

## Resource bounds and cancellation

`ExtractConditions`, `ExtractFile`, and `AnalyzeQuery` reject complete inputs
larger than `MaxInputSize` (1 MiB) before YAML decoding. The corresponding
`ExtractConditionsContext`, `ExtractFileContext`, and `AnalyzeQueryContext`
functions also accept caller cancellation. Parsing runs synchronously with a
cooperative five-second deadline; it does not leave a background parse worker.

Each operation shares these limits across all documents, YAML alias
occurrences, values, modifiers, selector references, and semantic enrichment:

| Resource | Limit |
|----------|-------|
| YAML documents | 256 |
| YAML/expression/correlation traversal depth | 64 |
| Materialized/expanded nodes and container slots | 100,000 |
| Cumulative decoded scalar bytes | 8 MiB |
| Materialized modifier variants | 10,000 |
| Materialized condition copies | 10,000 |
| Generated/copied output text | 16 MiB |
| Explicit traversal/processing work units | 4,000,000 |

These are cumulative work limits, including intermediate representations and
copies, rather than limits on the final deduplicated result. For example,
`AnalyzeQuery` charges extraction and semantic enrichment to the same budget.
Ordinary repeated aliases are supported; aliases that cycle or exceed the
cumulative bounds are rejected. Windash Cartesian products are checked before
allocation. Correlation references are also checked as expanded output, even
when their internal representation shares a referenced rule.

A resource or cancellation failure returns an error and no partial conditions,
expression, detections, or file rules. Detection semantics are never truncated
to fit a limit. Larger collections and highly expansive valid rules may need
to be split into smaller inputs.

Cancellation is cooperative, not a hard real-time or per-call heap guarantee.
The handwritten traversal and expansion stages check the context and work
budget. `yaml.v3` has no context-aware decoder: the reader and boundaries around
`Decode` check cancellation, but cannot interrupt decoder work on already
buffered bytes. The input cap bounds what reaches that decoder. The node and scalar-byte
counters cover traversal and materialization after decoding; the decoder
builds its initial YAML node tree under the input cap.

## API Reference

### Types

```go
type Condition struct {
    Field        string   // Field name (empty for keywords)
    Operator     string   // "=", "contains", "startswith", "endswith", "matches", "cidrmatch", etc.
    Value        string   // The legacy condition value
    BoolValue    string   // "true" or "false" for authored Boolean equality
    NullTest     bool     // Authoritative symbolic Sigma null test
    Negated      bool     // True if condition is negated (NOT)
    LogicalOp    string   // "AND" or "OR" connecting to previous condition
    Alternatives []string // Multiple values grouped by OR on same field
}

type ParseResult struct {
    Conditions     []Condition
    Expression     *Expression     // Resolved Boolean logic (may be partial)
    ExpressionIncomplete bool      // Reject Expression as authoritative when true
    GroupByFields  []string          // From aggregation group-by
    ComputedFields map[string]string // Always empty for Sigma
    Commands       []string          // Aggregation functions detected
    Errors         []string          // Parse errors: the rule is not valid Sigma
    Warnings       []string          // Valid Sigma that likely does not match as meant
    LogSource      *LogSource        // category/product/service
    Level          string            // informational, low, medium, high, critical
    Status         string            // experimental, test, stable
    Title          string
    Tags           []string          // MITRE ATT&CK tags
    Scope          []string          // Intended applicability scopes
}
```

### Functions

```go
// ExtractConditions parses a rule; a collection is read as the OR of its rules.
func ExtractConditions(yamlContent string) *ParseResult

// ExtractFile parses a file into its standalone rules and its outermost
// correlations, with the rules and correlations they reference resolved.
func ExtractFile(yamlContent string) *File
```

## Building

Bare `make` and `make build` compile the root Go module without running tests.
Bare `make` previously ran the race suite; explicit `make test` and `make all`
preserve that test behavior.

## Testing

```bash
# Run all tests, including the bundled SigmaHQ corpus
make test

# Run fuzz tests
make fuzz

# Run benchmarks
make benchmark
```

The bundled SigmaHQ rules exercise real detection documents, while focused
regression tests cover YAML scalar and list values, field modifiers, Boolean
and quantifier conditions, correlations, and aggregation. The rule corpus
completes without panics.

## Release batching

To merge without releasing immediately, include `[defer release]` in the head
commit message pushed to `main` (for a squash merge, in its subject or body).
Validation jobs still run; only semantic release is skipped. The marker is
case-insensitive and applies to that push's head commit. A later unmarked push
runs semantic release over conventional commits since the last tag, including
deferred changes. It does not cancel release jobs from earlier pushes.

## Contributing

Contributions are welcome! Please ensure:

1. All tests pass: `make test`
2. Code is formatted: `make fmt`
3. Linter passes: `make lint`

## License

AGPL-3.0 - see [LICENSE](LICENSE) for details.

## Related Projects

- [spl-parser](https://github.com/craftedsignal/spl-parser) - Splunk Processing Language parser
- [kql-parser](https://github.com/craftedsignal/kql-parser) - Kusto Query Language parser
- [leql-parser](https://github.com/craftedsignal/leql-parser) - Rapid7 LEQL parser
- [CraftedSignal](https://craftedsignal.com) - Detection engineering platform

## Optional reference differential testing

The [pinned local pySigma harness](testdata/differential/README.md) compares
correlation generation outputs, binary wildcard tokens, modifier case semantics,
and eagerly resolved condition structures across bounded shared-domain matrices.
These four oracle families are mandatory
in the SigmaHQ conformance workflow and release validation; they skip in normal
Go tests without the oracle environment and introduce no Python or network
requirement for those local runs.

Case handling follows the pinned pySigma value types in the shared domain:
`cased|base64` yields case-insensitive text, while `base64|cased` yields
case-sensitive text. Base64offset, UTF-16 encodings, and fieldref similarly discard
an earlier case marker. Position modifiers and expand preserve it. Actual windash
expansion discards the marker; a no-op windash preserves it, and a later cased
restores sensitivity. These are pySigma parity rules; the specification's modifier
ordering rule alone does not define whether each transform preserves case.
Authored expansion modifier order remains available in `Expansion.Modifiers`.
The existing `fieldref|cased` parser extension remains supported even though the
pinned pySigma rejects that chain.

### Windash compatibility

`windash` follows the [Sigma modifiers appendix v2.1.0](https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html#string-modifiers): every occurrence of `-`, `/`, `–`, `—`, or `―` independently expands to all five alternatives. This includes in-word, adjacent, and trailing occurrences, including slashes in paths. This broadens matches compared with the former pySigma-like word-start-only behavior. For example, `x-forwarded` also matches `x/forwarded` and the three Unicode dash variants; `-/` generates 25 alternatives.

Because this parser expands more windash occurrences than pinned pySigma,
`cased|windash` can also differ in case handling outside their shared domain.
For example, `x-forwarded` expands and loses the earlier case marker here, while
pinned pySigma leaves it unexpanded and case-sensitive. Put cased after windash
to request case-sensitive expanded alternatives.

Modifier order remains significant; each authored list value's alternatives stay ORed together, while `all` ANDs those original value groups. Expansion uses the existing cumulative work, output, and variant budgets. Rules with many interchangeable characters may now exceed those limits; a rejected or canceled parse returns errors without partial detection semantics. Semantic analysis shares its budget with enrichment and can reach a limit earlier than condition extraction.

## Real-query inventory and readiness

The fixed inventory in `.github/real-query-corpus.json` records every tracked
regular YAML file under `testdata/corpus` as one authored stream, with both
public extraction APIs. These 3,110 streams are not a count of individual YAML
documents or rules. Source provenance and full correctness remain unverified.
The inventory gate checks file hashes and the complete result matrix; it does
not establish real-world coverage. YAML stream EOF does not establish complete
Sigma syntax consumption: correlation documents and near aggregation require
additional scrutiny. Empty results are recorded rather than assumed incorrect.

With parser-testkit checked out at `e6d72bd569f390c4c38537a523e2408ee587c468`,
run the strict readiness gate (currently nonzero because evidence is missing):

```sh
mkdir -p compatibility
SIGMA_COMPATIBILITY_RESULTS=compatibility/results.jsonl go test -count=1 -run '^TestCompatibilityReport$' .
python3 /path/to/parser-testkit/scripts/compatibility_report.py --root . \
  --manifest .github/real-query-corpus.json --results compatibility/results.jsonl \
  --output compatibility/strict.json --revision "$(git rev-parse HEAD)" --gate strict
```
