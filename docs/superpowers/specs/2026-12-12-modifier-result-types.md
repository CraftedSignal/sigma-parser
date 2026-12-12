# Numeric modifier results and case constraints

## Confirmed problem

`Timestamp|hour|cased: 12` publishes a complete numeric date-part condition
with `CaseSensitive: true`. `cased|hour` and `cased|gt` likewise pass, whereas
the reverse comparison order fails. Modifier validation tracks several flags
independently and loses the effective numeric role after a time transform.

The official Sigma modifiers appendix defines ordered application and numeric
time-part values. CI-pinned pySigma 2.1.1 at
`2b8f7ede906e3037c98c8b2e4b850c5a98d900a3` rejects these chains through actual
rule parsing: timestamp parts are numeric, and cased requires strings.

## Required behavior

Numeric comparisons and time-part transformations cannot consume or produce
an active case constraint. Enforce this consistently in both modifier orders,
including list-level `all`/`neq` interleaving and comparison-plus-fieldref
roles. Preserve the supported `hour|gte` numeric chain and its exact operand
metadata. Invalid combinations must have diagnostics and no authoritative
expression, with existing best-effort projection rules retained.

Preserve documented extensions: cased on an authored numeric/Boolean scalar,
and `fieldref|cased`. Preserve encodings/fieldref that deliberately clear an
earlier case marker and a later cased that restores it. This change concerns
the effective modifier result role, not a global authored-scalar restriction.

Use the smallest shared compatibility state/predicates for numeric results
and case constraints. Avoid an isolated hour/cased blacklist and avoid a new
general type engine. Comparison and time branches must consult the same
numeric-entry rule; cased must consult the numeric-result role even when the
stored base kind is fieldref or default string. Reject incompatible roles
before publishing authoritative conditions. Existing budget paths remain.

## Evidence and verification

Write a failing public regression first. Add finite independently authored
controls across all six time parts, four comparisons, both modifier orders,
list/negation interleaving and representative fieldrefs. Distinguish shared
reference rules from intentional Go extensions in fixture expectations.
Check extraction/context/semantic APIs and typed JSON at representative
boundaries; preserve valid modifier metadata and source types.

Extend the existing pinned pySigma differential harness and mandatory CI/release
selection rather than creating another oracle or upgrading dependencies.
Reference checks use full rule parsing and explicit authored accept/reject
expectations, not parser round trips or generated expected verdicts.

Run the cheap full root Go suite at the first compiling integration checkpoint;
group and repair shared failures before expanding regressions. Freeze for
independent review, then final full suite/lint and exact-head hosted gates.
Reuse existing bounded mutation targets; no new corpus or mutation framework.

## Sources

- https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html
- https://github.com/SigmaHQ/pySigma/blob/2b8f7ede906e3037c98c8b2e4b850c5a98d900a3/sigma/modifiers.py
- https://github.com/SigmaHQ/pySigma/blob/2b8f7ede906e3037c98c8b2e4b850c5a98d900a3/sigma/types.py#L763
