# Sigma temporal correlation range conditions

## Intent

Support the Sigma correlation specification's two-comparison range form on `temporal` and `temporal_ordered` correlation metadata. These condition records are currently rejected by a temporal-only cardinality check even though the formal specification defines two comparisons joined by AND as a range.

## Goal

For both temporal correlation types, accept a condition mapping with one comparison or two range comparisons, preserving source order, operator, numeric projection, and canonical numeric text. Continue rejecting more than two comparisons. Confirm this through all four public legacy/V2 file extraction APIs.

## Non-goals

Do not validate whether the two comparisons form a satisfiable interval or interpret their runtime matching behavior. Do not execute correlations, change event counting or order, alter ordinary aggregation rules, or claim backend equivalence.

## Specification basis

The [Sigma Correlation Rules Specification, Condition](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html#condition) defines `gt`, `gte`, `lt`, `lte`, `eq`, and `neq` criteria and explicitly permits two mapping entries as an AND range. The temporal and ordered temporal sections define the condition as the count of distinct event types in the time frame.

## Independent expected result

Given a temporal correlation with `condition: {gt: 1, lte: 2}`, extraction succeeds and exposes the ordered conditions `gt` with `Value: 1` and `NumberText: "1"`, then `lte` with `Value: 2` and `NumberText: "2"`. The same expectation applies to `temporal_ordered`. A three-comparison condition is rejected. This is a structural parser projection only.
