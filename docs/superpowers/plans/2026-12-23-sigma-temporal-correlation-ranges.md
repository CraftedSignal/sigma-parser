# Sigma temporal correlation range plan

> **For agentic workers:** Follow the parser workspace and Sigma repository `AGENTS.md`. Add independent expectations first and confirm RED before changing production code.

**Goal:** Accept one comparison or a two-comparison range for temporal and temporal_ordered Sigma correlations while preserving the existing maximum of two comparisons.

**Specification:** The formal Sigma correlation spec explicitly permits two condition mapping entries joined by AND as a range. This task changes structural parsing only.

## Ownership

- Implementer owns `correlation.go` and `correlation_test.go`.
- Root owns README and `.github/parser-contract.json` evidence updates and integration.
- No backend execution, range satisfiability, or correlation evaluation claims.

## Independent expected result

For each temporal type, `gt: 1` and `lte: 2` must produce one correlation with two ordered `CorrelationCondition` values: `{Operator: "gt", Value: 1, NumberText: "1"}` then `{Operator: "lte", Value: 2, NumberText: "2"}`. `ExtractFile`, `ExtractFileContext`, `ExtractFileV2`, and `ExtractFileV2Context` must agree. A condition with three comparisons remains an error in all four APIs.

## Task 1

1. Add the public API expectations and confirm they fail before implementation.
2. Replace the temporal-only one-condition cap with the same two-comparison range limit already used for other correlation conditions.
3. Run focused correlation tests and the full root Go suite at the first compiling integration checkpoint.
4. Self-review and report RED/GREEN evidence and the exact checks.
