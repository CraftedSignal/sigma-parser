# Correlation name identity implementation plan

> **For agentic workers:** Execute natively in the assigned isolated worktree; root owns independent review and integration.

**Goal:** Require unique explicit names among distinct directly referenced targets of each correlation.

**Architecture:** Resolve authored references as before. Build one local explicit-name index keyed to target node identity, diagnose collisions, and reuse it for aliases. Keep reference order and multiplicity unchanged.

**Tech Stack:** Go; existing YAML parser and shared parse budgets. No dependencies or public model changes.

**Spec:** [Sigma correlation specification 2.1.0, Related rules and Field Name Aliases](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html). The parent audit froze 25 finite cases before implementation.

## Constraints and review focus

- Uniqueness concerns distinct direct targets, not repeated reference occurrences, transitive siblings or unused documents.
- Names remain case-sensitive; aliases require explicit names, never ID/title fallbacks.
- Preserve missing-alias diagnostics and their order, target identity, generation and chaining.
- Report each collided name once in sorted order and preserve atomic file error outputs in legacy and V2.
- Charge index work/storage and diagnostic output to existing budgets; preserve cancellation.

## Task: shared correlation reference validation

Files: `correlation.go`, `correlation_name_identity_test.go`, `fuzz_test.go`, `fuzz_failure_test.go`, `README.md`, `.github/parser-contract.json`.

- [x] Add independently expected 25-case public regression across all four file APIs and typed JSON; run RED.
- [x] Build per-correlation explicit-name identity index and sorted collision diagnostics. Reuse it for alias presence validation.
- [x] Run `GOWORK=off GOFLAGS=-mod=readonly GOTOOLCHAIN=go1.26.12 go test ./...` at first compiling checkpoint.
- [x] Add focused identity, direct/transitive scope, diagnostic-order, resource and cancellation controls; run focused correlation/resource tests.
- [x] Clarify bounded README behavior and update contract source anchors/hashes.
- [x] Run pinned lint and contract checker; freeze a local commit for root's independent review. Hold final broad/reference/mutation/publication gates.

The existing native fuzz target now checks detection, legacy file and V2 file recovery channels; injected recovery and ordinary diagnostic controls distinguish internal failures from input rejection. Root authorized this adjacent coverage correction after the first full checkpoint. Mutation execution remains held until review.
