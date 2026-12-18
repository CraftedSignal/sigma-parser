# Fixed source/public conformance profiles

The query conformance reader keeps source facts separate from public API
predicates. The default v2 path and the fixed numeric-keyword v3 profile retain
their existing semantics. `testdata/query_conformance/source-profile-v3-historical.json`
preserves the original v3 policy bytes. The current v3 policy refreshes only the
hashes of changed comparator modules; it does not change the acquisition,
source authority, source pins or semantic profile. A comparator revision never
relabels the revision of an existing native acquisition.

The opt-in `source-profile-v4.json` composes the unchanged 2923 v3 cases with one
reviewed, hash-pinned source-v4 delta of 81 cases. Its accounting retains all 3110
streams and both APIs, including 106 unselected streams. It authenticates the
production complete marker, source-only review/publication proof, every reused
and added line identity, and the complete accounting before comparison. Finite,
partial, duplicate or mixed publications are rejected.

The report CLI retains all v3 options. The additive profile additionally requires
all four options together:

```
--source-delta /path/to/source-v4-delta.jsonl
--source-accounting /path/to/accounting.jsonl
--additive-source-complete /path/to/complete.json
--additive-source-proof /path/to/root-publication-proof.json
```

Use the new policy through `--comparison-policy`. The original v3 artifacts
remain the `--expectations`, `--population`, `--source-complete`,
`--base-expectations` and `--base-population` inputs. These options alone do not
acquire native results: acquisition/status/provenance validation is unchanged.

Only the 81 new SourceCases enable the explicit-regex decoder. Their source
`explicit_regex` atoms stay intact, including default case, pattern treatment,
source occurrences and unknown runtime scope. A deterministic certificate binds
the source publication and record hashes, case/input identity, source occurrence
inventory and each transformed field to a separate minimal public `regex_match`
view. Comparison emits this certificate for each new cell, and source identity
records the aggregate certificate hash. The SourceCase separately carries immutable
authenticated publication and source-line identities. Validation checks both
against that independent context before certificate reconstruction; certificate
values never supply their own expected identities. Finite callers must label
their context `finite-unadmitted` and explicitly request nonproduction validation.
Such contexts cannot enter the production comparison path.

Public regex atoms preserve the exact decoded pattern and only the external
IGNORECASE, MULTILINE and DOTALL flag channels. In this channel, CaseSensitive
maps to the absence of external IGNORECASE; it is not an effective sensitivity
claim about embedded regex syntax. The decoder does not compile, normalize,
anchor or tokenize the pattern.

Authoritative `wildcard_value` retains first ownership of ordinary wildcard
matches. Even identical compatibility Value and flags cannot turn that typed
channel into explicit regex. Only strictly validated fielded residual `matches`
rows with no typed operand can enter the new channel. Present malformed, null,
empty or mixed operands fail; a rejected typed channel never falls back to
regex. Every root and detection expression/flat view uses the same profile.
Existing flat grouping, erasure, deduplication and alternative-merging limits
remain unchanged.

Public JSON has no authored modifier-chain or occurrence IDs and no explicit
source-origin regex tag. Authentication plus whole-owner typed comparison
establishes a bounded public representation relation. It does not reconstruct
those source identities from native JSON or prove regex dialect behavior,
search/fullmatch, inline flag execution, nullable fields, backend events or
whole-JSON equivalence.

Replay the finite controls without native acquisition:

```
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s .github/scripts/tests -p 'test_sigma_query_*.py'
```
