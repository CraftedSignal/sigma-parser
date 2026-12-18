# Fixed source/public conformance profiles

The query conformance reader keeps source facts separate from public API
predicates. The default v2 path and the fixed numeric-keyword v3 profile retain
their existing semantics. `testdata/query_conformance/source-profile-v3-historical.json`
preserves the original v3 policy bytes. The current v3 policy refreshes only the
hashes of changed comparator modules; it does not change the acquisition,
source authority, source pins or semantic profile. A comparator revision never
relabels the revision of an existing native acquisition.

The `cidr_finite_v5` consumer development path remains finite-only. Its fixtures use
eight exact source-audited CIDR strings; `cidrmatch` retains field and decoded
text in a distinct `cidr_match` role without network evaluation. Source role
certificates reuse the owner traversal and independent publication/line context,
but validation rejects this profile by default. Finite callers must explicitly
set `require_production=False` with a `finite-unadmitted` context. This cannot
establish source publication authority or native capture provenance.

CIDR expression Alternatives are OR with row negation outside the group.
Grouped flat CIDR rows use `grouped_cidr_flat_unsupported` only after complete
payload and connector validation. The whole owner is opaque; later malformed
rows or owners still fail. Authoritative predicates, source/selection/selector
identity and metadata checks remain independent. Flat and dependent warning
facets remain unproven under the existing flat policy. Scalar controls exercise
that unchanged policy only for their finite owners. No production CIDR coverage,
broader CIDR grammar, normalization or backend execution is claimed.

The separate `source-profile-v5.json` composes authenticated v4 with sixteen
reviewed CIDR source cases: 2923 reused v3, 81 reused v4, 16 new, and 90 excluded
streams. Its `cidr_v5` production profile requires a `verified-additive-source-v5`
context; finite contexts cannot authorize it. The reader validates all complete
publication, proof, author-freeze, independent-review and generation-authorization
bytes, both prior reuse lineages, exact raw-line identities and full accounting.
It preserves old SourceCases and regex certificates. Production contexts also
retain independent canonical record identity before role reconstruction.

In addition to the v3/v4 input bundles below, v5 requires all eight options:
`--cidr-source-delta`, `--cidr-source-accounting`, `--cidr-source-complete`,
`--cidr-source-proof`, `--cidr-author-freeze`, `--cidr-source-review`,
`--cidr-generation-authorization`, and `--prior-source-authorization`.
The comparison policy pins every artifact; paths from source rows are provenance
labels and are never opened. Partial/mixed configurations fail. The policy separately pins the relative
`source_authorization_checkout` and absolute row `source_checkout_path` metadata.
Authorization and row labels must each exactly match their independent pin,
without path resolution, normalization or basename comparison. No acquisition
or event/IP/backend execution is implied. Grouped-flat policy remains unchanged.
Mandatory CI controls exercise this production reader and the real CLI with
self-contained synthetic authority/accounting bytes. They require no workspace
publications and do not validate the actual external corpus; that separate
retained-artifact comparison requires independently bound acquisition evidence.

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
Expression and flat ownership are explicit decoder contexts. For v4 only,
strictly validated authoritative `Alternatives` preserve the documented
same-field OR relationship with one common external flag tuple. `Value` must
repeat the first member; every exact member is retained. Row negation applies
to the whole OR. Ordinary typed channels keep priority and malformed members,
flags, defaults, mixed operands or unknown fields still fail.

Grouped regex flat rows remain outside the proof profile. After all row payloads
and connectors validate, an affected whole-owner flat view becomes an explicit
`status: unsupported` marker with raw JSON pointers and row count. It is never a
partial decoded row list and never enters ordinary flat certification. The
report preserves independently checked authoritative predicates, selection and
binding facts and metadata, while affected flat and dependent warning-risk
facets remain unproven. A later malformed row or owner still fails. Native null
or empty `Alternatives` retain their existing scalar-default meaning; null or
nonstring list members are invalid. Existing flat grouping, erasure,
deduplication and alternative-merging limits remain unchanged.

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
