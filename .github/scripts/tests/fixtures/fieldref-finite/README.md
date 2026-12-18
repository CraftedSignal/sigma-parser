# Finite field-reference evidence

These fixtures exercise a finite, production-unadmitted `fieldref_finite_v6`
comparator. They do not add a source publication, production reader or CLI option.

`source-records.jsonl` is an exact data-only copy of independently reviewed source
fixture records (SHA256 56bff2b9f25d4ac5249ac43862bb3edd4cd22c8b0d82c7b45e47294746c6947a).
No source writer, bootstrap or controls are imported. `fixtures.json` freezes the
12 selected native inputs and independent expected roles/formulas/facets.
`fixture-records.jsonl` retains the eight selected source records as exact original
lines and encodes four independently prewritten native fixture records. Its exact
publication bytes, newline-inclusive record bytes and canonical decoded record
bind the finite context independently of the checked public-role certificate.
Source lexical/mapping admission remains source-owned; native JSON cannot prove it.

`native.jsonl` is the unchanged stdout of one real Go API capture: both
ExtractConditions and AnalyzeQuery for each frozen input, using the unchanged
parser at 81f32ad6fa0bb59a0ee6366a1776ae19e07f87bf/tree
ac96fc527cb67e90665d5de331d7f29525fcf0a5 and pinned Go1.26.11 darwin/arm64.
The external evidence directory
`.Codex/parser-verification/sigma-fieldref-consumer-20261218/finite` retains its
helper, argv/environment/tool/module hashes, stdout/stderr, exit, prewritten
freezes, RED logs and check transcripts. Comparator checks replay these bytes;
they never repeat native or reference capture. Mutated JSON tests are explicitly
synthetic decoder/owner controls, not native emissions.

The ordered `field_equal_field(LHS,RHS)` role is opaque. Equal names do not become
a tautology; case/dots/direction survive. Empty ValueReference remains a literal
candidate and cannot satisfy an expected reference role. Default production
validation rejects this finite profile. Known signed flat claims may refute a
complete expression beside an unsupported inherited owner, but never prove that
partial flat owner. Source/capture provenance stays unproven in finite replay.
Backend equality, missing/null/multivalue fields, collation, coercion and physical
mapping are not evaluated. Current v3/v4/v5 comparator fingerprints are refreshed;
historical source profiles, parser/capture policies, Go, flat/Boolean logic,
contracts and workflows remain unchanged.

Run the finite controls with Python >=3.10:

```
python -m unittest discover -s .github/scripts/tests -p test_sigma_query_fieldref.py
```
