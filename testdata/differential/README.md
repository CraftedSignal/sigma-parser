# Pinned pySigma differential checks

Normal `go test ./...` skips the four pySigma differential families before
starting any subprocess when neither oracle environment variable is set. It does not need Python, a checkout, or network access.
The required SigmaHQ conformance workflow runs all four pinned oracle families
on pull requests, main pushes, scheduled runs, and manual runs. Release
validation calls that workflow, so publishing waits for the oracle too.
CI pins Python 3.11.14, the source revision below, and all runtime dependencies.
Its JSON result check rejects skipped or absent tests, even if `go test` exits
successfully. Local opt-in remains optional.

The test compares actual `ExtractFile` results with pySigma's
`SigmaCollection.get_output_rules()`, rather than a second set of handwritten
expected outputs. Its 330 bounded cases cover explicit/default generate flags,
detection and correlation targets, chains, shared references, references by ID
and name, and every document permutation. It compares sorted independent
rule/correlation names and the complete detection inventory. Four additional
collection cases check that detection globals cannot supply a correlation ID or
filter logsource, and that meta documents do not replace a repeat predecessor.
Filter cases use pySigma's `collect_filters=True` and compare retained logsource
maps without applying filters. Unit tests separately
protect document output order, pointer identity, and parser-specific APIs.

The mandatory matrix also includes `TestPySigmaBinaryWildcardDifferential` for
shared ASCII wildcard tokens through UTF-16 encodings and
`TestPySigmaModifierCaseDifferential` for 32 bounded modifier-order cases. The
case family compares resulting `SigmaCasedString` markers with public Go
`CaseSensitive` flags, including both orders of encodings, actual and no-op
windash, position modifiers, expand, fieldref, and mixed/restoring chains.

`TestPySigmaConditionStructuralDifferential` eagerly parses 37 curated condition
cases and compares normalized boolean trees, including map AND, list OR,
precedence, negation, selector expansion, private-identifier exclusion, condition
lists, and invalid syntax/undefined selectors. Three cases explicitly require
Go's documented numeric-quantifier extension to be accepted while pySigma rejects
it. Normalization flattens associative groups and sorts commutative children;
it preserves NOT scope and rejects semantic flags outside literal equality and
keyword matching. Ten cases also compare whole-detection keyword shape with
pySigma field-less detection items, including modifier-only maps, mixed maps/lists,
and private selection names. Pinned `google-re2` supplies pySigma's default selector engine.

## One-time local setup

Use Python 3.11 or newer and the repository's normal Go toolchain. Replace
`python3.11` below with your chosen Python 3.11+ executable if needed. These explicit
setup commands require network access; the test itself does not.

```sh
git clone https://github.com/SigmaHQ/pySigma.git /tmp/sigma-pysigma-reference
git -C /tmp/sigma-pysigma-reference checkout --detach 2b8f7ede906e3037c98c8b2e4b850c5a98d900a3
python3.11 -m venv /tmp/sigma-pysigma-venv
/tmp/sigma-pysigma-venv/bin/python -m pip install -r testdata/differential/requirements.txt
```

The dependency file pins the runtime imports needed for this bounded collection
comparison. It does not install pySigma's optional backends or all development
extras. pySigma is loaded from the pinned source checkout, not from PyPI.

## Run

From the Go repository root:

```sh
SIGMA_PYSIGMA_PYTHON=/tmp/sigma-pysigma-venv/bin/python \
SIGMA_PYSIGMA_PATH=/tmp/sigma-pysigma-reference \
GOWORK=off go test ./... -run '^TestPySigma(CorrelationGenerate|BinaryWildcard|ModifierCase|ConditionStructural)Differential$' -count=1
```

Both variables are required once either is explicitly set. A wrong revision,
modified/untracked `sigma/` source, missing dependency, mismatched dependency
version, failed reference parse, or mismatched Go output fails the test; it never
silently skips a configured oracle. The invocation has a 30-second deadline,
1 MiB input/output limits, and at most 512 cases. The interpreter runs in isolated mode, ignoring `PYTHONPATH` and user-site
packages. Git identity checks are local and individually time-bounded.
The explicitly supplied interpreter and local Git checkout are trusted; this is
not a sandbox for arbitrary executables or repositories. No dependencies are installed by the test.

## Scope and upgrades

This is a differential check of the shared `correlation.generate` output-selection
contract, including pySigma's monotonic false-wins policy for shared targets.
Generation applies to direct references and does not recursively enable a
child's references. It is not a general Sigma evaluator or backend query oracle.
Known parser extensions (document-level `generate`) and malformed-input handling
are intentionally outside the overlap. This test compares normalized output
identity, not serialized object topology or pySigma's internal sort order.

Case-marker survival is a pinned pySigma parity contract in the shared domain,
not a claim that the specification explicitly defines every transform's case
behavior. Encodings and fieldref discard an earlier cased marker; position
modifiers and expand preserve it. Windash discards it only when expansion
actually occurs. A later cased restores sensitivity. Go intentionally expands
more windash occurrences: in-word, adjacent, trailing, and Unicode dash
occurrences can therefore expand and lose an earlier case marker here while
remaining unexpanded and cased in pySigma. The differential family covers the
shared word-start `-abc` expansion and no-op `abc`, not those broader cases.
The existing Go `fieldref|cased` extension is also outside the matrix because
pinned pySigma rejects it. Authored `Expansion.Modifiers` provenance is tested
separately from resulting case semantics.

To change the reference, review the upstream behavior first, update the revision
in `pysigma_reference.py`, these setup instructions, and dependency pins together,
then rerun the matrix. Never automatically follow upstream main in mandatory CI.
When adding a semantic area, define its shared observable contract and add a
small bounded fixture family rather than comparing opaque serialized ASTs.

## Wildcard engine boundary checks

`wildcard_engines.json` contains typed-token truth fixtures also verified against
actual parser output by `TestWildcardEngineFixtures`. Run
`python3 testdata/differential/wildcard_engines.py` with Node and libpcre2-8 installed
to check native PCRE2 and JavaScript lowering, including trailing newlines, Unicode
character cardinality, repeated wildcards, escaped literals, and positional stars.
PCRE2 uses `\A`/`\z`; JavaScript uses its own strict boundary assertion. These
examples demonstrate consumer lowering and do not change legacy regex projections.
