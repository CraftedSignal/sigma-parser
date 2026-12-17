"""Consume one reviewed fixed v3 publication; never author source predicates."""

from dataclasses import dataclass
from pathlib import Path
from .capture import _read_regular, digest
from .contract import keys
from .json_input import loads, Number

PROFILE = {'id': 'numeric_keyword_text', 'version': Number('3')}
APIS = ['ExtractConditions', 'AnalyzeQuery']
SOURCE_PINS = frozenset('expected_sha256 population_sha256 complete_sha256 base_expected_sha256 base_population_sha256 reference_head master_identity_sha256'.split())
MODULES = frozenset('__init__.py source_input.py report.py capture.py json_input.py contract.py atoms.py boolean.py flat.py projector.py'.split())
ROW_FIELDS = frozenset('schema profile case_id input_sha256 base_record_line_sha256 base_record lowering_certificate public_role_view'.split())
CERTIFICATE_FIELDS = frozenset('schema base_v2_sha256 base_record_line_sha256 base_record_canonical_sha256 case_id input_sha256 lowerings'.split())
POPULATION_FIELDS = frozenset('schema case_id input_sha256 api_cells status'.split())
COUNTS = {key: Number(str(value)) for key, value in {
    'master_cells': 6220, 'master_streams': 3110, 'selected_cells': 5846,
    'selected_streams': 2923, 'unselected_streams': 187}.items()}


@dataclass(frozen=True)
class SourceCase:
    """Base/reference facts and public predicates remain separate read-only views."""
    base_record: dict
    public_role_view: dict
    profile_id: str

    def root_predicate(self):
        return self.public_role_view['resolved_predicate']

    def selections(self):
        return self.public_role_view['selection_inventory']


def as_source_case(value):
    if isinstance(value, SourceCase):
        return value
    return SourceCase(value, {'resolved_predicate': value['resolved_predicate'],
                             'selection_inventory': value['selection_inventory']}, 'v2')


def _closed(value, fields):
    keys(value, fields, fields)


def _hash(value):
    if type(value) is not str or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
        raise ValueError('invalid SHA256 pin')


def comparison_identity(policy_bytes, acquisition_policy_bytes):
    """Authenticate the actual imported comparator, separately from acquisition."""
    policy = loads(policy_bytes)
    _closed(policy, frozenset('schema profile source_pins source_authority acquisition_policy_sha256 comparison_code_sha256'.split()))
    if policy['schema'] != 'sigma-fixed-v3-comparison-v1' or policy['profile'] != PROFILE:
        raise ValueError('unsupported comparison profile')
    _closed(policy['source_pins'], SOURCE_PINS)
    for key, value in policy['source_pins'].items():
        if key != 'reference_head': _hash(value)
    if type(policy['source_pins']['reference_head']) is not str or not policy['source_pins']['reference_head']:
        raise ValueError('invalid reference identity')
    _closed(policy['source_authority'], frozenset(('amendment_sha256', 'source_proof_sha256')))
    for value in policy['source_authority'].values(): _hash(value)
    if policy['acquisition_policy_sha256'] != digest(acquisition_policy_bytes):
        raise ValueError('acquisition policy identity mismatch')
    _closed(policy['comparison_code_sha256'], MODULES)
    directory = Path(__file__).resolve().parent
    actual = {name: digest(_read_regular(directory / name)) for name in sorted(MODULES)}
    if policy['comparison_code_sha256'] != actual:
        raise ValueError('comparison code identity mismatch')
    return policy, {'comparison_policy_sha256': digest(policy_bytes),
                    'comparison_code_sha256': actual,
                    'acquisition_policy_sha256': digest(acquisition_policy_bytes)}


def load_frozen_v3(*, expected_bytes, population_bytes, complete_bytes,
                   base_expected_bytes, base_population_bytes, pins):
    """Verify exact publication/membership. Source authoring proof is reused."""
    from .report import _lines
    _closed(pins, SOURCE_PINS)
    artifacts = {'expected': expected_bytes, 'population': population_bytes,
                 'complete': complete_bytes, 'base_expected': base_expected_bytes,
                 'base_population': base_population_bytes}
    for name, raw in artifacts.items():
        if digest(raw) != pins[name + '_sha256']:
            raise ValueError('source artifact hash mismatch: ' + name)
    marker = loads(complete_bytes)
    _closed(marker, frozenset('schema status input_mode profile inputs output_sha256 reference_head python_version counts'.split()))
    if (marker['schema'] != 'sigma-source-public-role-complete-v3' or
        marker['status'] != 'source_profile_complete' or marker['input_mode'] != 'verified-v2' or
        marker['profile'] != PROFILE or marker['reference_head'] != pins['reference_head'] or
        marker['counts'] != COUNTS):
        raise ValueError('invalid complete production source publication')
    expected_inputs = {'expected_v2_sha256': pins['base_expected_sha256'],
                       'master_v2_sha256': pins['base_population_sha256'],
                       'record_stream_sha256': pins['base_expected_sha256'],
                       'master_identity_sha256': pins['master_identity_sha256']}
    expected_outputs = {'expected-v3.jsonl': pins['expected_sha256'],
                        'population-v3.jsonl': pins['population_sha256']}
    if marker['inputs'] != expected_inputs or marker['output_sha256'] != expected_outputs:
        raise ValueError('complete source input/output binding mismatch')
    rows = _lines(expected_bytes)
    population = _lines(population_bytes)
    bases = _lines(base_expected_bytes)
    masters = _lines(base_population_bytes)
    if len(rows) != 2923 or len(bases) != 2923 or len(population) != 3110 or len(masters) != 3110:
        raise ValueError('fixed source population count mismatch')
    cases = []; selected = set()
    for row, base, raw_line in zip(rows, bases, base_expected_bytes.splitlines(keepends=True)):
        _closed(row, ROW_FIELDS)
        _closed(row['public_role_view'], frozenset(('resolved_predicate', 'selection_inventory')))
        if (type(row['public_role_view']['resolved_predicate']) is not dict or
            type(row['public_role_view']['selection_inventory']) is not list):
            raise ValueError('invalid fixed public view shape')
        cert = row['lowering_certificate']; _closed(cert, CERTIFICATE_FIELDS)
        case = row['case_id']
        if type(case) is not str or case in selected:
            raise ValueError('duplicate or invalid selected source identity')
        selected.add(case)
        line_sha = digest(raw_line)
        if (row['schema'] != 'sigma-source-public-role-row-v3' or row['profile'] != PROFILE or
            row['base_record'] != base or case != base['case_id'] or
            row['input_sha256'] != base['input_sha256'] or row['base_record_line_sha256'] != line_sha or
            cert['schema'] != 'sigma-numeric-keyword-role-overlay-v3' or
            cert['base_v2_sha256'] != pins['base_expected_sha256'] or
            cert['base_record_line_sha256'] != line_sha or cert['case_id'] != case or
            cert['input_sha256'] != row['input_sha256'] or type(cert['lowerings']) is not list):
            raise ValueError('unchanged base source membership mismatch: ' + case)
        # Authored canonical hash is retained, not reimplemented. Exact pinned
        # bytes and Number-decoded logical equality above establish membership.
        _hash(cert['base_record_canonical_sha256'])
        cases.append(SourceCase(row['base_record'], row['public_role_view'], 'numeric_keyword_text_v3'))
    seen = set()
    for row, master in zip(population, masters):
        _closed(row, POPULATION_FIELDS)
        case = row['case_id']
        if type(case) is not str or case in seen:
            raise ValueError('duplicate or invalid master identity')
        seen.add(case)
        if (row['schema'] != 'sigma-source-public-role-population-v3' or
            any(row[key] != master[key] for key in ('case_id', 'input_sha256', 'api_cells')) or
            row['api_cells'] != APIS or
            row['status'] != ('emitted' if case in selected else 'unproven_unselected')):
            raise ValueError('fixed source master accounting mismatch: ' + case)
    if not selected <= seen:
        raise ValueError('selected source identity outside master')
    return population, cases, {'profile': {'id': 'numeric_keyword_text', 'version': '3'},
                               'source_pins': dict(pins)}
