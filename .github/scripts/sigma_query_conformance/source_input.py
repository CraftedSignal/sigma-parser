"""Authenticate fixed source publications and explicit public-role transforms."""

from dataclasses import dataclass
from pathlib import Path
from .capture import _read_regular, digest
from .contract import keys
from .json_input import loads, Number
from .atoms import CIDR_PROFILE_ID, CIDR_PRODUCTION_PROFILE_ID, CIDR_TEXTS, FIELDREF_PROFILE_ID, field_identifier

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
class SourceRoleContext:
    """Independent artifact identities, never derived from a checked certificate.

    The authenticated reader supplies production context. A finite caller must
    label its context finite-unadmitted and explicitly opt out of admission.
    """
    publication_sha256: str
    source_record_line_sha256: str
    mode: str
    source_record_canonical_sha256: str | None = None


@dataclass(frozen=True)
class SourceCase:
    """Base/reference facts and public predicates remain separate read-only views."""
    base_record: dict
    public_role_view: dict
    profile_id: str
    lowering_certificate: dict | None = None
    public_role_context: SourceRoleContext | None = None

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
    version = {'sigma-fixed-v3-comparison-v1':3, 'sigma-fixed-additive-v4-comparison-v1':4,
               'sigma-fixed-additive-v5-comparison-v1':5}.get(policy.get('schema'))
    additive = version in (4, 5)
    fields = frozenset('schema profile source_pins source_authority acquisition_policy_sha256 comparison_code_sha256'.split())
    _closed(policy, fields | ({'additive_source_pins'} if additive else set()) | ({'cidr_source_pins'} if version == 5 else set()))
    if version is None or policy['profile'] != {3:PROFILE, 4:ADDITIVE_PROFILE, 5:CIDR_ADDITIVE_PROFILE}[version]:
        raise ValueError('unsupported comparison profile')
    if additive:
        _closed(policy['additive_source_pins'], ADDITIVE_PINS)
        for value in policy['additive_source_pins'].values(): _hash(value)
    if version == 5: _cidr_pins(policy['cidr_source_pins'])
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


ADDITIVE_PROFILE = {'id': 'explicit_regex_additive', 'version': Number('4')}
REGEX_PROFILE_ID = 'explicit_regex_v4'
ADDITIVE_PINS = frozenset('delta_sha256 accounting_sha256 complete_sha256 source_proof_sha256 approved_author_freeze_sha256'.split())
REGEX_FLAGS = ('IGNORECASE', 'MULTILINE', 'DOTALL')
ADDITIVE_COUNTS = {key: Number(str(value)) for key, value in {
    'master_streams':3110, 'master_cells':6220, 'reused_v3_streams':2923,
    'new_source_v4_streams':81, 'unproven_unselected_streams':106,
    'combined_selected_streams':3004, 'combined_selected_cells':6008, 'delta_cells':162}.items()}


def _canonical_json(value):
    """Canonical evidence JSON, retaining exact already-validated number tokens."""
    import json
    if isinstance(value, Number): return value.lexeme
    if value is None or type(value) in (str, bool, int):
        return json.dumps(value, ensure_ascii=False, separators=(',', ':'))
    if type(value) is list:
        return '[' + ','.join(_canonical_json(v) for v in value) + ']'
    if type(value) is dict and all(type(k) is str for k in value):
        return '{' + ','.join(_canonical_json(k) + ':' + _canonical_json(value[k]) for k in sorted(value)) + '}'
    raise ValueError('unsupported canonical source value')


def _public_role(record, *, publication_sha256, record_line_sha256,
                 profile_id, certificate_schema, lower_atom):
    """Shared source-only owner traversal and complete lowering certificate."""
    import copy
    _hash(publication_sha256); _hash(record_line_sha256)
    lowerings = []
    def lower(node, path):
        if type(node) is not dict: raise ValueError('invalid source predicate')
        kind = node.get('kind')
        if kind in ('and', 'or'):
            return {**copy.deepcopy(node), 'children':[lower(x, f'{path}/children/{i}') for i,x in enumerate(node['children'])]}
        if kind == 'not':
            return {**copy.deepcopy(node), 'child':lower(node['child'], path + '/child')}
        if kind in ('string_match', 'number_equal', 'boolean_equal', 'null_test'):
            return copy.deepcopy(node)
        public = lower_atom(node)
        lowerings.append({'path':path, 'occurrence_ids':copy.deepcopy(node['occurrence_ids']),
                          'source_atom_sha256':digest(_canonical_json(node).encode('utf-8')),
                          'public_atom':copy.deepcopy(public),
                          'changed_fields':[key for key in sorted(set(node) | set(public)) if node.get(key) != public.get(key)]})
        return public
    root = lower(record['resolved_predicate'], '/resolved_predicate')
    selections = []
    for i, selection in enumerate(record['selection_inventory']):
        selections.append({**copy.deepcopy(selection), 'predicate':lower(selection['predicate'], f'/selection_inventory/{i}/predicate')})
    certificate = {'schema':certificate_schema,
                   'profile_id':profile_id, 'case_id':record['case_id'],
                   'input_sha256':record['input_sha256'], 'publication_sha256':publication_sha256,
                   'source_record_line_sha256':record_line_sha256,
                   'source_record_canonical_sha256':digest(_canonical_json(record).encode('utf-8')),
                   'source_occurrences_sha256':digest(_canonical_json(record['source_occurrences']).encode('utf-8')),
                   'lowerings':lowerings}
    return {'resolved_predicate':root, 'selection_inventory':selections}, certificate


def _regex_atom_role(node):
    import copy
    if node.get('kind') != 'explicit_regex':
        raise ValueError('unsupported source predicate')
    _closed(node, frozenset('kind field_identity pattern modifier_flags occurrence_ids case_policy pattern_policy runtime_match_scope'.split()))
    flags = node['modifier_flags']; occurrences = node['occurrence_ids']
    if (type(node['field_identity']) is not str or not node['field_identity'] or
        type(node['pattern']) is not str or type(flags) is not list or
        any(type(f) is not str or f not in REGEX_FLAGS for f in flags) or len(flags) != len(set(flags)) or
        type(occurrences) is not list or not occurrences or any(type(x) is not str or not x for x in occurrences) or
        node['case_policy'] != 'regex-default-sensitive' or
        node['pattern_policy'] != 'opaque-preserve-decoded-text-no-inserted-anchors-or-wildcards' or
        node['runtime_match_scope'] != 'not-established-by-source-type'):
        raise ValueError('invalid explicit regex source contract')
    public = {key:copy.deepcopy(node[key]) for key in ('field_identity','pattern','occurrence_ids')}
    public.update(kind='regex_match', modifier_flags=[f for f in REGEX_FLAGS if f in flags])
    return public


def regex_public_role(record, *, publication_sha256, record_line_sha256):
    """One deterministic source-to-public transformation; no native facts added."""
    return _public_role(record, publication_sha256=publication_sha256, record_line_sha256=record_line_sha256,
                        profile_id=REGEX_PROFILE_ID, certificate_schema='sigma-explicit-regex-public-role-certificate-v1',
                        lower_atom=_regex_atom_role)


def _cidr_atom_role(node):
    import copy
    _closed(node, frozenset('kind field_identity cidr_text value_policy runtime_match_scope occurrence_ids'.split()))
    occurrences = node['occurrence_ids']
    if (node['kind'] != 'cidr' or type(node['field_identity']) is not str or not node['field_identity'] or
        type(node['cidr_text']) is not str or node['cidr_text'] not in CIDR_TEXTS or
        node['value_policy'] != 'opaque-exact-decoded-text' or
        node['runtime_match_scope'] != 'not-established-by-source-type' or
        type(occurrences) is not list or not occurrences or any(type(x) is not str or not x for x in occurrences)):
        raise ValueError('invalid finite CIDR source contract')
    return {'kind':'cidr_match', **{key:copy.deepcopy(node[key]) for key in ('field_identity','cidr_text','occurrence_ids')}}


def cidr_public_role(record, *, publication_sha256, record_line_sha256):
    """Finite source-fixture role only: no production publication is admitted."""
    return _public_role(record, publication_sha256=publication_sha256, record_line_sha256=record_line_sha256,
                        profile_id=CIDR_PROFILE_ID, certificate_schema='sigma-cidr-finite-public-role-certificate-v1',
                        lower_atom=_cidr_atom_role)


def _fieldref_atom_role(node):
    if node.get('kind') == 'explicit_regex':
        return _regex_atom_role(node)
    if node.get('kind') == 'cidr':
        return _cidr_atom_role(node)
    _closed(node, frozenset('kind field_identity reference_field_identity value_policy runtime_match_scope occurrence_ids'.split()))
    occurrences = node['occurrence_ids']
    if (node['kind'] != 'field_equal_field' or
        node['value_policy'] != 'opaque-exact-decoded-field-identity' or
        node['runtime_match_scope'] != 'not-established-by-source-type' or
        type(occurrences) is not list or not occurrences or
        any(type(x) is not str or not x for x in occurrences)):
        raise ValueError('invalid finite field reference source contract')
    return {'kind':'field_equal_field', 'field_identity':field_identifier(node['field_identity']),
            'reference_field_identity':field_identifier(node['reference_field_identity']),
            'occurrence_ids':list(occurrences)}


def fieldref_public_role(record, *, publication_sha256, record_line_sha256):
    """Finite fixture role only; it has no production publication or reader."""
    return _public_role(record, publication_sha256=publication_sha256, record_line_sha256=record_line_sha256,
                        profile_id=FIELDREF_PROFILE_ID,
                        certificate_schema='sigma-fieldref-finite-public-role-certificate-v1',
                        lower_atom=_fieldref_atom_role)


def _production_cidr_public_role(record, *, publication_sha256, record_line_sha256):
    return _public_role(record, publication_sha256=publication_sha256, record_line_sha256=record_line_sha256,
                        profile_id=CIDR_PRODUCTION_PROFILE_ID, certificate_schema='sigma-cidr-public-role-certificate-v1',
                        lower_atom=_cidr_atom_role)


def _require_role_context(context, require_production, *, production_mode='verified-additive-source-v4'):
    if type(require_production) is not bool or not isinstance(context, SourceRoleContext):
        raise ValueError('missing or invalid independent source role context')
    allowed_modes = ('finite-unadmitted',) if production_mode is None else ('finite-unadmitted', production_mode)
    if (context.mode not in allowed_modes or
        (require_production and (production_mode is None or context.mode != production_mode))):
        raise ValueError('source role context is not admitted for this validation')
    _hash(context.publication_sha256); _hash(context.source_record_line_sha256)
    return context


def validate_public_role(case, *, require_production=True):
    """Reject mutable/forged transformed views before using the profile capability."""
    if case.profile_id in ('v2', 'numeric_keyword_text_v3'): return
    if case.profile_id not in (REGEX_PROFILE_ID, CIDR_PROFILE_ID, CIDR_PRODUCTION_PROFILE_ID, FIELDREF_PROFILE_ID):
        raise ValueError('unknown source role profile')
    finite_fieldref = case.profile_id == FIELDREF_PROFILE_ID
    finite_cidr = case.profile_id == CIDR_PROFILE_ID
    production_cidr = case.profile_id == CIDR_PRODUCTION_PROFILE_ID
    if type(require_production) is not bool: raise ValueError('invalid production requirement')
    role = 'fieldref' if finite_fieldref else 'CIDR' if finite_cidr or production_cidr else 'regex'
    cert = case.lowering_certificate
    if type(cert) is not dict: raise ValueError(f'missing {role} role certificate')
    context = _require_role_context(case.public_role_context, True if production_cidr else require_production,
        production_mode='verified-additive-source-v5' if production_cidr else None if finite_cidr or finite_fieldref else 'verified-additive-source-v4')
    if production_cidr or finite_fieldref:
        _hash(context.source_record_canonical_sha256)
        if digest(_canonical_json(case.base_record).encode('utf-8')) != context.source_record_canonical_sha256:
            raise ValueError('independent canonical source identity mismatch')
    if (cert.get('publication_sha256') != context.publication_sha256 or
        cert.get('source_record_line_sha256') != context.source_record_line_sha256):
        raise ValueError(f'{role} certificate independent source identity mismatch')
    transform = fieldref_public_role if finite_fieldref else _production_cidr_public_role if production_cidr else cidr_public_role if finite_cidr else regex_public_role
    view, expected = transform(case.base_record,
        publication_sha256=context.publication_sha256, record_line_sha256=context.source_record_line_sha256)
    if cert != expected or case.public_role_view != view:
        raise ValueError(f'{role} public role certificate mismatch')


def _pinned_payloads(artifacts, pins):
    for name, raw in artifacts.items():
        if digest(raw) != pins[name + '_sha256']:
            raise ValueError('additive artifact hash mismatch: ' + name)


def _source_rows(raw):
    from .report import _lines
    rows = _lines(raw)
    lines = raw.splitlines(keepends=True)
    if len(rows) != len(lines): raise ValueError('source row/line mismatch')
    return rows, lines


def _accounting_population(accounting, population, origins, hash_fields, schema, expected_counts):
    if len(accounting) != len(population): raise ValueError('accounting size mismatch')
    membership = {}
    for status, rows in origins.items():
        for cid in rows:
            if cid in membership: raise ValueError('overlapping source origins')
            membership[cid] = status
    result = []; seen = set(); counts = dict.fromkeys(expected_counts, 0)
    for entry, master in zip(accounting, population):
        cid = entry.get('case_id'); status = entry.get('status')
        fields = frozenset('schema case_id input_sha256 api_cells status'.split())
        if status in origins: fields |= {hash_fields[status]}
        elif status == 'unproven-unselected': fields |= {'exclusion_reason'}
        else: raise ValueError('invalid accounting status')
        _closed(entry, fields)
        if (type(cid) is not str or cid in seen or entry['schema'] != schema or
            any(entry[k] != master[k] for k in ('case_id','input_sha256','api_cells')) or
            entry['api_cells'] != APIS or status != membership.get(cid, 'unproven-unselected')):
            raise ValueError('additive membership/accounting mismatch')
        if status in origins:
            line_sha, input_sha = origins[status][cid]
            if entry[hash_fields[status]] != line_sha or entry['input_sha256'] != input_sha:
                raise ValueError('source line/input hash mismatch')
        elif type(entry['exclusion_reason']) is not str or not entry['exclusion_reason']:
            raise ValueError('missing retained exclusion reason')
        seen.add(cid); counts[status] += 1
        result.append({**master, 'status':'unproven_unselected' if status == 'unproven-unselected' else 'emitted'})
    if counts != expected_counts or not membership.keys() <= seen:
        raise ValueError('additive accounting counts mismatch')
    return result


def load_frozen_v4(*, delta_bytes, accounting_bytes, additive_complete_bytes,
                   source_proof_bytes, additive_pins, **legacy):
    """Compose authenticated unchanged v3 with one source-only additive delta."""
    from .report import _lines
    _closed(additive_pins, ADDITIVE_PINS)
    for value in additive_pins.values(): _hash(value)
    _pinned_payloads({'delta':delta_bytes, 'accounting':accounting_bytes,
                      'complete':additive_complete_bytes, 'source_proof':source_proof_bytes}, additive_pins)
    population, cases, legacy_identity = load_frozen_v3(**legacy)
    marker = loads(additive_complete_bytes); proof = loads(source_proof_bytes)
    _closed(marker, frozenset('schema status authoritative_production mode role approved_author_freeze_sha256 reference_head native_calls runtime_event_execution runtime_hashes source_checkout reused_expected_artifact reused_expected_sha256 input_hashes counts output_sha256'.split()))
    outputs = {'source-v4-delta.jsonl':additive_pins['delta_sha256'], 'accounting.jsonl':additive_pins['accounting_sha256']}
    if (marker['schema'] != 'sigma-additive-source-complete-v4' or
        marker['status'] != 'additive_source_complete' or marker['authoritative_production'] is not True or
        marker['mode'] != 'verified-additive-source-v4' or marker['role'] != 'independent-source-only' or
        marker['approved_author_freeze_sha256'] != additive_pins['approved_author_freeze_sha256'] or
        marker['reference_head'] != legacy['pins']['reference_head'] or marker['native_calls'] != Number('0') or
        marker['runtime_event_execution'] != 'unproven' or marker['counts'] != ADDITIVE_COUNTS or
        marker['output_sha256'] != outputs or marker['reused_expected_sha256'] != legacy['pins']['expected_sha256']):
        raise ValueError('invalid additive production complete marker')
    if type(marker['input_hashes']) is not dict or type(marker['runtime_hashes']) is not dict or not marker['runtime_hashes']:
        raise ValueError('missing additive input/runtime identities')
    for value in [*marker['input_hashes'].values(), *marker['runtime_hashes'].values()]: _hash(value)
    for suffix, pin in (('expected-v3.jsonl','expected_sha256'), ('population-v3.jsonl','population_sha256'),
                        ('complete.json','complete_sha256'), ('population-v2.jsonl','base_population_sha256')):
        values = [v for k,v in marker['input_hashes'].items() if k.endswith('/' + suffix)]
        if values != [legacy['pins'][pin]]:
            raise ValueError('additive/legacy source pin mismatch')
    if (proof.get('verdict') != 'verified_published_source_only_delta' or
        proof.get('approved_freeze_sha256') != additive_pins['approved_author_freeze_sha256'] or
        proof.get('output_sha256') != {**outputs, 'complete.json':additive_pins['complete_sha256']} or
        proof.get('accounting') != {'reused-v3':Number('2923'),'emitted-source-v4':Number('81'),'unproven-unselected':Number('106')} or
        proof.get('minimal_frozen_source_predicate_exact') is not True or proof.get('all_reused_line_hashes_exact') is not True or
        proof.get('native_correctness') != 'unproven' or proof.get('backend_execution') != 'unproven'):
        raise ValueError('additive source proof mismatch')
    old_lines = dict(zip((c.base_record['case_id'] for c in cases), legacy['expected_bytes'].splitlines(keepends=True)))
    rows, raw_lines = _source_rows(delta_bytes); accounting, _ = _source_rows(accounting_bytes)
    if len(rows) != 81 or len(accounting) != 3110:
        raise ValueError('fixed additive population count mismatch')
    added = {}; line_hashes = {}
    for row,line in zip(rows,raw_lines):
        _closed(row, frozenset('schema version role case_id input_sha256 api_cells admission_certificate source_record'.split()))
        cert = row['admission_certificate']; record = row['source_record']; cid = row['case_id']
        _closed(cert, frozenset('mode case_id input_sha256 record_canonical_sha256 reference_head runtime_hashes source_content_head source_content_tree original_git_blob approved_author_freeze_sha256'.split()))
        if (type(cid) is not str or cid in old_lines or cid in added or row['schema'] != 'sigma-independent-source-delta-row-v4' or
            row['version'] != Number('4') or row['role'] != 'independent-source-only' or row['api_cells'] != APIS or
            type(record) is not dict or record.get('case_id') != cid or record.get('input_sha256') != row['input_sha256'] or
            cert['mode'] != marker['mode'] or cert['case_id'] != cid or cert['input_sha256'] != row['input_sha256'] or
            cert['approved_author_freeze_sha256'] != marker['approved_author_freeze_sha256'] or
            cert['reference_head'] != marker['reference_head'] or cert['runtime_hashes'] != marker['runtime_hashes'] or
            cert['record_canonical_sha256'] != digest(_canonical_json(record).encode('utf-8'))):
            raise ValueError('invalid additive source record/certificate')
        _hash(row['input_sha256'])
        if any(type(cert[k]) is not str or not cert[k] for k in ('source_content_head','source_content_tree','original_git_blob')):
            raise ValueError('missing source-content identity')
        line_hashes[cid] = digest(line)
        context = _require_role_context(
            SourceRoleContext(additive_pins['delta_sha256'], line_hashes[cid], marker['mode']), True)
        view, certificate = regex_public_role(record, publication_sha256=context.publication_sha256,
                                               record_line_sha256=context.source_record_line_sha256)
        if not certificate['lowerings']: raise ValueError('delta record has no explicit regex')
        added[cid] = SourceCase(record,view,REGEX_PROFILE_ID,certificate,context)
    origins = {'reused-v3':{c.base_record['case_id']:(digest(old_lines[c.base_record['case_id']]),c.base_record['input_sha256']) for c in cases},
               'emitted-source-v4':{cid:(line_hashes[cid],c.base_record['input_sha256']) for cid,c in added.items()}}
    result_population = _accounting_population(accounting, population, origins,
        {'reused-v3':'reused_record_line_sha256','emitted-source-v4':'source_v4_record_line_sha256'},
        'sigma-additive-source-accounting-v4', {'reused-v3':2923,'emitted-source-v4':81,'unproven-unselected':106})
    return result_population, [*cases,*added.values()], {'profile':{'id':'explicit_regex_additive','version':'4'},
        'legacy_source':legacy_identity, 'additive_source_pins':dict(additive_pins),
        'public_role_certificates_sha256':digest(_canonical_json([c.lowering_certificate for c in added.values()]).encode('utf-8')),
        'limits':['opaque-pattern structural relation only','no native source-origin/occurrence/chain tags','no regex/backend event execution']}


CIDR_ADDITIVE_PROFILE = {'id':'cidr_additive', 'version':Number('5')}
CIDR_COUNTS = {k:Number(str(v)) for k,v in {'reused-v3':2923, 'reused-source-v4':81,
                                         'emitted-source-v5':16, 'unproven-unselected':90}.items()}
CIDR_HASH_PINS = frozenset('cidr_delta_sha256 cidr_accounting_sha256 cidr_complete_sha256 cidr_proof_sha256 cidr_freeze_sha256 cidr_review_sha256 cidr_authorization_sha256 prior_authorization_sha256'.split())
CIDR_IDENTITY_PINS = frozenset('source_content_head source_content_tree source_checkout_path source_authorization_checkout'.split())


def _cidr_pins(pins):
    _closed(pins, CIDR_HASH_PINS | CIDR_IDENTITY_PINS)
    for key in CIDR_HASH_PINS: _hash(pins[key])
    for key in CIDR_IDENTITY_PINS:
        if type(pins[key]) is not str or not pins[key]: raise ValueError('missing CIDR source identity')


def _require_fields(value, expected):
    if any(value.get(key) != wanted for key,wanted in expected.items()):
        raise ValueError('inconsistent source authority fields')


def _hash_map(value):
    if type(value) is not dict or not value or any(type(k) is not str or not k for k in value):
        raise ValueError('invalid source hash map')
    for sha in value.values(): _hash(sha)


def _v5_authorities(artifacts, pins, legacy):
    """Version-specific source metadata, authenticated without loading runtime code."""
    freeze = loads(artifacts['cidr_freeze']); review = loads(artifacts['cidr_review'])
    auth = loads(artifacts['cidr_authorization']); prior = loads(artifacts['prior_authorization'])
    marker = loads(artifacts['cidr_complete']); proof = loads(artifacts['cidr_proof'])
    _closed(freeze, frozenset('schema status repair_revision frozen_utc root_design_sha256 root_implementation_authorization_sha256 root_repair_decision_sha256 root_repair_authorization_sha256 rejected_review_sha256 rejected_author_freeze_sha256 implementation_sha256 evidence_sha256 immutable_imported_v4_author_freeze_sha256 immutable_imported_runtime_sha256 verification full_generation_authorized review_required_before_root_generation_authorization'.split()))
    _closed(review, frozenset('decision candidate_freeze_sha256 initial_bootstrap_sha256 root_repair_decision_sha256 root_repair_authorization_sha256 closed_findings blocking_findings nonblocking_notes focused_checks production_generation_runs native_reads_or_calls candidate_or_immutable_file_edits publication_authorized_by_this_review report_sha256'.split()))
    _closed(auth, frozenset('schema decision approved_author_freeze_sha256 initial_bootstrap_sha256 independent_review_sha256 independent_review_freeze_sha256 root_intake_sha256 expectations_sha256 root_wrapper_sha256 source_checkout source_head source_tree output allowed_production_attempts native_calls_authorized population_promise finite_lineage_note scope'.split()))
    _closed(prior, frozenset('schema authorized_at_utc approved_author_freeze_sha256 independent_review_sha256 verified_frozen_implementation_files verified_frozen_evidence_files scope historical_audit_freeze_sha256 working_directory command output legacy_artifacts_must_remain_exact native_access_authorized'.split()))
    _closed(marker, frozenset('schema status authoritative_production role approved_author_freeze_sha256 immutable_v4_freeze_sha256 counts master_cells master_streams native_calls output_sha256 reused_artifacts runtime_event_execution'.split()))
    _closed(proof, frozenset('schema verdict approved_freeze_sha256 initial_bootstrap_sha256 independent_review_sha256 root_authorization_sha256 output_sha256 master_streams master_cells counts retained_prior_rows_byte_authority_verified new_source_occurrences_verified_against_input new_cidr_occurrences_verified_against_input original_nineteen_atoms_and_whole_not_or prior_authority_files_verified both_reuse_origins_full_completion_proof_authorization_lineage production_generation_attempts native_calls native_conformance backend_execution whole_population_query_conformance first_scope_complete'.split()))
    v4freeze = legacy['additive_pins']['approved_author_freeze_sha256']
    _require_fields(freeze, {'schema':'sigma-independent-source-author-writer-freeze-v5',
        'status':'source-author-writer-frozen-for-review', 'repair_revision':'r1-F1-F2',
        'immutable_imported_v4_author_freeze_sha256':v4freeze,
        'full_generation_authorized':False, 'review_required_before_root_generation_authorization':True})
    _hash_map(freeze['implementation_sha256']); _hash_map(freeze['immutable_imported_runtime_sha256'])
    bootstrap = freeze['implementation_sha256'].get('bootstrap.py'); _hash(bootstrap)
    _require_fields(review, {'decision':'approve_frozen_F1_F2_repair_in_controlled_fresh_process_scope',
        'candidate_freeze_sha256':pins['cidr_freeze_sha256'], 'initial_bootstrap_sha256':bootstrap,
        'root_repair_decision_sha256':freeze['root_repair_decision_sha256'],
        'root_repair_authorization_sha256':freeze['root_repair_authorization_sha256'],
        'closed_findings':['F1','F2'], 'blocking_findings':[], 'focused_checks':'passed',
        'production_generation_runs':Number('0'), 'native_reads_or_calls':Number('0'),
        'candidate_or_immutable_file_edits':False, 'publication_authorized_by_this_review':False})
    _require_fields(auth, {'schema':'sigma-independent-source-v5-root-generation-authorization-v1',
        'decision':'authorize_one_source_only_production_publication',
        'approved_author_freeze_sha256':pins['cidr_freeze_sha256'], 'initial_bootstrap_sha256':bootstrap,
        'independent_review_sha256':pins['cidr_review_sha256'], 'output':'population-1',
        'source_checkout':pins['source_authorization_checkout'],
        'allowed_production_attempts':Number('1'), 'native_calls_authorized':Number('0'), 'population_promise':None})
    for key in ('source_checkout','source_head','source_tree'):
        if type(auth[key]) is not str or not auth[key]: raise ValueError('missing authorized source identity')
    _require_fields(prior, {'schema':'root-source-generation-authority-v1',
        'approved_author_freeze_sha256':v4freeze, 'legacy_artifacts_must_remain_exact':True, 'native_access_authorized':False})
    outputs = {'source-v5-delta.jsonl':pins['cidr_delta_sha256'], 'accounting.jsonl':pins['cidr_accounting_sha256']}
    _require_fields(marker, {'schema':'sigma-additive-source-complete-v5', 'status':'additive_source_complete',
        'authoritative_production':True,'role':'independent-source-only',
        'approved_author_freeze_sha256':pins['cidr_freeze_sha256'],'immutable_v4_freeze_sha256':v4freeze,
        'counts':CIDR_COUNTS,'master_streams':Number('3110'),'master_cells':Number('6220'),
        'native_calls':Number('0'),'runtime_event_execution':'unproven','output_sha256':outputs})
    _require_fields(proof, {'schema':'sigma-cidr-source-root-publication-proof-v1','verdict':'verified_published_source_only_delta',
        'approved_freeze_sha256':pins['cidr_freeze_sha256'],'initial_bootstrap_sha256':bootstrap,
        'independent_review_sha256':pins['cidr_review_sha256'],'root_authorization_sha256':pins['cidr_authorization_sha256'],
        'output_sha256':{**outputs,'complete.json':pins['cidr_complete_sha256']},
        'counts':CIDR_COUNTS,'master_streams':Number('3110'),'master_cells':Number('6220'),
        'retained_prior_rows_byte_authority_verified':Number('3004'),
        'new_source_occurrences_verified_against_input':Number('238'),'new_cidr_occurrences_verified_against_input':Number('116'),
        'original_nineteen_atoms_and_whole_not_or':'verified','prior_authority_files_verified':Number('7'),
        'both_reuse_origins_full_completion_proof_authorization_lineage':'verified',
        'production_generation_attempts':Number('1'),'native_calls':Number('0'),
        'native_conformance':'unproven','backend_execution':'unproven',
        'whole_population_query_conformance':False,'first_scope_complete':False})
    _closed(marker['reused_artifacts'], frozenset(('reused-v3','reused-source-v4')))
    authority_hashes = {'v3_completion':legacy['pins']['complete_sha256'],
        'v4_authorization':pins['prior_authorization_sha256'],
        'v4_completion':legacy['additive_pins']['complete_sha256'], 'v4_proof':legacy['additive_pins']['source_proof_sha256']}
    for origin, expected_sha in (('reused-v3',legacy['pins']['expected_sha256']),
                                 ('reused-source-v4',legacy['additive_pins']['delta_sha256'])):
        entry = marker['reused_artifacts'][origin]
        _closed(entry, frozenset(('approved_v4_writer_freeze_sha256','artifact','authorities')))
        _require_fields(entry, {'approved_v4_writer_freeze_sha256':v4freeze})
        _closed(entry['authorities'], frozenset(authority_hashes))
        for label,sha in [('artifact',expected_sha),*authority_hashes.items()]:
            value = entry['artifact'] if label == 'artifact' else entry['authorities'][label]
            _closed(value, frozenset(('path','sha256')))
            if type(value['path']) is not str or not value['path'] or value['sha256'] != sha:
                raise ValueError('source lineage mismatch')
    return freeze, auth


def load_frozen_v5(*, cidr_delta_bytes, cidr_accounting_bytes, cidr_complete_bytes,
                   cidr_proof_bytes, cidr_freeze_bytes, cidr_review_bytes,
                   cidr_authorization_bytes, prior_authorization_bytes, cidr_pins, **legacy):
    """Compose authenticated unchanged v4 with one reviewed CIDR publication."""
    _cidr_pins(cidr_pins)
    artifacts = {'cidr_delta':cidr_delta_bytes,'cidr_accounting':cidr_accounting_bytes,
        'cidr_complete':cidr_complete_bytes,'cidr_proof':cidr_proof_bytes,
        'cidr_freeze':cidr_freeze_bytes,'cidr_review':cidr_review_bytes,
        'cidr_authorization':cidr_authorization_bytes,'prior_authorization':prior_authorization_bytes}
    _pinned_payloads(artifacts, cidr_pins)
    freeze, auth = _v5_authorities(artifacts, cidr_pins, legacy)
    population, cases, legacy_identity = load_frozen_v4(**legacy)
    origins = {'reused-v3':{}, 'reused-source-v4':{}, 'emitted-source-v5':{}}
    for status,raw in (('reused-v3',legacy['expected_bytes']),('reused-source-v4',legacy['delta_bytes'])):
        rows,lines = _source_rows(raw)
        for row,line in zip(rows,lines): origins[status][row['case_id']] = (digest(line),row['input_sha256'])
    rows,lines = _source_rows(cidr_delta_bytes)
    if len(rows) != 16: raise ValueError('fixed CIDR delta size mismatch')
    old_ids = set().union(*(set(origin) for origin in origins.values()))
    added = {}; occurrence_count = 0; cidr_count = 0
    immutable_runtime = freeze['immutable_imported_runtime_sha256']
    if any(not key.startswith('runtime/') for key in immutable_runtime): raise ValueError('invalid immutable runtime keys')
    immutable_runtime = {key.removeprefix('runtime/'):sha for key,sha in immutable_runtime.items()}
    expected_cert = {'approved_author_freeze_sha256':cidr_pins['cidr_freeze_sha256'],
        'immutable_runtime_hashes':immutable_runtime,
        'immutable_v4_freeze_sha256':legacy['additive_pins']['approved_author_freeze_sha256'],
        'mode':'verified-additive-source-v5','reference_head':legacy['pins']['reference_head'],
        'runtime_hashes':freeze['implementation_sha256'],
        'source_checkout':{'path':cidr_pins['source_checkout_path'],'head':auth['source_head'],'tree':auth['source_tree']},
        'source_content_head':cidr_pins['source_content_head'],'source_content_tree':cidr_pins['source_content_tree']}
    for row,line in zip(rows,lines):
        _closed(row, frozenset('schema version role case_id input_sha256 api_cells admission_certificate source_record'.split()))
        cid = row['case_id']; record = row['source_record']; cert = row['admission_certificate']
        if type(cid) is not str or cid in old_ids or cid in added: raise ValueError('duplicate/overlapping CIDR identity')
        _require_fields(row, {'schema':'sigma-independent-source-delta-row-v5','version':Number('5'),
            'role':'independent-source-only','api_cells':APIS})
        _closed(cert, frozenset(expected_cert) | {'record_canonical_sha256'})
        _require_fields(cert, expected_cert)
        _closed(record, frozenset('authored_condition case_id expected_warning_facts exposed_metadata input_sha256 profile resolved_predicate schema selection_inventory source_document source_occurrences'.split()))
        _require_fields(record, {'schema':'sigma-independent-source-record-v5','case_id':cid,'input_sha256':row['input_sha256'],
            'profile':{'id':'sigma-finite-cidr-source-v5','role':'independent-source-only','version':Number('5')}})
        _hash(row['input_sha256'])
        if cert['record_canonical_sha256'] != digest(_canonical_json(record).encode('utf-8')):
            raise ValueError('CIDR canonical source record mismatch')
        if type(record['source_document']) is not dict: raise ValueError('invalid CIDR source document')
        stream = record['source_document'].get('stream_bytes')
        if type(stream) is not str or digest(stream.encode('utf-8')) != row['input_sha256']:
            raise ValueError('CIDR source stream hash mismatch')
        occurrences = record['source_occurrences']
        if type(occurrences) is not list: raise ValueError('invalid CIDR occurrence inventory')
        ids = [o.get('occurrence_id') for o in occurrences if type(o) is dict]
        if len(ids) != len(occurrences) or any(type(i) is not str or not i for i in ids) or len(set(ids)) != len(ids):
            raise ValueError('invalid duplicate source occurrence identities')
        occurrence_count += len(occurrences)
        cidr_count += sum(o.get('authored_modifier_chain') == ['cidr'] for o in occurrences)
        context = _require_role_context(SourceRoleContext(cidr_pins['cidr_delta_sha256'], digest(line),
                                        'verified-additive-source-v5', digest(_canonical_json(record).encode('utf-8'))),
                                        True, production_mode='verified-additive-source-v5')
        view, certificate = _production_cidr_public_role(record, publication_sha256=context.publication_sha256,
                                                       record_line_sha256=context.source_record_line_sha256)
        if not certificate['lowerings']: raise ValueError('CIDR source record lacks CIDR role')
        added[cid] = SourceCase(record,view,CIDR_PRODUCTION_PROFILE_ID,certificate,context)
        origins['emitted-source-v5'][cid] = (digest(line),row['input_sha256'])
    if (occurrence_count,cidr_count) != (238,116): raise ValueError('CIDR source occurrence accounting mismatch')
    if list(added) != [master['case_id'] for master in population if master['case_id'] in added]:
        raise ValueError('CIDR delta order differs from master')
    accounting,_ = _source_rows(cidr_accounting_bytes)
    population = _accounting_population(accounting,population,origins,
        {'reused-v3':'reused_record_line_sha256','reused-source-v4':'reused_record_line_sha256',
         'emitted-source-v5':'source_v5_record_line_sha256'}, 'sigma-additive-source-accounting-v5',
        {key:int(value.lexeme) for key,value in CIDR_COUNTS.items()})
    return population, [*cases,*added.values()], {'profile':{'id':'cidr_additive','version':'5'},
        'legacy_source':legacy_identity,'cidr_source_pins':dict(cidr_pins),
        'public_role_certificates_sha256':digest(_canonical_json([c.lowering_certificate for c in added.values()]).encode('utf-8')),
        'limits':['opaque exact CIDR source roles only','no native occurrence/chain reconstruction','no event/IP/backend execution']}
