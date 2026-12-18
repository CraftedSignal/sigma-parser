"""Authenticate fixed source publications and explicit public-role transforms."""

from dataclasses import dataclass
from pathlib import Path
from .capture import _read_regular, digest
from .contract import keys
from .json_input import loads, Number
from .atoms import CIDR_PROFILE_ID, CIDR_TEXTS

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
    additive = policy.get('schema') == 'sigma-fixed-additive-v4-comparison-v1'
    fields = frozenset('schema profile source_pins source_authority acquisition_policy_sha256 comparison_code_sha256'.split())
    _closed(policy, fields | ({'additive_source_pins'} if additive else set()))
    if (policy['schema'] != ('sigma-fixed-additive-v4-comparison-v1' if additive else 'sigma-fixed-v3-comparison-v1') or
        policy['profile'] != (ADDITIVE_PROFILE if additive else PROFILE)):
        raise ValueError('unsupported comparison profile')
    if additive:
        _closed(policy['additive_source_pins'], ADDITIVE_PINS)
        for value in policy['additive_source_pins'].values(): _hash(value)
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
    if case.profile_id not in (REGEX_PROFILE_ID, CIDR_PROFILE_ID): return
    finite_cidr = case.profile_id == CIDR_PROFILE_ID
    role = 'CIDR' if finite_cidr else 'regex'
    cert = case.lowering_certificate
    if type(cert) is not dict: raise ValueError(f'missing {role} role certificate')
    context = _require_role_context(case.public_role_context, require_production,
                                    production_mode=None if finite_cidr else 'verified-additive-source-v4')
    if (cert.get('publication_sha256') != context.publication_sha256 or
        cert.get('source_record_line_sha256') != context.source_record_line_sha256):
        raise ValueError(f'{role} certificate independent source identity mismatch')
    transform = cidr_public_role if finite_cidr else regex_public_role
    view, expected = transform(case.base_record,
        publication_sha256=context.publication_sha256, record_line_sha256=context.source_record_line_sha256)
    if cert != expected or case.public_role_view != view:
        raise ValueError(f'{role} public role certificate mismatch')


def load_frozen_v4(*, delta_bytes, accounting_bytes, additive_complete_bytes,
                   source_proof_bytes, additive_pins, **legacy):
    """Compose authenticated unchanged v3 with one source-only additive delta."""
    from .report import _lines
    _closed(additive_pins, ADDITIVE_PINS)
    for value in additive_pins.values(): _hash(value)
    for name, raw in (('delta',delta_bytes), ('accounting',accounting_bytes),
                      ('complete',additive_complete_bytes), ('source_proof',source_proof_bytes)):
        if digest(raw) != additive_pins[name + '_sha256']:
            raise ValueError('additive artifact hash mismatch: ' + name)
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
    rows = _lines(delta_bytes); accounting = _lines(accounting_bytes)
    if len(rows) != 81 or len(accounting) != 3110:
        raise ValueError('fixed additive population count mismatch')
    added = {}; line_hashes = {}
    for row,line in zip(rows,delta_bytes.splitlines(keepends=True)):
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
    result_population = []; seen = set(); counts = {'reused-v3':0,'emitted-source-v4':0,'unproven-unselected':0}
    for entry, master in zip(accounting,population):
        cid = entry.get('case_id'); status = entry.get('status')
        fields = frozenset('schema case_id input_sha256 api_cells status'.split())
        if status == 'reused-v3': fields |= {'reused_record_line_sha256'}
        elif status == 'emitted-source-v4': fields |= {'source_v4_record_line_sha256'}
        elif status == 'unproven-unselected': fields |= {'exclusion_reason'}
        else: raise ValueError('invalid accounting status')
        _closed(entry,fields)
        if (entry['schema'] != 'sigma-additive-source-accounting-v4' or cid in seen or
            any(entry[k] != master[k] for k in ('case_id','input_sha256','api_cells')) or entry['api_cells'] != APIS or
            status != ('reused-v3' if cid in old_lines else 'emitted-source-v4' if cid in added else 'unproven-unselected')):
            raise ValueError('additive membership/accounting mismatch')
        if status == 'reused-v3' and entry['reused_record_line_sha256'] != digest(old_lines[cid]):
            raise ValueError('reused source line hash mismatch')
        if status == 'emitted-source-v4' and (entry['source_v4_record_line_sha256'] != line_hashes[cid] or entry['input_sha256'] != added[cid].base_record['input_sha256']):
            raise ValueError('delta source line hash mismatch')
        if status == 'unproven-unselected' and (type(entry['exclusion_reason']) is not str or not entry['exclusion_reason']):
            raise ValueError('missing retained exclusion reason')
        seen.add(cid); counts[status] += 1
        result_population.append({**master, 'status':'unproven_unselected' if status == 'unproven-unselected' else 'emitted'})
    if counts != {'reused-v3':2923,'emitted-source-v4':81,'unproven-unselected':106} or not set(added) <= seen:
        raise ValueError('additive accounting counts mismatch')
    return result_population, [*cases,*added.values()], {'profile':{'id':'explicit_regex_additive','version':'4'},
        'legacy_source':legacy_identity, 'additive_source_pins':dict(additive_pins),
        'public_role_certificates_sha256':digest(_canonical_json([c.lowering_certificate for c in added.values()]).encode('utf-8')),
        'limits':['opaque-pattern structural relation only','no native source-origin/occurrence/chain tags','no regex/backend event execution']}
