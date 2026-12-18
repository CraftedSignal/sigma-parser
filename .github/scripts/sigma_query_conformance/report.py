"""Join independent source facts to actual public projections."""

import json
import re
from .atoms import normalize_tokens, CIDR_PROFILE_ID, CIDR_PRODUCTION_PROFILE_ID, FIELDREF_PROFILE_ID, FIELDREF_PRODUCTION_PROFILE_ID
from .boolean import canonical
from .flat import check, graph, _trace
from .projector import project, UnsupportedFlatProjection
from .contract import validate_wrapper
from .json_input import Number
from .source_input import as_source_case, comparison_identity, load_frozen_v3, load_frozen_v4, load_frozen_v5, load_frozen_v6, validate_public_role

CIDR_CLI_INPUTS = {
    'cidr_source_delta':('cidr_delta_bytes','cidr_delta_sha256'),
    'cidr_source_accounting':('cidr_accounting_bytes','cidr_accounting_sha256'),
    'cidr_source_complete':('cidr_complete_bytes','cidr_complete_sha256'),
    'cidr_source_proof':('cidr_proof_bytes','cidr_proof_sha256'),
    'cidr_author_freeze':('cidr_freeze_bytes','cidr_freeze_sha256'),
    'cidr_source_review':('cidr_review_bytes','cidr_review_sha256'),
    'cidr_generation_authorization':('cidr_authorization_bytes','cidr_authorization_sha256'),
    'prior_source_authorization':('prior_authorization_bytes','prior_authorization_sha256'),
}

FIELDREF_CLI_INPUTS = {
    'fieldref_source_delta':('fieldref_delta_bytes','fieldref_delta_sha256'),
    'fieldref_source_accounting':('fieldref_accounting_bytes','fieldref_accounting_sha256'),
    'fieldref_source_complete':('fieldref_complete_bytes','fieldref_complete_sha256'),
    'fieldref_source_proof':('fieldref_proof_bytes','fieldref_proof_sha256'),
    'fieldref_author_freeze':('fieldref_freeze_bytes','fieldref_freeze_sha256'),
    'fieldref_source_review':('fieldref_review_bytes','fieldref_review_sha256'),
    'fieldref_generation_authorization':('fieldref_authorization_bytes','fieldref_authorization_sha256'),
    'fieldref_prior_reuse_authorization':('fieldref_reuse_bytes','fieldref_reuse_sha256'),
}

DIMENSIONS = ('source_identity', 'source_provenance', 'original_input_consumption',
              'native_capture_and_status', 'typed_root_predicate', 'authored_selector_bindings',
              'all_exposed_predicate_projections', 'source_selection_ownership', 'warning_truth', 'exposed_metadata')
ROOT_WARNING = 'legacy flat Conditions projection cannot faithfully represent all Boolean grouping; use Expression to preserve detection semantics'


def _source_graph(node):
    kind = node['kind']
    if kind in ('and', 'or'):
        return (kind, *(_source_graph(x) for x in node['children']))
    if kind == 'not':
        return ('not', _source_graph(node['child']))
    field = node['field_identity']
    if kind == 'string_match':
        tokens = normalize_tokens([{'kind': t['kind'], **({'value': t['text']} if t['kind'] == 'literal' else {})} for t in node['tokens']])
        atom = (kind, field, tokens, node['case_policy'])
    elif kind == 'regex_match':
        atom = (kind, field, node['pattern'], tuple(node['modifier_flags']))
    elif kind == 'field_equal_field':
        atom = (kind, field, node['reference_field_identity'])
    elif kind == 'cidr_match':
        atom = (kind, field, node['cidr_text'])
    elif kind == 'number_equal':
        atom = (kind, field, node['number_text'])
    elif kind == 'boolean_equal':
        atom = (kind, field, node['boolean_value'])
    elif kind == 'null_test':
        atom = (kind, field, node['null_contract'])
    else:
        raise ValueError('unknown source predicate')
    return ('atom', atom)


def _source_selector(node):
    kind = node['kind']
    if kind == 'ref': return ('ref', node['selector'])
    if kind == 'quantifier': return ('quantifier', node['count'], node['pattern'])
    if kind == 'not': return ('not', _source_selector(node['child']))
    if kind in ('and', 'or'): return (kind, *(_source_selector(x) for x in node['children']))
    raise ValueError('unknown source selector')


def _selector_key(node):
    op = node[0]
    if op in ('ref', 'quantifier'):
        return ('atom', node)
    return (op, *(_selector_key(x) for x in node[1:]))


def _bindings_match(node, names):
    kind = node['kind']
    if kind == 'ref': return node['selector'] in names
    if kind == 'quantifier':
        pattern = node['pattern']
        rx = re.compile('^' + re.escape(pattern).replace(r'\*', '.*') + '$')
        actual = {name for name in names if not name.startswith('_') and (pattern == 'them' or rx.fullmatch(name))}
        return actual == set(node['bindings']) and bool(actual)
    if kind == 'not': return _bindings_match(node['child'], names)
    return all(_bindings_match(child, names) for child in node['children'])


def _expected_metadata(meta, api):
    source = meta.get('logsource')
    source = {k: (source or {}).get(k, '') for k in ('category','product','service')}
    result = {k: (meta.get(k) or ([] if k in ('tags','scope') else '')) for k in ('title','level','status','tags','scope','timeframe')}
    result['logsource'] = source
    if api == 'ExtractConditions':
        result.update(id=meta.get('id') or '', name=meta.get('name') or '')
    return result


def _status(row):
    raw = row['raw_result']; semantic = row['api'] == 'AnalyzeQuery'
    if not isinstance(raw, dict): return False
    errors = raw.get('errors' if semantic else 'Errors') or []
    incomplete = raw.get('expression_incomplete' if semantic else 'ExpressionIncomplete', False)
    expression = raw.get('expression' if semantic else 'Expression')
    conditions = raw.get('conditions' if semantic else 'Conditions') or []
    count = row['condition_count']
    if type(conditions) is not list: return False
    if isinstance(count, Number):
        count_matches = count.lexeme == str(len(conditions))
    else:
        count_matches = type(count) is int and count == len(conditions)
    if type(errors) is not list or any(type(e) is not str for e in errors) or type(conditions) is not list:
        return False
    return (row['internal_failure'] is False and not any(e.startswith('panic during parsing: ') for e in errors) and
            row['errors'] == errors and type(incomplete) is bool and
            row['expression_incomplete'] is incomplete and row['expression_present'] is (expression is not None) and
            count_matches and row['correctness'] == 'unverified' and
            row['consumption'] == 'unverified' and row['expectation_id'] is None and
            row['evidence_refs'] == ['sigma_rule.go:parseSigmaRules', 'aggregation.go:parseNear'])


def _command_warning(text):
    """Recognize the two exact native templates and return their subjects."""
    field, separator, rest = text.partition(': ')
    if not separator or not field or not rest.startswith('"'):
        return None
    decoder = json.JSONDecoder()
    values = []
    try:
        while True:
            value, end = decoder.raw_decode(rest)
            if type(value) is not str:
                return None
            values.append(value)
            rest = rest[end:]
            if rest.startswith(', '):
                rest = rest[2:]
                continue
            break
        if len(values) == 1:
            prefix = ' only matches a command line that is exactly '
            if not rest.startswith(prefix): return None
            repeated, end = decoder.raw_decode(rest[len(prefix):])
            rest = rest[len(prefix)+end:]
            if repeated != values[0] or rest != '; use ' + field + '|contains to match it as a parameter': return None
        elif len(values) > 1:
            if rest != ' only match command lines that are exactly one of these values; use ' + field + '|contains to match them as parameters': return None
        else:
            return None
    except (ValueError, json.JSONDecodeError):
        return None
    return {(field, value) for value in values}


def _warning_state(expected, actual, root_check, detection_checks):
    warnings = actual['warnings']; recognized = set(); unknown = []; subjects = set(); singleton_seen = set()
    root_present = ROOT_WARNING in warnings
    uncertain = False
    if root_present: recognized.add(ROOT_WARNING)
    root_risk = root_check.get('risk_possible')
    if (root_check['reason'] == 'declared_erasure' and not root_present) or (root_present and root_risk is False):
        return 'failed'
    if root_risk is None and root_present: uncertain = True
    if root_check.get('verdict') != 'proved' and not root_present: uncertain = True
    for name, result in detection_checks.items():
        warning = f'detection {json.dumps(name, ensure_ascii=False)} flat conditions may lose grouping; use its expression'
        risk = actual['detections'][name]['risk']
        if warning in warnings: recognized.add(warning)
        evidence = result.get('risk_possible')
        if (result['reason'] == 'declared_erasure' and not risk) or (risk != (warning in warnings)) or (risk and evidence is False):
            return 'failed'
        if (risk and evidence is None) or (result.get('verdict') != 'proved' and not risk): uncertain = True
    quoted = r'"(?:\\.|[^"\\])*"'
    singleton = re.compile(r'^selection (' + quoted + r') field (' + quoted + r'): Sigma specification v2\.1\.0 disallows a single value with the all modifier; use multiple values or a separate selection$')
    named = re.compile(r'^detection (' + quoted + r') flat conditions may lose grouping; use its expression$')
    for warning in warnings:
        if warning in recognized: continue
        match = singleton.fullmatch(warning)
        if match:
            groups = expected['expected_warning_facts'].get('singleton_all_source_groups', [])
            if not groups: return 'failed'
            try:
                owner, field = json.loads(match.group(1)), json.loads(match.group(2))
            except ValueError:
                unknown.append(warning); continue
            allowed = {(x['selection_name'], (x['field_identity'] or '') + ''.join('|' + m for m in x['authored_modifier_chain'])) for x in groups}
            if (owner, field) not in allowed: return 'failed'
            singleton_seen.add((owner, field))
            continue
        match = named.fullmatch(warning)
        if match:
            try: owner = json.loads(match.group(1))
            except ValueError:
                unknown.append(warning); continue
            if owner not in actual.get('detections', {}) or not actual['detections'][owner]['risk']:
                return 'failed'
            continue
        parsed = _command_warning(warning)
        if parsed is None: unknown.append(warning)
        else: subjects.update(parsed)
    groups = expected['expected_warning_facts'].get('singleton_all_source_groups', [])
    expected_singletons = {(x['selection_name'], (x['field_identity'] or '') + ''.join('|' + m for m in x['authored_modifier_chain'])) for x in groups}
    if singleton_seen != expected_singletons: return 'failed'
    if unknown: return 'unproven'
    expected_subjects = {(s['field'], s['value']) for s in expected['expected_warning_facts']['exact_commandline_equality_subjects']}
    if subjects != expected_subjects: return 'failed'
    return 'unproven' if uncertain else 'proved'


def _measure_owner(root):
    """Iteratively measure expression nodes, atom payload bytes, and depth."""
    nodes = payload_bytes = maximum_depth = 0
    stack = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        nodes += 1
        maximum_depth = max(maximum_depth, depth)
        if node['kind'] == 'condition':
            values = list(node['row']['atoms'])
            while values:
                value = values.pop()
                if isinstance(value, tuple): values.extend(value)
                elif isinstance(value, str): payload_bytes += len(value.encode('utf-8'))
                else: payload_bytes += len(str(value).encode('utf-8'))
        else:
            stack.extend((child, depth + 1) for child in node['children'])
    return {'node_count':nodes, 'payload_bytes':payload_bytes, 'max_depth':maximum_depth}


def _check_flat_owner(expression, rows, risk):
    if isinstance(rows, UnsupportedFlatProjection):
        claims = rows.get('validated_claims', ())
        if claims:
            # A complete expression can refute a known signed claim even when
            # the full flat owner is unsupported. This never proves that owner.
            allowed = {(item['negated'], atom) for item in _trace(expression, False) for atom in item['atoms']}
            wrong = [claim['path'] for claim in claims if any((claim['negated'], atom) not in allowed for atom in claim['atoms'])]
            if wrong:
                return {'verdict':'failed', 'reason':'contradictory_validated_flat_claim',
                        'pointers':wrong, 'risk_possible':None}
        return {'verdict':'unproven', 'reason':rows['reason'],
                'pointers':list(rows['paths']), 'risk_possible':None}
    return check(expression, rows, risk)


def compare_cell(expected, row, capture_verified=False, *, require_production=True):
    source_case = as_source_case(expected)
    expected = source_case.base_record
    d = {name: 'unproven' for name in DIMENSIONS}; reasons = []
    try: validate_wrapper(row)
    except (ValueError, TypeError):
        d['native_capture_and_status'] = 'failed'
        return {'dimensions':d, 'reasons':['invalid_wrapper']}
    api = row.get('api')
    identity = row.get('case_id') == expected.get('case_id') and row.get('input_sha256') == expected.get('input_sha256') and api in ('ExtractConditions', 'AnalyzeQuery')
    d['source_identity'] = 'proved' if identity else 'failed'
    d['source_provenance'] = 'proved' if capture_verified and identity else 'unproven'
    successful = row.get('expression_present') is True and row.get('expression_incomplete') is False and row.get('errors') == []
    d['original_input_consumption'] = 'proved' if capture_verified and identity and _status(row) and successful else 'unproven'
    d['native_capture_and_status'] = ('proved' if capture_verified else 'unproven') if _status(row) else 'failed'
    if not identity:
        return {'dimensions':d, 'reasons':['identity_mismatch']}
    try:
        validate_public_role(source_case, require_production=require_production)
        actual = project(row['raw_result'], api, profile=source_case.profile_id)
        owner_metrics = {'root':_measure_owner(actual['expression'])}
        if api == 'AnalyzeQuery':
            owner_metrics['detections'] = {name:_measure_owner(det['expression']) for name,det in actual['detections'].items()}
        d['typed_root_predicate'] = 'proved' if canonical(graph(actual['expression'])) == canonical(_source_graph(source_case.root_predicate())) else 'failed'
        metadata = dict(actual['metadata'])
        if metadata['logsource'] is None: metadata['logsource'] = {'category':'','product':'','service':''}
        d['exposed_metadata'] = 'proved' if metadata == _expected_metadata(expected['exposed_metadata'], api) else 'failed'
        root_check = _check_flat_owner(actual['expression'], actual['conditions'], ROOT_WARNING in actual['warnings'])
        checks = {}
        if api == 'AnalyzeQuery':
            inventory = {x['name']: x for x in expected['selection_inventory']}
            public = {x['name']: x for x in source_case.selections()}
            detections = actual['detections']
            ownership = set(inventory) == set(detections) == set(public)
            if ownership:
                for name, source in inventory.items():
                    det = detections[name]
                    ownership = ownership and det['keyword'] == source['keyword'] and canonical(graph(det['expression'])) == canonical(_source_graph(public[name]['predicate']))
                    checks[name] = _check_flat_owner(det['expression'], det['conditions'], det['risk'])
            d['source_selection_ownership'] = 'proved' if ownership else 'failed'
            d['authored_selector_bindings'] = 'proved' if canonical(_selector_key(actual['selector'])) == canonical(_selector_key(_source_selector(expected['authored_condition']))) and _bindings_match(expected['authored_condition'], set(detections)) else 'failed'
        else:
            d['source_selection_ownership'] = d['authored_selector_bindings'] = 'not_exposed'
        verdicts = [root_check['verdict'], *(x['verdict'] for x in checks.values())]
        d['all_exposed_predicate_projections'] = 'failed' if 'failed' in verdicts else 'unproven' if 'unproven' in verdicts else 'proved'
        d['warning_truth'] = _warning_state(expected, actual, root_check, checks)
        reasons.extend(x['reason'] for x in [root_check, *checks.values()] if x['verdict'] != 'proved')
    except RecursionError:
        reasons.append('recursion_depth_unproven')
    except (ValueError, KeyError, TypeError) as error:
        d['typed_root_predicate'] = 'failed'
        reasons.append('invalid_actual_or_expected: ' + str(error))
    reasons.extend(name + ':' + state for name, state in d.items() if state in ('failed', 'unproven'))
    result = {'dimensions': d, 'reasons': sorted(set(reasons))}
    if 'root_check' in locals():
        result['witness_refs'] = [{'owner':'root', **root_check}] + [{'owner':name, **check_result} for name, check_result in sorted(checks.items())]
    if source_case.profile_id in ('explicit_regex_v4', CIDR_PROFILE_ID, CIDR_PRODUCTION_PROFILE_ID, FIELDREF_PROFILE_ID, FIELDREF_PRODUCTION_PROFILE_ID):
        result['public_role_certificate'] = source_case.lowering_certificate
    if 'actual' in locals() and 'recursion_depth_unproven' not in reasons: result['actual_facts'] = actual
    if 'owner_metrics' in locals(): result['owner_metrics'] = owner_metrics
    return result


def join_matrix(population, rows):
    matrix = {}
    for entry in population:
        for api in ('ExtractConditions', 'AnalyzeQuery'):
            key = (entry['case_id'], api)
            if key in matrix: raise ValueError('duplicate population cell')
            matrix[key] = None
    for row in rows:
        validate_wrapper(row)
        key = (row.get('case_id'), row.get('api'))
        if key not in matrix or matrix[key] is not None: raise ValueError('extra or duplicate cell')
        matrix[key] = row
    return matrix


def validate_capture(sidecar, raw, stdout, stderr, policy_sha, code_sha, actual_state):
    """Validate byte bindings and the independently rechecked repository state."""
    from .capture import digest
    expected_env = {'GOWORK':'off','GOTOOLCHAIN':'local','GOENV':'off','GOFLAGS':'-mod=readonly'}
    command = ['go','test','-count=1','-run','^TestCompatibilityReport$','.']
    zero = sidecar.get('exit_status')
    if isinstance(zero, Number): zero = zero.lexeme == '0'
    else: zero = type(zero) is int and zero == 0
    if (sidecar.get('pre') != actual_state or sidecar.get('post') != actual_state or
        sidecar.get('policy_sha256') != policy_sha or sidecar.get('capture_code_sha256') != code_sha or
        sidecar.get('native_results_sha256') != digest(raw) or sidecar.get('stdout_sha256') != digest(stdout) or
        sidecar.get('stderr_sha256') != digest(stderr) or not zero or
        sidecar.get('command') != command or sidecar.get('environment') != expected_env or sidecar.get('issues', [])):
        raise ValueError('capture binding mismatch')


def matrix_report(population, expectations, rows, capture_verified):
    """Produce one disjoint verdict per fixed case/API, retaining missing cells."""
    expected = {}
    for item in expectations:
        item = as_source_case(item)
        key = item.base_record['case_id']
        if key in expected: raise ValueError('duplicate expected case')
        expected[key] = item
    joined = join_matrix(population, [])
    duplicates = set(); extra = 0; invalid = 0; invalid_keys = set()
    for row in rows:
        try: validate_wrapper(row)
        except (ValueError, TypeError):
            invalid += 1
            if isinstance(row, dict) and type(row.get('case_id')) is str and type(row.get('api')) is str:
                key = (row['case_id'], row['api'])
                if key in joined: invalid_keys.add(key)
            continue
        key = (row['case_id'], row['api'])
        if key not in joined:
            extra += 1
        elif joined[key] is not None:
            duplicates.add(key)
        else:
            joined[key] = row
    missing = sum(value is None for value in joined.values())
    integrity_valid = capture_verified and not duplicates and not extra and not missing and not invalid
    cells = []
    counts = {'proved':0, 'failed':0, 'unproven':0}
    dimensions = {name:{'proved':0,'failed':0,'unproven':0,'not_exposed':0} for name in DIMENSIONS}
    remaining_unproven = 0
    remaining_counts = {'proved':0, 'failed':0, 'unproven':0}
    selected_cells = 0
    case_verdicts = {}
    for pop in population:
        selected = pop['status'] == 'emitted'
        source = expected.pop(pop['case_id'], None)
        if selected != (source is not None): raise ValueError('population/expectation mismatch')
        if source is not None and source.base_record['input_sha256'] != pop['input_sha256']:
            raise ValueError('source input mismatch')
        for api in ('ExtractConditions', 'AnalyzeQuery'):
            row = joined[(pop['case_id'],api)]
            if selected: selected_cells += 1
            if row is None:
                cell = {'dimensions':{d:'unproven' for d in DIMENSIONS}, 'reasons':['missing_native_cell']}
            elif selected:
                cell = compare_cell(source, row, integrity_valid)
            else:
                ds = {d:'unproven' for d in DIMENSIONS}
                ds['native_capture_and_status'] = ('proved' if integrity_valid else 'unproven') if _status(row) else 'failed'
                cell = {'dimensions':ds,'reasons':['outside_fixed_family']}
            try:
                json.dumps(cell, ensure_ascii=False)
            except RecursionError:
                cell.pop('actual_facts', None)
                cell.pop('witness_refs', None)
                for name in ('typed_root_predicate','all_exposed_predicate_projections'):
                    if cell['dimensions'][name] != 'failed': cell['dimensions'][name] = 'unproven'
                cell['reasons'].append('serialization_depth_unproven')
            ds = cell['dimensions']
            if (pop['case_id'],api) in invalid_keys:
                ds['native_capture_and_status'] = 'failed'
                cell['reasons'].append('invalid_wrapper')
            if (pop['case_id'],api) in duplicates:
                ds['native_capture_and_status'] = 'failed'
                cell['reasons'].append('duplicate_native_cell')
            verdict = 'failed' if 'failed' in ds.values() else 'unproven' if 'unproven' in ds.values() else 'proved'
            if selected: counts[verdict] += 1
            else:
                remaining_counts[verdict] += 1
                if verdict == 'unproven': remaining_unproven += 1
            for name, result in ds.items(): dimensions[name][result] += 1
            cell.update(case_id=pop['case_id'], input_sha256=pop['input_sha256'], api=api, verdict=verdict,
                        raw_result_pointer='/raw_result')
            cells.append(cell)
            case_verdicts.setdefault(pop['case_id'],[]).append(verdict)
    if expected: raise ValueError('extra source expectations')
    complete = selected_cells == 5846 and counts['proved'] == 5846 and integrity_valid
    return cells, {'master_streams':len(population), 'master_api_cells':len(cells),
                   'selected_api_cells':selected_cells, 'selected_verdicts':counts,
                   'remaining_unproven':remaining_unproven, 'remaining_api_cells':len(cells)-selected_cells, 'remaining_verdicts':remaining_counts, 'invalid_wrapper_rows':invalid, 'dimensions':dimensions, 'missing_cells':missing, 'duplicate_cells':len(duplicates), 'extra_cells':extra,
                   'case_complete':sum(v == ['proved','proved'] for v in case_verdicts.values()),
                   'first_scope_complete':complete,
                   'whole_population_query_conformance':complete and len(cells) == selected_cells and len(cells) == 6220,
                   'whole_public_json_strict':'not_evaluated_by_this_policy', 'backend_execution':'unproven'}


def _pinned(path, sha):
    from pathlib import Path
    from .capture import _read_regular, digest
    data = _read_regular(Path(path))
    if digest(data) != sha: raise ValueError('artifact hash mismatch: ' + str(path))
    return data


def _lines(data):
    from .json_input import loads
    lines = data.splitlines(keepends=True)
    if not lines or any(not line.strip() for line in lines): raise ValueError('empty JSONL line')
    return [loads(line) for line in lines]


def parse_native_lines(data):
    """Retain malformed raw lines and avoid hashing unvalidated identities."""
    import base64
    from .capture import digest
    from .json_input import loads
    rows = []; lines = []; quarantine = []
    for index, line in enumerate(data.splitlines(keepends=True), 1):
        reason = None
        try:
            row = loads(line)
            try: validate_wrapper(row)
            except (ValueError, TypeError): reason = 'invalid_wrapper'
            rows.append(row); lines.append(line)
        except (ValueError, TypeError, RecursionError): reason = 'invalid_json'
        if reason:
            quarantine.append({'line_index':index, 'sha256':digest(line),
                               'raw_base64':base64.b64encode(line).decode('ascii'), 'reason':reason})
    return rows, lines, quarantine


def main():
    import argparse
    import os
    import subprocess
    import time
    from pathlib import Path
    from .capture import _read_regular, _safe_path, _state, check_matrix, digest, distinct_inputs, output_directory
    from .json_input import loads
    parser = argparse.ArgumentParser()
    for name in ('repo', 'policy', 'expectations', 'population', 'provenance-proof', 'native-results', 'capture',
                 'capture-sha256', 'expected-head', 'expected-tree', 'expected-common', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    for name in ('comparison-policy', 'source-complete', 'base-expectations', 'base-population',
                 'source-delta', 'source-accounting', 'additive-source-complete', 'additive-source-proof',
                 *(key.replace('_','-') for key in (*CIDR_CLI_INPUTS,*FIELDREF_CLI_INPUTS))):
        parser.add_argument('--' + name)
    args = parser.parse_args()
    source_options = (args.comparison_policy, args.source_complete, args.base_expectations, args.base_population)
    additive_options = (args.source_delta, args.source_accounting, args.additive_source_complete, args.additive_source_proof)
    cidr_options = tuple(getattr(args,key) for key in CIDR_CLI_INPUTS)
    fieldref_options = tuple(getattr(args,key) for key in FIELDREF_CLI_INPUTS)
    if any(fieldref_options) and (not all(fieldref_options) or not all(cidr_options)):
        parser.error('v6 requires the complete fieldref and prior source bundles')
    if any(cidr_options) and (not all(cidr_options) or not all(additive_options) or not all(source_options)):
        parser.error('v5 requires the complete CIDR, v4 and v3 source bundles')
    if any(additive_options) and (not all(additive_options) or not all(source_options)):
        parser.error('additive v4 requires all v3 and additive source options')
    if any(source_options) and not all(source_options):
        parser.error('v3 requires comparison-policy, source-complete, base-expectations and base-population')
    started = time.monotonic()
    repo = _safe_path(args.repo).resolve(strict=True)
    capture_dir = _safe_path(args.capture).parent
    input_paths = [args.policy, args.expectations, args.population, args.provenance_proof, args.native_results, args.capture, capture_dir / 'stdout.bin', capture_dir / 'stderr.bin']
    input_paths.extend(path for path in (*source_options, *additive_options, *cidr_options, *fieldref_options) if path is not None)
    distinct_inputs([path for path in input_paths if Path(path).exists()])
    policy_bytes = _read_regular(Path(args.policy)); policy = loads(policy_bytes)
    comparison = None
    if args.comparison_policy:
        config, comparison = comparison_identity(_read_regular(Path(args.comparison_policy)), policy_bytes)
        pins = config['source_pins']
        fieldref = config['schema'] == 'sigma-fixed-additive-v6-comparison-v1'
        if fieldref != all(fieldref_options):
            parser.error('comparison profile/fieldref source options mismatch')
        cidr = fieldref or config['schema'] == 'sigma-fixed-additive-v5-comparison-v1'
        additive = cidr or config['schema'] == 'sigma-fixed-additive-v4-comparison-v1'
        if cidr != all(cidr_options):
            parser.error('comparison profile/CIDR source options mismatch')
        if additive != all(additive_options):
            parser.error('comparison profile/additive source options mismatch')
        # Keep the actual acquisition policy's original source inputs bound.
        if (pins['base_expected_sha256'] != policy['source_expectation_v2_sha256'] or
            pins['base_population_sha256'] != policy['population_v2_sha256']):
            raise ValueError('acquisition/base source pin mismatch')
        expected_bytes = _pinned(args.expectations, pins['expected_sha256'])
        population_bytes = _pinned(args.population, pins['population_sha256'])
        legacy_source = dict(
            expected_bytes=expected_bytes, population_bytes=population_bytes,
            complete_bytes=_pinned(args.source_complete, pins['complete_sha256']),
            base_expected_bytes=_pinned(args.base_expectations, pins['base_expected_sha256']),
            base_population_bytes=_pinned(args.base_population, pins['base_population_sha256']), pins=pins)
        if additive:
            extra = config['additive_source_pins']
            additive_source = dict(**legacy_source, additive_pins=extra,
                delta_bytes=_pinned(args.source_delta, extra['delta_sha256']),
                accounting_bytes=_pinned(args.source_accounting, extra['accounting_sha256']),
                additive_complete_bytes=_pinned(args.additive_source_complete, extra['complete_sha256']),
                source_proof_bytes=_pinned(args.additive_source_proof, extra['source_proof_sha256']))
            if cidr:
                cidr_pins = config['cidr_source_pins']
                cidr_source = {name:_pinned(getattr(args,key),cidr_pins[pin]) for key,(name,pin) in CIDR_CLI_INPUTS.items()}
                baseline_source = dict(**additive_source,**cidr_source,cidr_pins=cidr_pins)
                if fieldref:
                    fieldref_pins = config['fieldref_source_pins']
                    fieldref_source = {name:_pinned(getattr(args,key),fieldref_pins[pin]) for key,(name,pin) in FIELDREF_CLI_INPUTS.items()}
                    population, expected, source_identity = load_frozen_v6(**baseline_source,**fieldref_source,fieldref_pins=fieldref_pins)
                else:
                    population, expected, source_identity = load_frozen_v5(**baseline_source)
            else:
                population, expected, source_identity = load_frozen_v4(**additive_source)
        else:
            population, expected, source_identity = load_frozen_v3(**legacy_source)
        source_identity['source_authority'] = config['source_authority']
    else:
        expected_bytes = _pinned(args.expectations, policy['source_expectation_v2_sha256'])
        population_bytes = _pinned(args.population, policy['population_v2_sha256'])
        expected = _lines(expected_bytes); population = _lines(population_bytes)
    _pinned(args.provenance_proof, policy['provenance_proof_sha256'])
    issues = []
    def optional_artifact(path, label):
        try: return _read_regular(Path(path))
        except FileNotFoundError:
            issues.append(label + '_missing')
            return b''
    capture_bytes = optional_artifact(args.capture, 'capture')
    native_path = _safe_path(args.native_results)
    native_bytes = optional_artifact(native_path, 'native')
    capture_dir = _safe_path(args.capture).parent
    if digest(capture_bytes) != args.capture_sha256: issues.append('capture_hash_mismatch')
    if native_path != capture_dir / 'native-results.jsonl': issues.append('native_path_mismatch')
    stdout = optional_artifact(capture_dir / 'stdout.bin', 'stdout')
    stderr = optional_artifact(capture_dir / 'stderr.bin', 'stderr')
    env = os.environ.copy(); env.update(GOWORK='off',GOTOOLCHAIN='local',GOENV='off',GOFLAGS='-mod=readonly')
    manifest = loads(_pinned(repo / '.github/real-query-corpus.json', policy['manifest_sha256']))
    try:
        state, verified_manifest = _state(repo, policy, args.expected_head, args.expected_tree, args.expected_common, env)
        if verified_manifest != manifest: raise ValueError('manifest state mismatch')
        capture_code = repo / '.github/scripts/sigma_query_conformance/capture.py'
        side = loads(capture_bytes)
        validate_capture(side, native_bytes, stdout, stderr, digest(policy_bytes), digest(_read_regular(capture_code)), state)
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        issues.append('capture_binding_invalid')
    native, native_lines, quarantine = parse_native_lines(native_bytes)
    malformed = sum(item['reason'] == 'invalid_json' for item in quarantine)
    if malformed: issues.append('malformed_native_lines')
    try: check_matrix(manifest, native, args.expected_head)
    except (ValueError, KeyError, TypeError): issues.append('native_matrix_invalid')
    expected_count = 3020 + source_identity['counts']['emitted-source-v6'] if all(fieldref_options) else 3020 if all(cidr_options) else 3004 if all(additive_options) else 2923
    if len(population) != 3110 or len(expected) != expected_count: raise ValueError('fixed population count mismatch')
    source_map = {x['case_id']:x['input_sha256'] for x in manifest['cases']}
    population_map = {x['case_id']:x['input_sha256'] for x in population}
    if len(population_map) != len(population) or population_map != source_map:
        raise ValueError('population/manifest identity mismatch')
    for item in expected:
        item = as_source_case(item).base_record
        stream = item['source_document']['stream_bytes']
        if type(stream) is not str or digest(stream.encode('utf-8')) != item['input_sha256']:
            raise ValueError('source stream hash mismatch')
    hashes = {}
    for row, line in zip(native, native_lines):
        try: validate_wrapper(row)
        except (ValueError, TypeError): continue
        hashes.setdefault((row['case_id'], row['api']), digest(line))
    cells, summary = matrix_report(population, expected, native, not issues)
    if comparison is not None:
        summary['source_profile'] = source_identity
        summary['comparison_identity'] = comparison
    summary['integrity_errors'] = sorted(set(issues))
    summary['malformed_native_lines'] = malformed
    for cell in cells:
        cell['raw_line_sha256'] = hashes.get((cell['case_id'],cell['api']))
    summary['capture_sha256'] = digest(capture_bytes)
    summary['native_results_sha256'] = digest(native_bytes)
    summary['expectations_sha256'] = digest(expected_bytes)
    summary['population_sha256'] = digest(population_bytes)
    import resource
    summary['elapsed_seconds'] = time.monotonic() - started
    summary['peak_rss_native_units'] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    summary['artifact_bytes'] = {'native':len(native_bytes), 'expectations':len(expected_bytes), 'population':len(population_bytes)}
    reason_counts = {}
    for cell in cells:
        for reason in cell['reasons']:
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
    summary['reason_counts'] = dict(sorted(reason_counts.items()))
    output = output_directory(args.output_dir, repo)
    with (output / 'cells.jsonl').open('x', encoding='utf-8') as f:
        for cell in cells: f.write(json.dumps(cell, ensure_ascii=False, sort_keys=True, separators=(',', ':')) + '\n')
    with (output / 'quarantine.jsonl').open('x', encoding='utf-8') as f:
        for item in quarantine: f.write(json.dumps(item, sort_keys=True, separators=(',', ':')) + '\n')
    with (output / 'summary.json').open('x', encoding='utf-8') as f:
        json.dump(summary, f, sort_keys=True, indent=2); f.write('\n')


if __name__ == '__main__': main()
