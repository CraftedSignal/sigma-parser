"""Independent finite-only CIDR contracts, authored before implementation.

These manually authored source/public objects prove representation and opaque
Boolean relations only. They are never a source publication or native capture.
"""
import copy
from dataclasses import replace
import hashlib
import itertools
import json
import unittest
from test_sigma_query_atoms import condition
from test_sigma_query_projector import extraction, semantic, leaf
from test_sigma_query_report import expected, wrapper
from sigma_query_conformance.atoms import decode_condition
from sigma_query_conformance.boolean import canonical
from sigma_query_conformance.flat import graph, check
from sigma_query_conformance.projector import project, UnsupportedFlatProjection
from sigma_query_conformance.report import compare_cell, _source_graph
from sigma_query_conformance import source_input as source

PROFILE = 'cidr_finite_v5'
RANGES = ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
          '169.254.0.0/16', '::1/128', 'fe80::/10', 'fc00::/7')
PORTS = (888, 999, 2200, 2222, 4000, 4444, 6789, 8531, 50501, 51820)
PUBLICATION = hashlib.sha256(b'independent finite fixture publication; unadmitted').hexdigest()
LINE = hashlib.sha256(b'independent finite fixture record line; unadmitted').hexdigest()


def member(text=RANGES[0], field='DestinationIp', **changes):
    return condition(Field=field, Operator='cidrmatch', Value=text, **changes)


def group(texts=RANGES[:2], field='DestinationIp', **changes):
    return member(texts[0], field, Alternatives=list(texts), **changes)


def source_atom(text=RANGES[0], field='DestinationIp', occurrence='cidr-0'):
    return {'kind': 'cidr', 'field_identity': field, 'cidr_text': text,
            'value_policy': 'opaque-exact-decoded-text',
            'runtime_match_scope': 'not-established-by-source-type',
            'occurrence_ids': [occurrence]}


def source_record(texts=RANGES[:2], negative=False, field='DestinationIp', selector='selection'):
    record = expected()
    atoms = [source_atom(text, field, f'cidr-{i}') for i, text in enumerate(texts)]
    positive = atoms[0] if len(atoms) == 1 else {'kind': 'or', 'children': atoms}
    record['resolved_predicate'] = {'kind': 'not', 'child': copy.deepcopy(positive)} if negative else copy.deepcopy(positive)
    record['selection_inventory'][0].update(name=selector, predicate=positive)
    record['authored_condition'] = {'kind': 'ref', 'selector': selector}
    if negative:
        record['authored_condition'] = {'kind': 'not', 'child': record['authored_condition']}
    record['source_occurrences'] = [{'occurrence_id': f'cidr-{i}', 'authored_modifier_chain': ['cidr']} for i in range(len(texts))]
    return record


def source_case(**changes):
    record = source_record(**changes)
    view, certificate = source.cidr_public_role(record, publication_sha256=PUBLICATION, record_line_sha256=LINE)
    return source.SourceCase(record, view, PROFILE, certificate,
                             source.SourceRoleContext(PUBLICATION, LINE, 'finite-unadmitted'))


def raw(api='ExtractConditions', texts=RANGES[:2], negative=False, field='DestinationIp', selector='selection'):
    sem = api == 'AnalyzeQuery'
    result = semantic() if sem else extraction()
    row = group(texts, field, Negated=negative) if len(texts) > 1 else member(texts[0], field, Negated=negative)
    result['expression' if sem else 'Expression'] = {'kind': 'condition', 'condition': copy.deepcopy(row)} if sem else leaf(copy.deepcopy(row))
    result['conditions' if sem else 'Conditions'] = [row]
    if sem:
        positive = group(texts, field) if len(texts) > 1 else member(texts[0], field)
        result['detections'][0].update(name=selector, expression={'kind': 'condition', 'condition': copy.deepcopy(positive)}, conditions=[positive])
        result['condition_expression'] = {'operator': 'ref', 'selector': selector}
        if negative:
            result['condition_expression'] = {'operator': 'not', 'children': [result['condition_expression']]}
    return result


def compare(native, api='ExtractConditions', case=None):
    row = wrapper(native, api)
    row['condition_count'] = len(native['conditions' if api == 'AnalyzeQuery' else 'Conditions'])
    # No capture exists. Opt out of production explicitly, never fake provenance.
    return compare_cell(case or source_case(), row, require_production=False)


def evaluate(tree, values):
    if tree[0] == 'atom': return values[tree[1]]
    if tree[0] == 'not': return not evaluate(tree[1], values)
    if tree[0] == 'and': return all(evaluate(x, values) for x in tree[1:])
    if tree[0] == 'or': return any(evaluate(x, values) for x in tree[1:])
    raise AssertionError('unexpected graph')


def formula_fixture(ports=(888, 999), ranges=('10.0.0.0/8', '::1/128')):
    """Independent source and public facts for A AND NOT B; no parser output."""
    initiated = {'kind': 'string_match', 'field_identity': 'Initiated',
                 'tokens': [{'kind': 'literal', 'text': 'true'}],
                 'case_policy': 'sigma-default-insensitive', 'occurrence_ids': ['initiated']}
    numbers = [{'kind': 'number_equal', 'field_identity': 'DestinationPort', 'number_text': str(p), 'occurrence_ids': [f'port-{i}']} for i, p in enumerate(ports)]
    networks = [source_atom(r, occurrence=f'cidr-{i}') for i, r in enumerate(ranges)]
    a = {'kind': 'and', 'children': [initiated, {'kind': 'or', 'children': numbers}]}
    b = {'kind': 'or', 'children': networks}
    record = expected()
    record.update(resolved_predicate={'kind': 'and', 'children': [a, {'kind': 'not', 'child': b}]},
                  selection_inventory=[{'name': 'selection', 'keyword': False, 'predicate': a},
                                       {'name': 'filter_main_local_ranges', 'keyword': False, 'predicate': b}],
                  source_occurrences=[{'occurrence_id': n} for n in ['initiated', *[f'port-{i}' for i in range(len(ports))], *[f'cidr-{i}' for i in range(len(ranges))]]])
    def op(kind, *children): return {'Kind': kind, 'Condition': None, 'Children': list(children), 'Threshold': 0}
    native = extraction()
    native['Expression'] = op('and', op('and', leaf(condition(Field='Initiated', Value='true')),
                              op('or', *[leaf(condition(Field='DestinationPort', Value=str(p), number_text=str(p))) for p in ports])),
                              op('not', leaf(group(ranges))))
    # Separate flat policy concerns are tested with small owner fixtures below.
    native['Conditions'] = []
    return record, native


class CIDRDecoderTests(unittest.TestCase):
    def test_eight_exact_scalars_and_old_profiles_still_exclude(self):
        for text in RANGES:
            for field in ('DestinationIp', 'destinationIP', 'Renamed/Field'):
                for context in ('flat', 'expression'):
                    with self.subTest(text=text, field=field, context=context):
                        self.assertEqual(decode_condition(member(text, field), profile=PROFILE, context=context),
                                         (('cidr_match', field, text),))
            for profile in ('v2', 'numeric_keyword_text_v3', 'explicit_regex_v4'):
                with self.assertRaises(ValueError): decode_condition(member(text), profile=profile, context='expression')

    def test_all64_pairs_exact_order_duplicates_and_whole_not(self):
        for texts in itertools.product(RANGES, repeat=2):
            wanted = tuple(('cidr_match', 'DestinationIp', text) for text in texts)
            self.assertEqual(decode_condition(group(texts), profile=PROFILE, context='expression'), wanted)
            for api, negative in itertools.product(('ExtractConditions', 'AnalyzeQuery'), (False, True)):
                result = project(raw(api, texts=texts, negative=negative), api, profile=PROFILE)
                tree = graph(result['expression'])
                desired = ('or', *[('atom', atom) for atom in wanted])
                if negative: desired = ('not', desired)
                self.assertEqual(tree, desired)
                for av, bv in itertools.product((False, True), repeat=2):
                    # Duplicate predicates share one assignment by definition.
                    if texts[0] == texts[1] and av != bv: continue
                    self.assertEqual(evaluate(tree, dict(zip(wanted, (av, bv)))), not(av or bv) if negative else av or bv)
                self.assertIsInstance(result['conditions'], UnsupportedFlatProjection)
                self.assertEqual(result['conditions']['reason'], 'grouped_cidr_flat_unsupported')
                self.assertNotIn('atoms', result['conditions'])

    def test_scalar_defaults_and_scalar_flat_existing_policy(self):
        for alternatives in (None, []):
            self.assertEqual(decode_condition(member(Alternatives=alternatives), profile=PROFILE), (('cidr_match', 'DestinationIp', RANGES[0]),))
        native = raw(texts=RANGES[:1])
        actual = project(native, 'ExtractConditions', profile=PROFILE)
        self.assertEqual(check(actual['expression'], actual['conditions'], False)['verdict'], 'proved')
        self.assertEqual(compare(native, case=source_case(texts=RANGES[:1]))['dimensions']['all_exposed_predicate_projections'], 'proved')

    def test_family_collisions_and_ordinary_typed_priority(self):
        text = RANGES[0]
        cidr = decode_condition(member(text), profile=PROFILE)[0]
        plain = decode_condition(condition(Field='DestinationIp', Value=text), profile=PROFILE)[0]
        regex = decode_condition(condition(Field='DestinationIp', Operator='matches', Value=text, CaseSensitive=True), profile='explicit_regex_v4')[0]
        wildcard_row = condition(Field='DestinationIp', Operator='matches', Value='^a.b$', DotAll=True,
                                 wildcard_value={'tokens': [{'kind': 'literal', 'value': 'a'}, {'kind': 'any'}, {'kind': 'literal', 'value': 'b'}]})
        self.assertEqual(decode_condition(wildcard_row, profile=PROFILE), decode_condition(wildcard_row))
        self.assertEqual(len({canonical(('atom', (a))) for a in (cidr, plain, regex)}), 3)
        for row in (condition(number_text='7', Value='7'), condition(bool_value='true'), condition(Operator='exists', Value='false', null_test=True)):
            self.assertEqual(decode_condition(row, profile=PROFILE), decode_condition(row))

    def test_malformed_payloads_fail_before_unsupported_and_later_rows_fail(self):
        bad = [{'Field': ''}, {'Value': None}, {'Value': '10.0.0.1/8'}, {'Value': '::1'},
               {'Alternatives': ''}, {'Alternatives': {}}, {'Alternatives': False},
               {'Alternatives': ['wrong', RANGES[1]]}, {'Alternatives': [RANGES[0], None]},
               {'Alternatives': [RANGES[0], 1]}, {'Alternatives': [RANGES[0], '::1']},
               {'CaseSensitive': True}, {'Multiline': True}, {'DotAll': True}, {'CaseSensitive': 0},
               {'Negated': None}, {'LogicalOp': 'XOR'}, {'ValueReference': 'X'}, {'DatePart': 'year'},
               {'RequiresExpansion': True}, {'PipeStage': True}, {'PipeStage': 1},
               {'IsComputed': True}, {'SourceField': 'X'}, {'unknown': 1}]
        for key in ('number_text', 'bool_value', 'null_test', 'wildcard_value', 'binary_value', 'expansion'):
            bad.extend({key: value} for value in (None, '', {}, [], True))
        for changes in bad:
            for context in ('flat', 'expression'):
                row = group(); row.update(changes)
                with self.subTest(changes=changes, context=context), self.assertRaises(ValueError):
                    decode_condition(row, profile=PROFILE, context=context)
            native = raw(); late = group(); late.update(changes); late['LogicalOp'] = 'AND'
            # Keep invalid connector controls invalid rather than replacing them.
            if 'LogicalOp' in changes: late['LogicalOp'] = changes['LogicalOp']
            native['Conditions'].append(late)
            with self.subTest(late=changes), self.assertRaises(ValueError): project(native, 'ExtractConditions', profile=PROFILE)
        for key in group():
            row = group(); del row[key]
            with self.subTest(missing=key), self.assertRaises(ValueError): decode_condition(row, profile=PROFILE, context='expression')
        native = raw(); native['Conditions'][0]['LogicalOp'] = 'AND'
        with self.assertRaises(ValueError): project(native, 'ExtractConditions', profile=PROFILE)
        native = raw('AnalyzeQuery'); native['detections'][1]['conditions'] = [dict(condition(), extra=True)]
        with self.assertRaises(ValueError): project(native, 'AnalyzeQuery', profile=PROFILE)


class CIDRRoleTests(unittest.TestCase):
    def test_exact_public_role_and_independent_certificate(self):
        case = source_case()
        original = source_record()
        self.assertEqual(case.base_record, original)
        wanted = {'kind': 'or', 'children': [
            {'kind': 'cidr_match', 'field_identity': 'DestinationIp', 'cidr_text': '127.0.0.0/8', 'occurrence_ids': ['cidr-0']},
            {'kind': 'cidr_match', 'field_identity': 'DestinationIp', 'cidr_text': '10.0.0.0/8', 'occurrence_ids': ['cidr-1']}]}
        self.assertEqual(case.root_predicate(), wanted)
        self.assertEqual(case.selections()[0]['predicate'], wanted)
        cert = case.lowering_certificate
        self.assertEqual(cert['profile_id'], PROFILE)
        self.assertEqual(cert['publication_sha256'], PUBLICATION)
        self.assertEqual(cert['source_record_line_sha256'], LINE)
        self.assertEqual([x['path'] for x in cert['lowerings']], [
            '/resolved_predicate/children/0', '/resolved_predicate/children/1',
            '/selection_inventory/0/predicate/children/0', '/selection_inventory/0/predicate/children/1'])
        self.assertEqual(cert['lowerings'][0]['public_atom'], wanted['children'][0])
        self.assertEqual(cert['lowerings'][0]['changed_fields'], ['kind', 'runtime_match_scope', 'value_policy'])
        source.validate_public_role(case, require_production=False)
        with self.assertRaises(ValueError): source.validate_public_role(case)

    def test_context_view_and_certificate_forgery_cannot_self_authenticate(self):
        case = source_case()
        for context in (None, {}, source.SourceRoleContext(PUBLICATION, LINE, 'verified-additive-source-v4'),
                        source.SourceRoleContext(PUBLICATION, LINE, 'verified-additive-source-v5'),
                        source.SourceRoleContext('f' * 64, LINE, 'finite-unadmitted'),
                        source.SourceRoleContext(PUBLICATION, 'e' * 64, 'finite-unadmitted'),
                        source.SourceRoleContext(None, LINE, 'finite-unadmitted')):
            with self.subTest(context=context), self.assertRaises(ValueError):
                source.validate_public_role(replace(case, public_role_context=context), require_production=False)
        for key in ('publication_sha256', 'source_record_line_sha256', 'source_record_canonical_sha256', 'source_occurrences_sha256', 'profile_id', 'case_id', 'input_sha256'):
            changed = copy.deepcopy(case); changed.lowering_certificate[key] = 'f' * 64
            with self.subTest(certificate=key), self.assertRaises(ValueError): source.validate_public_role(changed, require_production=False)
        for key in ('cidr_text', 'field_identity', 'kind'):
            changed = copy.deepcopy(case); changed.public_role_view['resolved_predicate']['children'][0][key] = 'other'
            with self.subTest(view=key), self.assertRaises(ValueError): source.validate_public_role(changed, require_production=False)
        with self.assertRaises(ValueError): source.validate_public_role(replace(case, lowering_certificate=None), require_production=False)
        for flag in (None, 0, 'false'):
            with self.assertRaises(ValueError): source.validate_public_role(case, require_production=flag)
        # Default compare path never admits finite CIDR, even with a valid view.
        self.assertEqual(compare_cell(case, wrapper(raw()))['dimensions']['typed_root_predicate'], 'failed')

    def test_closed_source_role_and_no_unsupported_sibling_rescue(self):
        bad = [{'kind': 'explicit_regex'}, {'field_identity': ''}, {'cidr_text': '::1'},
               {'cidr_text': None}, {'value_policy': 'canonicalize'}, {'runtime_match_scope': 'membership-proved'},
               {'occurrence_ids': []}, {'occurrence_ids': [None]}, {'modifier_flags': []}, {'extra': 1}]
        for changes in bad:
            record = source_record(); record['resolved_predicate']['children'][0].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                source.cidr_public_role(record, publication_sha256=PUBLICATION, record_line_sha256=LINE)
        for key in source_atom():
            record = source_record(); del record['resolved_predicate']['children'][0][key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                source.cidr_public_role(record, publication_sha256=PUBLICATION, record_line_sha256=LINE)
        record = source_record(); record['selection_inventory'][1]['predicate'] = {'kind': 'unsupported'}
        with self.assertRaises(ValueError): source.cidr_public_role(record, publication_sha256=PUBLICATION, record_line_sha256=LINE)

    def test_original19_roles_and_all32_minimized_assignments(self):
        for ports, ranges in (((888, 999), ('10.0.0.0/8', '::1/128')), (PORTS, RANGES)):
            record, native = formula_fixture(ports, ranges)
            view, _ = source.cidr_public_role(record, publication_sha256=PUBLICATION, record_line_sha256=LINE)
            actual = graph(project(native, 'ExtractConditions', profile=PROFILE)['expression'])
            self.assertEqual(canonical(actual), canonical(_source_graph(view['resolved_predicate'])))
            initiated = ('string_match', 'Initiated', (('literal', 'true'),), 'sigma-default-insensitive')
            numbers = [('number_equal', 'DestinationPort', str(p)) for p in ports]
            networks = [('cidr_match', 'DestinationIp', r) for r in ranges]
            independent = ('and', ('and', ('atom', initiated), ('or', *[('atom', n) for n in numbers])),
                           ('not', ('or', *[('atom', n) for n in networks])))
            self.assertEqual(canonical(actual), canonical(independent))
            self.assertEqual(len(record['source_occurrences']), 1 + len(ports) + len(ranges))
            if len(ports) == 2:
                for vals in itertools.product((False, True), repeat=5):
                    i, p, q, v4, v6 = vals
                    self.assertEqual(evaluate(actual, dict(zip([initiated, *numbers, *networks], vals))),
                                     (i and (p or q)) and not(v4 or v6))
        for a, b, want in ((False, False, False), (False, True, False), (True, False, True), (True, True, False)):
            self.assertEqual(a and not b, want)


class CIDROwnerTests(unittest.TestCase):
    def test_unsupported_flat_only_preserves_other_finite_checks(self):
        for api, negative, field, selector in itertools.product(('ExtractConditions', 'AnalyzeQuery'), (False, True), ('DestinationIp', 'destinationIP'), ('selection', 'renamed-selection')):
            case = source_case(negative=negative, field=field, selector=selector)
            result = compare(raw(api, negative=negative, field=field, selector=selector), api, case)
            dims = result['dimensions']
            for key in ('typed_root_predicate', 'exposed_metadata', 'source_identity'):
                self.assertEqual(dims[key], 'proved', (key, result))
            for key in ('all_exposed_predicate_projections', 'warning_truth', 'source_provenance', 'original_input_consumption'):
                self.assertEqual(dims[key], 'unproven', (key, result))
            if api == 'AnalyzeQuery':
                self.assertEqual(dims['source_selection_ownership'], 'proved')
                self.assertEqual(dims['authored_selector_bindings'], 'proved')
            self.assertEqual(result['public_role_certificate'], case.lowering_certificate)

    def test_mismatches_and_later_invalid_owner_never_waived(self):
        native = raw(); native['Expression']['Condition']['Field'] = 'Other'
        self.assertEqual(compare(native)['dimensions']['typed_root_predicate'], 'failed')
        native = raw(); native['Title'] = 'Other'
        self.assertEqual(compare(native)['dimensions']['exposed_metadata'], 'failed')
        native = raw(); native['Expression']['Condition']['Negated'] = True
        self.assertEqual(compare(native)['dimensions']['typed_root_predicate'], 'failed')
        row = wrapper(raw()); row['input_sha256'] = 'wrong'
        self.assertEqual(compare_cell(source_case(), row, require_production=False)['dimensions']['source_identity'], 'failed')
        native = raw('AnalyzeQuery'); native['detections'][0]['name'] = 'other'; native['condition_expression']['selector'] = 'other'
        dims = compare(native, 'AnalyzeQuery')['dimensions']
        self.assertEqual(dims['source_selection_ownership'], 'failed')
        self.assertEqual(dims['authored_selector_bindings'], 'failed')
        native = raw('AnalyzeQuery'); native['detections'][1]['expression']['condition']['unknown'] = 1
        self.assertEqual(compare(native, 'AnalyzeQuery')['dimensions']['typed_root_predicate'], 'failed')
        native = raw('AnalyzeQuery'); native['detections'][0]['conditions_may_lose_grouping'] = True
        self.assertEqual(compare(native, 'AnalyzeQuery')['dimensions']['warning_truth'], 'failed')
        changed = copy.deepcopy(source_case()); changed.lowering_certificate['publication_sha256'] = 'f' * 64
        self.assertEqual(compare(raw(), case=changed)['dimensions']['typed_root_predicate'], 'failed')
