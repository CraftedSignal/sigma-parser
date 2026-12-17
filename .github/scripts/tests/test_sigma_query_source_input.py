"""Finite synthetic accounting fixtures; never production source evidence."""
import copy
import hashlib
import importlib
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sigma_query_conformance.json_input import loads, Number


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def fixture():
    # Full fixed accounting with synthetic IDs; no real source/native results.
    masters = [{'case_id':f'finite-{n}:0', 'input_sha256':digest(b'finite'),
                'api_cells':['ExtractConditions','AnalyzeQuery']} for n in range(3110)]
    bases = [dict(case_id=m['case_id'], input_sha256=m['input_sha256'],
                  source_document={'stream_bytes':'finite'}, decoded_value=0) for m in masters[:2923]]
    base_lines = [encoded(b) for b in bases]
    base_bytes = b''.join(base_lines)
    rows = []
    for b, line in zip(bases, base_lines):
        rows.append({'schema':'sigma-source-public-role-row-v3',
                     'profile':{'id':'numeric_keyword_text','version':3},
                     'case_id':b['case_id'],'input_sha256':b['input_sha256'],
                     'base_record_line_sha256':digest(line),'base_record':b,
                     'lowering_certificate':{'schema':'sigma-numeric-keyword-role-overlay-v3',
                         'base_v2_sha256':digest(base_bytes),'base_record_line_sha256':digest(line),
                         'base_record_canonical_sha256':'b'*64,'case_id':b['case_id'],
                         'input_sha256':b['input_sha256'],'lowerings':[]},
                     'public_role_view':{'resolved_predicate':{'kind':'finite'},'selection_inventory':[]}})
    population = [dict(schema='sigma-source-public-role-population-v3', **m,
                       status='emitted' if n<2923 else 'unproven_unselected') for n,m in enumerate(masters)]
    data = {'expected_bytes':b''.join(map(encoded, rows)),
            'population_bytes':b''.join(map(encoded, population)),
            'base_expected_bytes':base_bytes,'base_population_bytes':b''.join(map(encoded, masters))}
    complete = {'schema':'sigma-source-public-role-complete-v3','status':'source_profile_complete',
                'input_mode':'verified-v2','profile':{'id':'numeric_keyword_text','version':3},
                'inputs':{'expected_v2_sha256':digest(base_bytes),
                          'master_v2_sha256':digest(data['base_population_bytes']),
                          'record_stream_sha256':digest(base_bytes),'master_identity_sha256':'c'*64},
                'output_sha256':{'expected-v3.jsonl':digest(data['expected_bytes']),
                                 'population-v3.jsonl':digest(data['population_bytes'])},
                'reference_head':'reference','python_version':'finite',
                'counts':{'master_cells':6220,'master_streams':3110,'selected_cells':5846,
                          'selected_streams':2923,'unselected_streams':187}}
    data['complete_bytes']=encoded(complete)
    pins={key.removesuffix('_bytes')+'_sha256':digest(value) for key,value in data.items()}
    pins.update(reference_head='reference', master_identity_sha256='c'*64)
    return data,pins


def repin(data,pins):
    """Only finite fixture trust changes, never production hashes."""
    pins=copy.deepcopy(pins)
    for key,value in data.items(): pins[key.removesuffix('_bytes')+'_sha256']=digest(value)
    return pins


class SourceInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.data,cls.pins=fixture()

    def api(self):
        self.assertIsNotNone(importlib.util.find_spec('sigma_query_conformance.source_input'),
                             'fixed-artifact adapter is missing')
        return importlib.import_module('sigma_query_conformance.source_input')

    def load(self,data=None,pins=None):
        return self.api().load_frozen_v3(**(data or self.data), pins=pins or self.pins)

    def test_fixed_accounting_and_lossless_membership(self):
        pop,cases,identity=self.load()
        self.assertEqual(len(pop),3110); self.assertEqual(len(cases),2923)
        self.assertEqual(pop[-1]['status'],'unproven_unselected')
        self.assertEqual(cases[0].base_record['decoded_value'],Number('0'))
        self.assertEqual(cases[0].root_predicate(),{'kind':'finite'})
        self.assertEqual(identity['profile'],{'id':'numeric_keyword_text','version':'3'})

    def test_each_complete_artifact_pin_is_required(self):
        self.api()
        for key in self.data:
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'hash'):
                self.load(dict(self.data,**{key:self.data[key]+b' '}))

    def test_marker_and_profile_fail_closed_even_with_fixture_repins(self):
        self.api()
        for key,value in [('status','finite_unadmitted_complete'),('input_mode','finite-unadmitted'),
                          ('schema','unknown'),('reference_head','wrong'),('extra',True),
                          ('counts',{'master_cells':6220})]:
            data=dict(self.data); marker=json.loads(data['complete_bytes']); marker[key]=value
            data['complete_bytes']=encoded(marker)
            with self.subTest(key=key),self.assertRaises(ValueError): self.load(data,repin(data,self.pins))
        for token in ('true','3.0','3e0','"3"'):
            data=dict(self.data); data['complete_bytes']=data['complete_bytes'].replace(b'"version":3',b'"version":'+token.encode())
            with self.subTest(token=token),self.assertRaises(ValueError): self.load(data,repin(data,self.pins))

    def test_unexpected_row_shapes_and_duplicate_json_keys(self):
        self.api()
        first,rest=self.data['expected_bytes'].split(b'\n',1)
        for change in (lambda r:r.update(extra=0),lambda r:r.pop('base_record'),
                       lambda r:r['public_role_view'].update(extra={}),
                       lambda r:r['public_role_view'].update(resolved_predicate=[]),
                       lambda r:r['public_role_view'].update(selection_inventory=False),
                       lambda r:r['lowering_certificate'].update(extra=True),
                       lambda r:r.update(profile={'id':'numeric_keyword_text','version':True})):
            row=json.loads(first); change(row); data=dict(self.data, expected_bytes=encoded(row)+rest)
            # Update output pin in marker to isolate envelope validation.
            self.update_output_marker(data)
            with self.assertRaises(ValueError): self.load(data,repin(data,self.pins))
        for raw in (b'{"case_id":"x","case_id":"y"}\n',b'{"case_id":NaN}\n'):
            data=dict(self.data,expected_bytes=raw+rest); self.update_output_marker(data)
            with self.assertRaises(ValueError): self.load(data,repin(data,self.pins))

    @staticmethod
    def update_output_marker(data):
        marker=json.loads(data['complete_bytes'])
        marker['output_sha256']={'expected-v3.jsonl':digest(data['expected_bytes']),
                                 'population-v3.jsonl':digest(data['population_bytes'])}
        data['complete_bytes']=encoded(marker)

    def test_base_cannot_change_type_origin_or_raw_membership(self):
        self.api()
        first,rest=self.data['expected_bytes'].split(b'\n',1)
        for change in (lambda r:r['base_record'].update(decoded_value=False),
                       lambda r:r['base_record'].update(decoded_value='0'),
                       lambda r:r['base_record'].update(decoded_value=0.0),
                       lambda r:r.update(base_record_line_sha256='f'*64),
                       lambda r:r['lowering_certificate'].update(case_id='foreign'),
                       lambda r:r['lowering_certificate'].update(base_v2_sha256='e'*64)):
            row=json.loads(first);change(row);data=dict(self.data,expected_bytes=encoded(row)+rest)
            self.update_output_marker(data)
            with self.assertRaises(ValueError): self.load(data,repin(data,self.pins))

    def test_matrix_order_ids_apis_and_debt_cannot_change(self):
        self.api()
        lines=self.data['population_bytes'].splitlines(keepends=True)
        for change in (lambda r:r.update(case_id='foreign'),lambda r:r.update(input_sha256='f'*64),
                       lambda r:r.update(api_cells=['ExtractConditions']),lambda r:r.update(status='unproven_unselected'),
                       lambda r:r.update(extra=True)):
            row=json.loads(lines[0]);change(row);data=dict(self.data,population_bytes=encoded(row)+b''.join(lines[1:]))
            self.update_output_marker(data)
            with self.assertRaises(ValueError):self.load(data,repin(data,self.pins))
        for changed in ([lines[1],lines[0],*lines[2:]],lines[1:],lines+[lines[0]]):
            data=dict(self.data,population_bytes=b''.join(changed));self.update_output_marker(data)
            with self.assertRaises(ValueError):self.load(data,repin(data,self.pins))


def comparison_policy(data, pins, acquisition_bytes):
    modules=('__init__.py','source_input.py','report.py','capture.py','json_input.py',
             'contract.py','atoms.py','boolean.py','flat.py','projector.py')
    directory=Path(__file__).resolve().parents[1]/'sigma_query_conformance'
    return {'schema':'sigma-fixed-v3-comparison-v1',
            'profile':{'id':'numeric_keyword_text','version':3}, 'source_pins':pins,
            'source_authority':{'amendment_sha256':'d'*64,'source_proof_sha256':'e'*64},
            'acquisition_policy_sha256':digest(acquisition_bytes),
            'comparison_code_sha256':{name:digest((directory/name).read_bytes()) for name in modules}}


class ComparisonIdentityTests(unittest.TestCase):
    def api(self):
        self.assertIsNotNone(importlib.util.find_spec('sigma_query_conformance.source_input'),
                             'separate comparison identity is missing')
        return importlib.import_module('sigma_query_conformance.source_input')

    def test_comparison_policy_binds_actual_adapter_and_original_acquisition(self):
        api=self.api();data,pins=fixture();acquisition=b'original acquisition bytes'
        policy=comparison_policy(data,pins,acquisition)
        checked,identity=api.comparison_identity(encoded(policy),acquisition)
        self.assertEqual(identity['comparison_policy_sha256'],digest(encoded(policy)))
        self.assertEqual(checked['source_pins'],loads(encoded(pins)))
        self.assertEqual(identity['acquisition_policy_sha256'],digest(acquisition))
        for mutate in (lambda p:p.update(schema='unknown'),lambda p:p.update(extra=True),
                       lambda p:p['comparison_code_sha256'].update({'source_input.py':'0'*64}),
                       lambda p:p['comparison_code_sha256'].pop('report.py'),
                       lambda p:p.update(acquisition_policy_sha256='0'*64),
                       lambda p:p.update(profile={'id':'numeric_keyword_text','version':True})):
            bad=copy.deepcopy(policy);mutate(bad)
            with self.assertRaises(ValueError):api.comparison_identity(encoded(bad),acquisition)
        with self.assertRaises(ValueError):api.comparison_identity(encoded(policy),encoded(policy))
