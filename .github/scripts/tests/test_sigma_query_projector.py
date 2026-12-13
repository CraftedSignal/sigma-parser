import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_sigma_query_atoms import condition
from sigma_query_conformance.projector import project


def leaf(c=None):
    return {'Kind': 'condition', 'Condition': c or condition(), 'Children': None, 'Threshold': 0}


def extraction():
    return {'Conditions': [condition()], 'Expression': leaf(), 'ExpressionIncomplete': False,
            'GroupByFields': None, 'ComputedFields': {}, 'Commands': None, 'Joins': None,
            'Errors': None, 'Warnings': None, 'LogSource': {'Category': '', 'Product': 'windows', 'Service': ''},
            'Level': 'high', 'Status': 'test', 'Title': 'A', 'ID': 'id', 'Name': '', 'Tags': None,
            'Scope': None, 'Timeframe': ''}


def semantic():
    expr = {'kind': 'condition', 'condition': condition()}
    return {'conditions': [condition()], 'expression': expr,
            'condition_expression': {'operator': 'ref', 'selector': 'selection'},
            'detections': [{'name': 'selection', 'conditions': [condition()], 'expression': expr},
                           {'name': 'unused', 'conditions': [condition()], 'expression': expr}],
            'logsource': {'Category': '', 'Product': 'windows', 'Service': ''},
            'level': 'high', 'status': 'test', 'title': 'A'}


class ProjectorTests(unittest.TestCase):
    def test_api_specific_inventory_and_no_invented_metadata(self):
        a = project(extraction(), 'ExtractConditions')
        b = project(semantic(), 'AnalyzeQuery')
        self.assertEqual(set(b['detections']), {'selection', 'unused'})
        self.assertNotIn('detections', a)
        self.assertNotIn('id', b['metadata'])
        self.assertEqual(a['dispositions']['/Expression/Condition/Value'], 'typed_compatibility')
        self.assertEqual(a['dispositions']['/Expression/Condition/Field'], 'semantic')
        self.assertEqual(a['dispositions']['/Errors'], 'diagnostic')
        self.assertEqual(a['dispositions']['/Scope'], 'structural_default')

    def test_unknown_and_nonempty_outside_family_fail(self):
        for raw in (dict(extraction(), Unknown='x'), dict(extraction(), Scope=['x']),
                    dict(semantic(), aggregations=['count']), dict(semantic(), expression_incomplete=True)):
            api = 'ExtractConditions' if 'Expression' in raw else 'AnalyzeQuery'
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                project(raw, api)

    def test_selector_hyphen_and_malformed_child_type(self):
        raw=semantic(); raw['condition_expression']={'operator':'quantifier','quantifier':'1','pattern':'sel-*'}
        raw['detections'][0]['name']='sel-name'
        self.assertIn('sel-name',project(raw,'AnalyzeQuery')['bound_names'])
        raw=semantic(); raw['expression']['children']=''
        with self.assertRaises(ValueError): project(raw,'AnalyzeQuery')

    def test_wrong_empty_types_are_rejected(self):
        for key, value in (('GroupByFields', ''), ('ComputedFields', []), ('Joins', False), ('Warnings', {})):
            raw = extraction(); raw[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                project(raw, 'ExtractConditions')

    def test_union_arity_and_duplicate_detection_fail(self):
        raw = semantic()
        raw['detections'].append(raw['detections'][0])
        with self.assertRaises(ValueError): project(raw, 'AnalyzeQuery')
        raw = extraction()
        raw['Expression'] = {'Kind': 'not', 'Condition': None, 'Children': [], 'Threshold': 0}
        with self.assertRaises(ValueError): project(raw, 'ExtractConditions')

    def test_each_condition_field_is_checked(self):
        raw = extraction()
        raw['Expression']['Condition']['Surprise'] = True
        with self.assertRaises(ValueError): project(raw, 'ExtractConditions')
