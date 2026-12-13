import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_sigma_query_projector import extraction, semantic
from sigma_query_conformance.report import compare_cell, join_matrix


def expected():
    p = {'kind':'string_match', 'field_identity':'F', 'tokens':[{'kind':'literal','text':'true'}],
         'case_policy':'sigma-default-insensitive', 'occurrence_ids':['x']}
    return {'case_id':'a:0', 'input_sha256':'abc', 'resolved_predicate':p,
            'authored_condition':{'kind':'ref','selector':'selection'},
            'selection_inventory':[{'name':'selection','predicate':p,'keyword':False},
                                   {'name':'unused','predicate':p,'keyword':False}],
            'exposed_metadata':{'id':'id','name':None,'scope':None,'logsource':{'product':'windows'},
                                'level':'high','status':'test','title':'A','tags':None},
            'expected_warning_facts':{'exact_commandline_equality_subjects':[]}}


def wrapper(raw, api='ExtractConditions'):
    return {'case_id':'a:0','input_sha256':'abc','api':api,'parser_revision':'rev', 'errors':[],
            'expression_incomplete':False,'expression_present':True,'condition_count':1,'internal_failure':False,
            'consumption':'unverified','correctness':'unverified','expectation_id':None,'evidence_refs':['sigma_rule.go:parseSigmaRules','aggregation.go:parseNear'], 'raw_result':raw}


class ReportTests(unittest.TestCase):
    def test_correct_facts_and_corrupt_root(self):
        good=compare_cell(expected(), wrapper(extraction()), True)
        self.assertEqual(good['dimensions']['typed_root_predicate'], 'proved')
        raw=extraction(); raw['Expression']['Condition']['Value']='wrong'
        self.assertEqual(compare_cell(expected(), wrapper(raw), True)['dimensions']['typed_root_predicate'], 'failed')

    def test_status_is_derived_and_failed_correctness_vetoes(self):
        row=wrapper(extraction()); row['expression_present']=False
        self.assertEqual(compare_cell(expected(), row, True)['dimensions']['native_capture_and_status'], 'failed')
        row=wrapper(extraction()); row['expectation_id']='forged'
        self.assertEqual(compare_cell(expected(), row, True)['dimensions']['native_capture_and_status'], 'failed')
        row=wrapper(extraction()); row['correctness']='failed'
        self.assertEqual(compare_cell(expected(), row, True)['dimensions']['native_capture_and_status'], 'failed')

    def test_analyze_checks_unused_and_quantifier_identity(self):
        raw=semantic(); raw['detections'].pop()
        self.assertEqual(compare_cell(expected(), wrapper(raw,'AnalyzeQuery'), True)['dimensions']['source_selection_ownership'], 'failed')
        raw=semantic(); raw['condition_expression']={'operator':'quantifier','quantifier':'1','pattern':'selection'}
        self.assertEqual(compare_cell(expected(), wrapper(raw,'AnalyzeQuery'), True)['dimensions']['authored_selector_bindings'], 'failed')

    def test_quantifier_binding_inventory_must_match(self):
        source=expected()
        source['authored_condition']={'kind':'quantifier','count':'1','pattern':'sel*','bindings':['selection','ghost']}
        raw=semantic(); raw['condition_expression']={'operator':'quantifier','quantifier':'1','pattern':'sel*'}
        self.assertEqual(compare_cell(source, wrapper(raw,'AnalyzeQuery'), True)['dimensions']['authored_selector_bindings'], 'failed')

    def test_absent_logsource_and_empty_values_are_equivalent(self):
        source=expected(); source['exposed_metadata']['logsource']={}
        raw=extraction(); raw['LogSource']=None
        self.assertEqual(compare_cell(source, wrapper(raw), True)['dimensions']['exposed_metadata'], 'proved')

    def test_spurious_grouping_warning_fails(self):
        raw=extraction()
        raw['Warnings']=['legacy flat Conditions projection cannot faithfully represent all Boolean grouping; use Expression to preserve detection semantics']
        self.assertEqual(compare_cell(expected(), wrapper(raw), True)['dimensions']['warning_truth'], 'failed')

    def test_commandline_warning_subject_must_match(self):
        source=expected()
        source['expected_warning_facts']['exact_commandline_equality_subjects']=[{'field':'CommandLine','value':'-x'}]
        raw=extraction()
        raw['Warnings']=['CommandLine: "-x" only matches a command line that is exactly "-x"; use CommandLine|contains to match it as a parameter']
        self.assertEqual(compare_cell(source, wrapper(raw), True)['dimensions']['warning_truth'], 'proved')
        raw['Warnings']=[]
        self.assertEqual(compare_cell(source, wrapper(raw), True)['dimensions']['warning_truth'], 'failed')
        raw['Warnings']=['CommandLine: "-y" only matches a command line that is exactly "-y"; use CommandLine|contains to match it as a parameter']
        self.assertEqual(compare_cell(source, wrapper(raw), True)['dimensions']['warning_truth'], 'failed')

    def test_duplicate_missing_and_extra_cells(self):
        population=[{'case_id':'a:0','input_sha256':'abc'}]
        one=wrapper(extraction())
        with self.assertRaises(ValueError): join_matrix(population,[one,one])
        with self.assertRaises(ValueError): join_matrix(population,[dict(one,case_id='extra:0')])
        joined=join_matrix(population,[one])
        self.assertIsNone(joined[('a:0','AnalyzeQuery')])


class MatrixVerdictTests(unittest.TestCase):
    def test_remaining_population_and_both_api_completeness(self):
        from sigma_query_conformance.report import matrix_report
        pop=[{'case_id':'a:0','input_sha256':'abc','status':'emitted'},
             {'case_id':'b:0','input_sha256':'def','status':'unproven'}]
        results=[wrapper(extraction()), wrapper(semantic(),'AnalyzeQuery'),
                 dict(wrapper(extraction()),case_id='b:0',input_sha256='def'),
                 dict(wrapper(semantic(),'AnalyzeQuery'),case_id='b:0',input_sha256='def')]
        cells, summary=matrix_report(pop, [expected()], results, True)
        self.assertEqual(len(cells),4)
        self.assertFalse(summary['whole_population_query_conformance'])
        self.assertEqual(summary['remaining_unproven'],2)
        self.assertFalse(summary['first_scope_complete'])
        self.assertEqual(summary['whole_public_json_strict'],'not_evaluated_by_this_policy')

    def test_duplicate_and_extra_are_recorded_without_dropping_matrix(self):
        from sigma_query_conformance.report import matrix_report
        pop=[{'case_id':'a:0','input_sha256':'abc','status':'emitted'}]
        one=wrapper(extraction())
        cells, summary=matrix_report(pop,[expected()],[one,one,dict(one,case_id='extra:0')],False)
        self.assertEqual(len(cells),2)
        self.assertEqual(cells[0]['dimensions']['native_capture_and_status'],'failed')
        self.assertEqual(summary['duplicate_cells'],1)
        self.assertEqual(summary['extra_cells'],1)
        self.assertEqual(summary['missing_cells'],1)

    def test_every_condition_discriminant_is_checked(self):
        mutations={'Field':'Other', 'Operator':'contains', 'Value':'other', 'ValueReference':'Other',
                   'Negated':True, 'CaseSensitive':True, 'Multiline':True, 'DotAll':True,
                   'DatePart':'year', 'RequiresExpansion':True, 'PipeStage':1, 'LogicalOp':'OR',
                   'Alternatives':['true','extra'], 'IsComputed':True, 'SourceField':'Other',
                   'number_text':'1', 'bool_value':'true', 'null_test':True,
                   'wildcard_value':{'tokens':[{'kind':'star'}]}, 'binary_value':{}, 'expansion':{}}
        for field,value in mutations.items():
            raw=extraction(); raw['Expression']['Condition'][field]=value
            with self.subTest(field=field):
                result=compare_cell(expected(),wrapper(raw),True)
                self.assertEqual(result['dimensions']['typed_root_predicate'],'failed')

    def test_wrong_flat_typed_value_blocks_even_with_correct_root(self):
        raw=extraction(); raw['Conditions'][0]['bool_value']='true'
        result=compare_cell(expected(),wrapper(raw),True)
        self.assertEqual(result['dimensions']['typed_root_predicate'],'proved')
        self.assertEqual(result['dimensions']['all_exposed_predicate_projections'],'failed')
