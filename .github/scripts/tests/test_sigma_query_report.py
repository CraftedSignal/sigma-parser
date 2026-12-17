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

    def test_existing_alternative_groups_may_not_lose_one_member(self):
        from test_sigma_query_projector import leaf
        import copy
        def c(value, alternatives=None, logical=''):
            from test_sigma_query_atoms import condition
            return condition(Value=value, Alternatives=alternatives, LogicalOp=logical)
        def atom(value):
            return {'kind':'string_match','field_identity':'F','tokens':[{'kind':'literal','text':value}], 'case_policy':'sigma-default-insensitive','occurrence_ids':['x']}
        p={'kind':'and','children':[{'kind':'or','children':[atom('a'),atom('b')]}, {'kind':'or','children':[atom('b'),atom('c')]}]}
        source=expected(); source['resolved_predicate']=p
        raw=extraction(); raw['Expression']={'Kind':'and','Condition':None,'Children':[leaf(c('a',['a','b'])),leaf(c('b',['b','c']))],'Threshold':0}
        raw['Conditions']=[c('a',['a','b']),c('b',['b','c'],'AND')]
        row=wrapper(raw); row['condition_count']=2
        self.assertEqual(compare_cell(source,row,True)['dimensions']['all_exposed_predicate_projections'],'proved')
        raw=copy.deepcopy(raw); raw['Conditions']=[c('a',['a','b']),c('c',logical='OR')]
        from sigma_query_conformance.report import ROOT_WARNING
        raw['Warnings']=[ROOT_WARNING]; row=wrapper(raw); row['condition_count']=2
        self.assertEqual(compare_cell(source,row,True)['dimensions']['all_exposed_predicate_projections'],'failed')

    def test_singleton_all_and_invalid_named_owner_fail(self):
        from sigma_query_conformance.report import ROOT_WARNING
        source=expected(); source['expected_warning_facts']['singleton_all_source_groups']=[]
        for warning in ('selection "selection" field "F|all": Sigma specification v2.1.0 disallows a single value with the all modifier; use multiple values or a separate selection',
                        'detection "missing" flat conditions may lose grouping; use its expression'):
            raw=extraction(); raw['Warnings']=[warning]
            self.assertEqual(compare_cell(source,wrapper(raw),True)['dimensions']['warning_truth'],'failed')
        raw=extraction(); raw['Warnings']=['a novel diagnostic']
        self.assertEqual(compare_cell(source,wrapper(raw),True)['dimensions']['warning_truth'],'unproven')

    def test_invalid_identity_is_quarantined_and_matrix_retained(self):
        from sigma_query_conformance.report import matrix_report
        pop=[{'case_id':'a:0','input_sha256':'abc','status':'emitted'}, {'case_id':'b:0','input_sha256':'def','status':'unproven'}]
        for key in ('case_id','api','input_sha256','parser_revision'):
            for value in ([],{},None,5):
                bad=wrapper(extraction()); bad[key]=value
                with self.subTest(key=key,value=value):
                    cells,summary=matrix_report(pop,[expected()],[bad],False)
                    self.assertEqual(len(cells),4)
                    self.assertEqual(summary['remaining_api_cells'],2)
                    self.assertEqual(sum(summary['remaining_verdicts'].values()),2)
                    self.assertGreater(summary['invalid_wrapper_rows'],0)

    def test_invalid_status_types_are_attributable_failures(self):
        from sigma_query_conformance.report import matrix_report
        pop=[{'case_id':'a:0','input_sha256':'abc','status':'emitted'}]
        for key,value in (('errors',[1]),('evidence_refs',[None]),('condition_count',True),('condition_count',-1),('expression_present',1),('internal_failure','false'),('correctness',[]),('expectation_id',4)):
            bad=wrapper(extraction()); bad[key]=value
            with self.subTest(key=key):
                cells,summary=matrix_report(pop,[expected()],[bad],False)
                self.assertEqual(len(cells),2)
                self.assertEqual(cells[0]['dimensions']['native_capture_and_status'],'failed')

    def test_native_ingress_quarantines_exact_lines_and_keeps_good_row(self):
        import base64, json
        from sigma_query_conformance.report import parse_native_lines, matrix_report
        good=json.dumps(wrapper(extraction())).encode()+b'\n'
        bad=b'{"case_id":[],"case_id":"a:0"}\n'
        invalid=json.dumps(dict(wrapper(extraction()),api={})).encode()+b'\n'
        rows,lines,quarantine=parse_native_lines(good+bad+invalid)
        self.assertEqual(len(rows),2)
        self.assertEqual([x['line_index'] for x in quarantine],[2,3])
        self.assertEqual([base64.b64decode(x['raw_base64']) for x in quarantine],[bad,invalid])
        cells,summary=matrix_report([{'case_id':'a:0','input_sha256':'abc','status':'emitted'}],[expected()],rows,False)
        self.assertEqual(len(cells),2)
        self.assertGreater(summary['invalid_wrapper_rows'],0)

    def test_large_numeric_lexeme_never_aborts_matrix(self):
        from sigma_query_conformance.report import matrix_report
        from sigma_query_conformance.json_input import Number
        bad=wrapper(extraction()); bad['condition_count']=Number('9'*5000)
        cells,summary=matrix_report([{'case_id':'a:0','input_sha256':'abc','status':'emitted'}],[expected()],[bad],True)
        self.assertEqual(len(cells),2)
        self.assertEqual(cells[0]['dimensions']['native_capture_and_status'],'failed')

    def test_recursion_error_retains_complete_matrix(self):
        from sigma_query_conformance.report import matrix_report
        from unittest.mock import patch
        with patch('sigma_query_conformance.report.project',side_effect=RecursionError):
            cells,summary=matrix_report([{'case_id':'a:0','input_sha256':'abc','status':'emitted'}],[expected()],[wrapper(extraction())],True)
        self.assertEqual(len(cells),2)
        self.assertEqual(cells[0]['verdict'],'unproven')

    def test_deep_native_json_is_quarantined_without_aborting(self):
        from sigma_query_conformance.report import parse_native_lines
        from unittest.mock import patch
        with patch('sigma_query_conformance.json_input.loads',side_effect=RecursionError):
            rows,lines,quarantine=parse_native_lines(b'[]\n')
        self.assertEqual(len(rows),0)
        self.assertEqual(quarantine[0]['reason'],'invalid_json')

    def test_unproven_trace_does_not_make_warning_false(self):
        from sigma_query_conformance.report import _warning_state,ROOT_WARNING
        source=expected(); source['expected_warning_facts']['singleton_all_source_groups']=[]
        actual={'warnings':[ROOT_WARNING]}
        self.assertEqual(_warning_state(source,actual,{'reason':'ambiguous_dedup','verdict':'unproven'},{}),'unproven')

    def test_numeric_channels_compare_source_without_string_coercion(self):
        source=expected()
        source['resolved_predicate']={'kind':'number_equal','field_identity':'F','number_text':'2000','occurrence_ids':['x']}
        raw=extraction(); raw['Expression']['Condition'].update(Value='2000',number_text='2e3'); raw['Conditions'][0].update(Value='2000',number_text='2e3')
        self.assertEqual(compare_cell(source,wrapper(raw),True)['dimensions']['typed_root_predicate'],'proved')
        raw['Expression']['Condition'].update(Value='200',number_text='2e2')
        self.assertEqual(compare_cell(source,wrapper(raw),True)['dimensions']['typed_root_predicate'],'failed')
        raw['Expression']['Condition'].pop('number_text'); raw['Expression']['Condition']['Value']='2000'
        self.assertEqual(compare_cell(source,wrapper(raw),True)['dimensions']['typed_root_predicate'],'failed')

    def test_structural_risk_can_prove_present_warning_without_flat_witness(self):
        from sigma_query_conformance.report import _warning_state,ROOT_WARNING
        source=expected(); source['expected_warning_facts']['singleton_all_source_groups']=[]
        actual={'warnings':[ROOT_WARNING]}
        self.assertEqual(_warning_state(source,actual,{'reason':'ambiguous_dedup','verdict':'unproven','risk_possible':True},{}),'proved')

    def test_exact_row_dedup_needs_truthful_warning(self):
        import copy
        from test_sigma_query_projector import leaf
        from test_sigma_query_atoms import condition
        from sigma_query_conformance.report import ROOT_WARNING
        def atom(field,value):
            return {'kind':'string_match','field_identity':field,'tokens':[{'kind':'literal','text':value}], 'case_policy':'sigma-default-insensitive','occurrence_ids':['x']}
        def andnode(a,b): return {'Kind':'and','Condition':None,'Children':[leaf(a),leaf(b)],'Threshold':0}
        t=condition(Field='T',Value='x'); a=condition(Field='A',Value='y'); b=condition(Field='B',Value='z')
        raw=extraction(); raw['Expression']={'Kind':'or','Condition':None,'Children':[andnode(t,a),andnode(t,b)],'Threshold':0}
        raw['Conditions']=[dict(t),dict(a,LogicalOp='AND'),dict(b,LogicalOp='AND')]; raw['Warnings']=[ROOT_WARNING]
        source=expected(); source['resolved_predicate']={'kind':'or','children':[{'kind':'and','children':[atom('T','x'),atom('A','y')]},{'kind':'and','children':[atom('T','x'),atom('B','z')]}]}
        row=wrapper(raw); row['condition_count']=3
        d=compare_cell(source,row,True)['dimensions']
        self.assertEqual(d['all_exposed_predicate_projections'],'proved'); self.assertEqual(d['warning_truth'],'proved')
        missing=copy.deepcopy(raw); missing['Warnings']=[]; row=wrapper(missing); row['condition_count']=3
        self.assertEqual(compare_cell(source,row,True)['dimensions']['all_exposed_predicate_projections'],'failed')
        for mutation in ({'Negated':True}, {'Value':'other'}, {'Operator':'contains'}, {'Value':'true','bool_value':'true'}):
            bad=copy.deepcopy(raw); bad['Conditions'][0].update(mutation); row=wrapper(bad); row['condition_count']=3
            with self.subTest(mutation=mutation):
                self.assertNotEqual(compare_cell(source,row,True)['dimensions']['all_exposed_predicate_projections'],'proved')

    def test_known_warning_contradiction_vetoes_unknown_risk(self):
        from sigma_query_conformance.report import _warning_state,ROOT_WARNING
        source=expected(); source['expected_warning_facts']['singleton_all_source_groups']=[]
        source['expected_warning_facts']['exact_commandline_equality_subjects']=[{'field':'CommandLine','value':'-x'}]
        actual={'warnings':[ROOT_WARNING]}
        self.assertEqual(_warning_state(source,actual,{'reason':'ambiguous_dedup','verdict':'unproven'},{}),'failed')


class SourceRoleTests(unittest.TestCase):
    def source_case(self, text='0', field=None, numeric=False, negated=False):
        import copy
        import importlib.util
        self.assertIsNotNone(importlib.util.find_spec('sigma_query_conformance.source_input'),
                             'explicit source role adapter is missing')
        from sigma_query_conformance.source_input import SourceCase
        base=expected()
        original={'kind':'number_equal','field_identity':field,'number_text':text,'occurrence_ids':['numeric-origin']}
        public=({'kind':'number_equal','field_identity':field,'number_text':text,'occurrence_ids':['numeric-origin']}
                if numeric else {'kind':'string_match','field_identity':field,
                'tokens':([{'kind':'star'},{'kind':'literal','text':text},{'kind':'star'}] if field is None else [{'kind':'literal','text':text}]),
                'case_policy':'sigma-default-insensitive','occurrence_ids':['numeric-origin','quoted-origin']})
        if negated: original={'kind':'not','child':original};public={'kind':'not','child':public}
        base['resolved_predicate']=original
        for selection in base['selection_inventory']:
            selection['predicate']=copy.deepcopy(original);selection['keyword']=field is None
        view={'resolved_predicate':public,'selection_inventory':copy.deepcopy(base['selection_inventory'])}
        for selection in view['selection_inventory']: selection['predicate']=copy.deepcopy(public)
        return SourceCase(base,view,'numeric_keyword_text_v3')

    @staticmethod
    def actual(text, api, field=None, numeric=False, negated=False):
        import copy
        from test_sigma_query_atoms import condition
        c=condition(Field=field or '',Operator='keyword' if field is None else '=',Value=text,Negated=negated)
        if numeric:c['number_text']=text
        raw=extraction() if api=='ExtractConditions' else semantic()
        if api=='ExtractConditions': raw['Conditions']=[copy.deepcopy(c)];raw['Expression']['Condition']=copy.deepcopy(c)
        else:
            raw['conditions']=[copy.deepcopy(c)];raw['expression']['condition']=copy.deepcopy(c)
            for det in raw['detections']:
                det['conditions']=[copy.deepcopy(c)];det['expression']['condition']=copy.deepcopy(c);det['keyword']=field is None
        return wrapper(raw,api)

    def test_public_role_values_both_apis_and_base_preservation(self):
        import copy
        for text in ('0','6','42','9999999999'):
            for api in ('ExtractConditions','AnalyzeQuery'):
                with self.subTest(text=text,api=api):
                    source=self.source_case(text);snapshot=copy.deepcopy(source)
                    result=compare_cell(source,self.actual(text,api),True)
                    self.assertNotIn('failed',result['dimensions'].values(),result)
                    self.assertEqual(result['dimensions']['typed_root_predicate'],'proved')
                    self.assertEqual(source,snapshot)
                    self.assertEqual(len(source.root_predicate()['occurrence_ids']),2)
                    # The exact old numeric reference interpretation must stay a mismatch under v2.
                    self.assertEqual(compare_cell(source.base_record,self.actual(text,api),True)['dimensions']['typed_root_predicate'],'failed')

    def test_fielded_types_and_whole_negation_remain_distinct(self):
        for numeric in (True,False):
            for api in ('ExtractConditions','AnalyzeQuery'):
                case=self.source_case('0','F',numeric)
                self.assertEqual(compare_cell(case,self.actual('0',api,'F',numeric),True)['dimensions']['typed_root_predicate'],'proved')
                self.assertEqual(compare_cell(case,self.actual('0',api,'F',not numeric),True)['dimensions']['typed_root_predicate'],'failed')
        source=self.source_case('6',negated=True)
        self.assertEqual(compare_cell(source,self.actual('6','ExtractConditions',negated=True),True)['dimensions']['typed_root_predicate'],'proved')
        self.assertEqual(compare_cell(source,self.actual('6','ExtractConditions'),True)['dimensions']['typed_root_predicate'],'failed')

    def test_wrong_public_root_unused_selection_selector_and_warning(self):
        source=self.source_case()
        self.assertEqual(compare_cell(source,self.actual('6','ExtractConditions'),True)['dimensions']['typed_root_predicate'],'failed')
        row=self.actual('0','AnalyzeQuery');row['raw_result']['detections'][1]['expression']['condition']['Value']='6'
        self.assertEqual(compare_cell(source,row,True)['dimensions']['source_selection_ownership'],'failed')
        row=self.actual('0','AnalyzeQuery');row['raw_result']['condition_expression']['selector']='unused'
        self.assertEqual(compare_cell(source,row,True)['dimensions']['authored_selector_bindings'],'failed')
        row=self.actual('0','ExtractConditions');row['raw_result']['Warnings']=['legacy flat Conditions projection cannot faithfully represent all Boolean grouping; use Expression to preserve detection semantics']
        self.assertEqual(compare_cell(source,row,True)['dimensions']['warning_truth'],'failed')

    def test_source_case_matrix_keeps_unselected_and_missing_debt(self):
        from sigma_query_conformance.report import matrix_report
        source=self.source_case()
        population=[{'case_id':'a:0','input_sha256':'abc','status':'emitted'},
                    {'case_id':'remaining:0','input_sha256':'def','status':'unproven_unselected'}]
        cells,summary=matrix_report(population,[source],[self.actual('0','ExtractConditions')],False)
        self.assertEqual(len(cells),4)
        self.assertEqual(summary['remaining_unproven'],2)
        self.assertEqual(summary['missing_cells'],3)
        self.assertFalse(summary['whole_population_query_conformance'])
        self.assertEqual(summary['backend_execution'],'unproven')

    def test_public_predicates_do_not_supply_base_selection_role(self):
        source=self.source_case()
        for selection in source.public_role_view['selection_inventory']: selection['keyword']=False
        # Public keyword metadata cannot replace base-owned keyword identity.
        good=compare_cell(source,self.actual('0','AnalyzeQuery'),True)
        self.assertEqual(good['dimensions']['source_selection_ownership'],'proved')
        for selection in source.base_record['selection_inventory']:selection['keyword']=False
        bad=compare_cell(source,self.actual('0','AnalyzeQuery'),True)
        self.assertEqual(bad['dimensions']['source_selection_ownership'],'failed')

    def test_public_and_or_structure_is_checked(self):
        import copy
        for kind in ('and','or'):
            source=self.source_case('0');other=self.source_case('6')
            source.base_record['resolved_predicate']={'kind':kind,'children':[
                source.base_record['resolved_predicate'],other.base_record['resolved_predicate']]}
            source.public_role_view['resolved_predicate']={'kind':kind,'children':[
                source.root_predicate(),other.root_predicate()]}
            for api in ('ExtractConditions','AnalyzeQuery'):
                row=self.actual('0',api);raw=row['raw_result'];b=self.actual('6',api)['raw_result']
                expr='Expression' if api=='ExtractConditions' else 'expression'
                kind_key='Kind' if api=='ExtractConditions' else 'kind'
                children_key='Children' if api=='ExtractConditions' else 'children'
                raw[expr]={kind_key:kind,children_key:[copy.deepcopy(raw[expr]),copy.deepcopy(b[expr])]}
                if api=='ExtractConditions': raw[expr].update(Condition=None,Threshold=0)
                result=compare_cell(source,row,True)
                self.assertEqual(result['dimensions']['typed_root_predicate'],'proved',result)
                raw[expr][kind_key]='or' if kind=='and' else 'and'
                self.assertEqual(compare_cell(source,row,True)['dimensions']['typed_root_predicate'],'failed')
