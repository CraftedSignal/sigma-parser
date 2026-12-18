"""Independent R2 contracts, authored before implementation.

Documented same-field Alternatives are OR in authoritative expressions. The
ordinary flat certifier does not admit grouped regex rows: preserve opaque
unsupported facets, never partial rows/graphs, while every malformed sibling
still fails. Fixtures are hypothetical finite states, not admission evidence.
"""
import copy
import itertools
import unittest
from test_sigma_query_atoms import condition
from test_sigma_query_projector import extraction, semantic, leaf
from test_sigma_query_report import expected, wrapper
from test_sigma_query_regex import regex_atom
from sigma_query_conformance.atoms import decode_condition
from sigma_query_conformance.boolean import canonical
from sigma_query_conformance.flat import graph
from sigma_query_conformance.projector import project
from sigma_query_conformance.report import compare_cell
from sigma_query_conformance.source_input import SourceCase,SourceRoleContext,regex_public_role

PROFILE='explicit_regex_v4'
PATTERNS=('alpha','beta')
FLAGS=('IGNORECASE','MULTILINE','DOTALL')


def member(pattern):
    return condition(Operator='matches',Value=pattern,CaseSensitive=True)


def group(patterns=PATTERNS,**changes):
    row=member(patterns[0]);row['Alternatives']=list(patterns);row.update(changes);return row


def source_case(negative=False):
    record=expected()
    atoms=[dict(regex_atom(p),occurrence_ids=[f'regex-{i}']) for i,p in enumerate(PATTERNS)]
    positive={'kind':'or','children':atoms}
    record['resolved_predicate']={'kind':'not','child':positive} if negative else positive
    record['selection_inventory'][0]['predicate']=copy.deepcopy(positive)
    record['source_occurrences']=[{'occurrence_id':f'regex-{i}'} for i in range(2)]
    if negative:record['authored_condition']={'kind':'not','child':record['authored_condition']}
    view,certificate=regex_public_role(record,publication_sha256='a'*64,record_line_sha256='b'*64)
    # Hypothetical already-authenticated context, restricted to finite controls.
    return SourceCase(record,view,PROFILE,certificate,SourceRoleContext('a'*64,'b'*64,'verified-additive-source-v4'))


def raw(api='ExtractConditions',authoritative_group=False,negative=False,flat_group=True):
    sem=api=='AnalyzeQuery'
    result=semantic() if sem else extraction()
    cond=group(Negated=negative)
    if authoritative_group:
        expr={'kind':'condition','condition':cond} if sem else leaf(cond)
    else:
        children=[{'kind':'condition','condition':member(p)} if sem else leaf(member(p)) for p in PATTERNS]
        expr={'kind':'or','children':children} if sem else {'Kind':'or','Children':children,'Condition':None,'Threshold':0}
        if negative:expr={'kind':'not','children':[expr]} if sem else {'Kind':'not','Children':[expr],'Condition':None,'Threshold':0}
    result['expression' if sem else 'Expression']=expr
    flat=[cond] if flat_group else [member('alpha'),dict(member('beta'),LogicalOp='OR')]
    result['conditions' if sem else 'Conditions']=flat
    if sem:
        positive=group()
        detexpr={'kind':'condition','condition':positive} if authoritative_group else {'kind':'or','children':[{'kind':'condition','condition':member(p)} for p in PATTERNS]}
        result['detections'][0].update(expression=detexpr,conditions=[positive] if flat_group else [member('alpha'),dict(member('beta'),LogicalOp='OR')])
        if negative:result['condition_expression']={'operator':'not','children':[result['condition_expression']]}
    return result


def finite_compare(native,api='ExtractConditions',negative=False):
    row=wrapper(native,api)
    row['condition_count']=len(native['conditions' if api=='AnalyzeQuery' else 'Conditions'])
    return compare_cell(source_case(negative),row,True)


class RegexFacetTests(unittest.TestCase):
    def test_authoritative_members_or_and_whole_not_all_assignments(self):
        for api,negative in itertools.product(('ExtractConditions','AnalyzeQuery'),(False,True)):
            with self.subTest(api=api,negative=negative):
                native=raw(api,authoritative_group=True,negative=negative)
                actual=project(native,api,profile=PROFILE)
                tree=graph(actual['expression'])
                a=('regex_match','F','alpha',());b=('regex_match','F','beta',())
                wanted=('or',('atom',a),('atom',b))
                if negative:wanted=('not',wanted)
                self.assertEqual(tree,wanted)
                def evaluate(n,values):
                    if n[0]=='atom':return values[n[1]]
                    if n[0]=='not':return not evaluate(n[1],values)
                    return any(evaluate(x,values) for x in n[1:])
                for av,bv in itertools.product((False,True),repeat=2):
                    self.assertEqual(evaluate(tree,{a:av,b:bv}),not(av or bv) if negative else av or bv)
                dims=finite_compare(native,api,negative)['dimensions']
                self.assertEqual(dims['typed_root_predicate'],'proved')
                self.assertEqual(dims['all_exposed_predicate_projections'],'unproven')
                self.assertEqual(dims['warning_truth'],'unproven')
                if api=='AnalyzeQuery':self.assertEqual(dims['source_selection_ownership'],'proved')

    def test_unsupported_flat_does_not_hide_independent_facets(self):
        for api,grouped in itertools.product(('ExtractConditions','AnalyzeQuery'),(False,True)):
            result=finite_compare(raw(api,authoritative_group=grouped),api)
            dims=result['dimensions']
            for k in ('typed_root_predicate','exposed_metadata','source_identity','source_provenance','original_input_consumption','native_capture_and_status'):
                self.assertEqual(dims[k],'proved',(api,k,result['reasons']))
            if api=='AnalyzeQuery':
                self.assertEqual(dims['authored_selector_bindings'],'proved')
                self.assertEqual(dims['source_selection_ownership'],'proved')
            self.assertEqual(dims['all_exposed_predicate_projections'],'unproven')
            self.assertEqual(dims['warning_truth'],'unproven')
            actual=result['actual_facts']
            self.assertIsInstance(actual['conditions'],dict)
            self.assertEqual(actual['conditions']['status'],'unsupported')
            self.assertEqual(actual['conditions']['reason'],'grouped_regex_flat_unsupported')
            self.assertEqual(actual['conditions']['paths'],['/conditions/0'] if api=='AnalyzeQuery' else ['/Conditions/0'])
            self.assertNotIn('atoms',actual['conditions'])
            for witness in result['witness_refs']:
                if witness['owner']=='root':self.assertEqual(witness['verdict'],'unproven')
                if witness['owner']=='unused':self.assertEqual(witness['verdict'],'proved')

    def test_flags_exact_bytes_duplicates_and_scalar_default_preservation(self):
        for n in range(8):
            flags=tuple(f for i,f in enumerate(FLAGS) if n&(1<<i))
            patterns=[r'(?i)A\b.*?','^β$',r'(?i)A\b.*?']
            native=group(patterns,CaseSensitive=not bool(n&1),Multiline=bool(n&2),DotAll=bool(n&4))
            atoms=decode_condition(native,profile=PROFILE,context='expression')
            self.assertEqual(atoms,tuple(('regex_match','F',p,flags) for p in patterns))
            self.assertEqual(canonical(('or',*[('atom',a) for a in atoms])),canonical(('or',*[('atom',a) for a in atoms[:2]])))
            with self.assertRaises(ValueError):decode_condition(native,profile=PROFILE,context='flat')
        for alternatives in (None,[]):
            self.assertEqual(decode_condition(dict(member('alpha'),Alternatives=alternatives),profile=PROFILE,context='expression'),(('regex_match','F','alpha',()),))
        for api in ('ExtractConditions','AnalyzeQuery'):
            result=finite_compare(raw(api,flat_group=False),api)
            self.assertEqual(result['dimensions']['all_exposed_predicate_projections'],'proved')
            self.assertEqual(result['dimensions']['typed_root_predicate'],'proved')

    def test_malformed_groups_and_later_siblings_cannot_be_masked(self):
        bad_changes=[{'Alternatives':''},{'Alternatives':{}},{'Alternatives':False},
            {'Alternatives':['alpha',None]},{'Alternatives':['alpha',[]]},
            {'Alternatives':['wrong','beta']},{'Alternatives':['alpha',1]},
            {'wildcard_value':None},{'wildcard_value':{}},{'number_text':'1'},
            {'bool_value':'true'},{'null_test':True},{'binary_value':{}},{'expansion':{}},
            {'Field':''},{'CaseSensitive':1},{'Multiline':None},{'DotAll':'false'},
            {'PipeStage':True},{'RequiresExpansion':True},{'extra':0}]
        for changes in bad_changes:
            for context in ('flat','expression'):
                with self.subTest(changes=changes,context=context),self.assertRaises(ValueError):
                    decode_condition(group(**changes),profile=PROFILE,context=context)
            # The first valid unsupported row must not hide this invalid row.
            native=raw();native['Conditions'].append(dict(group(**changes),LogicalOp='AND'))
            with self.subTest(late=changes),self.assertRaises(ValueError):project(native,'ExtractConditions',profile=PROFILE)
            self.assertIn('failed',finite_compare(native)['dimensions'].values())
        for key in group():
            bad=group();bad.pop(key)
            with self.subTest(missing=key),self.assertRaises(ValueError):decode_condition(bad,profile=PROFILE,context='expression')
        native=raw('AnalyzeQuery');native['detections'][1]['conditions']=[dict(condition(),extra=True)]
        with self.assertRaises(ValueError):project(native,'AnalyzeQuery',profile=PROFILE)
        native=raw();native['Conditions'][0]['LogicalOp']='AND'
        with self.assertRaises(ValueError):project(native,'ExtractConditions',profile=PROFILE)

    def test_wrong_pattern_flags_metadata_and_owner_still_fail(self):
        for changes in ({'Value':'wrong','Alternatives':['wrong','beta']},{'CaseSensitive':False}):
            native=raw(authoritative_group=True);native['Expression']['Condition'].update(changes)
            self.assertEqual(finite_compare(native)['dimensions']['typed_root_predicate'],'failed')
        native=raw();native['Title']='wrong'
        result=finite_compare(native);self.assertEqual(result['dimensions']['typed_root_predicate'],'proved');self.assertEqual(result['dimensions']['exposed_metadata'],'failed')
        native=raw('AnalyzeQuery');native['detections'][0]['name']='other';native['condition_expression']['selector']='other'
        result=finite_compare(native,'AnalyzeQuery');self.assertEqual(result['dimensions']['source_selection_ownership'],'failed');self.assertEqual(result['dimensions']['authored_selector_bindings'],'failed')
        native=raw('AnalyzeQuery');native['detections'][0]['conditions_may_lose_grouping']=True
        self.assertEqual(finite_compare(native,'AnalyzeQuery')['dimensions']['warning_truth'],'failed')

    def test_legacy_rejection_and_typed_wildcard_priority_remain(self):
        for profile in ('v2','numeric_keyword_text_v3'):
            for context in ('flat','expression'):
                with self.subTest(profile=profile,context=context),self.assertRaises(ValueError):decode_condition(group(),profile=profile,context=context)
        wildcard=condition(Operator='matches',Value='^a.b$',DotAll=True,wildcard_value={'tokens':[{'kind':'literal','value':'a'},{'kind':'any'},{'kind':'literal','value':'b'}]})
        self.assertEqual(decode_condition(wildcard,profile=PROFILE,context='expression'),decode_condition(wildcard))
        with self.assertRaises(ValueError):decode_condition(dict(wildcard,Alternatives=['^a.b$','x']),profile=PROFILE,context='expression')
