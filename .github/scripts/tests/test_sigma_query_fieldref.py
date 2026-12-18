"""Prewritten finite fieldref roles against one retained real API capture.

Source records are data only. Mutated JSON controls are not native emissions.
No runtime event evaluation or production admission is claimed.
"""
import copy
from dataclasses import replace
import hashlib
import itertools
import json
from pathlib import Path
import unittest
from test_sigma_query_atoms import condition
from sigma_query_conformance import source_input as src
from sigma_query_conformance.atoms import decode_condition
from sigma_query_conformance.boolean import canonical
from sigma_query_conformance.report import compare_cell

D=Path(__file__).parent/'fixtures'/'fieldref-finite'
PROFILE='fieldref_finite_v6'
HASH=lambda b:hashlib.sha256(b).hexdigest()
FIXTURES=json.loads((D/'fixtures.json').read_text())
NATIVE=[json.loads(line) for line in (D/'native.jsonl').read_bytes().splitlines()]
# Canonical and row identities come from fixture bytes, independently of any cert.
PUBLICATION=(D/'fixture-records.jsonl').read_bytes()
RECORD_LINES={json.loads(line)['case_id']:line for line in PUBLICATION.splitlines(keepends=True)}

def case(f):
    record=copy.deepcopy(f['expected'])
    line=RECORD_LINES[f['case_id']]
    assert json.loads(line)==record
    context=src.SourceRoleContext(HASH(PUBLICATION),HASH(line),'finite-unadmitted',
                                HASH(src._canonical_json(record).encode()))
    view,cert=src.fieldref_public_role(record,publication_sha256=context.publication_sha256,
                                    record_line_sha256=context.source_record_line_sha256)
    return src.SourceCase(record,view,PROFILE,cert,context)

def wrapper(row):
    r=copy.deepcopy(row); f=next(f for f in FIXTURES if f['case_id']==r['case_id']); sem=r['api']=='AnalyzeQuery';raw=r['raw_result']
    r.update(input_sha256=f['expected']['input_sha256'],parser_revision='81f32ad6fa0bb59a0ee6366a1776ae19e07f87bf',errors=raw.get('errors' if sem else 'Errors') or [],expression_incomplete=False,expression_present=True,condition_count=len(raw['conditions' if sem else 'Conditions']),internal_failure=False,consumption='unverified',correctness='unverified',expectation_id=None,evidence_refs=['sigma_rule.go:parseSigmaRules','aggregation.go:parseNear'])
    return r

def run(row,c=None):
    f=next(f for f in FIXTURES if f['case_id']==row['case_id'])
    return compare_cell(c or case(f),wrapper(row),require_production=False)

def leaves(node,sem):
    if node['kind' if sem else 'Kind']=='condition':yield node['condition' if sem else 'Condition']
    else:
        for c in node['children' if sem else 'Children']:yield from leaves(c,sem)

def positive(api='AnalyzeQuery'):
    return copy.deepcopy(next(r for r in NATIVE if r['case_id']=='positive' and r['api']==api))

class FieldrefFiniteTests(unittest.TestCase):
    def test_strict_decoder_and_old_profile_red_boundary(self):
        c=condition(Field='actor.id',Value='target.id',ValueReference='target.id')
        self.assertEqual(decode_condition(c,PROFILE),(('field_equal_field','actor.id','target.id'),))
        for p in ('v2','numeric_keyword_text_v3','explicit_regex_v4','cidr_finite_v5','cidr_v5'):
            with self.assertRaisesRegex(ValueError,'outside-family'):decode_condition(c,p)
        for left,right in [('A.Id','a.Id'),('_A9._b','_R0.c_2'),('same.id','same.id')]:
            c=condition(Field=left,Value=right,ValueReference=right)
            self.assertEqual(decode_condition(c,PROFILE),(('field_equal_field',left,right),))
        c=condition(Field='actor.id',Value='target.id',ValueReference='target.id')
        bad=[{'Value':'wrong.id'},{'Field':''},{'ValueReference':'bad..id'},{'Field':'A-B'},{'Field':'é.id'},{'Operator':'contains'},{'Operator':'matches'},{'Alternatives':['target.id']},{'PipeStage':1},{'DatePart':'hour'},{'SourceField':'x'}]
        bad += [{k:True} for k in ('CaseSensitive','Multiline','DotAll','RequiresExpansion','IsComputed')]
        bad += [{k:v} for k in ('number_text','bool_value','null_test','wildcard_value','binary_value','expansion') for v in (None,'',{})]
        for changes in bad:
            with self.subTest(changes=changes), self.assertRaises(ValueError):decode_condition(dict(c,**changes),PROFILE)
        for k in c:
            changed=dict(c);del changed[k]
            with self.subTest(missing=k),self.assertRaises(ValueError):decode_condition(changed,PROFILE)
        with self.assertRaises(ValueError):decode_condition(dict(c,Unknown=0),PROFILE)

    def test_all_retained_real_api_owners_and_facets(self):
        self.assertEqual(len(NATIVE),24)
        for row in NATIVE:
            with self.subTest(case=row['case_id'],api=row['api']):
                result=run(row);dims=result['dimensions']
                for name in ('typed_root_predicate','exposed_metadata','all_exposed_predicate_projections','warning_truth'):self.assertEqual(dims[name],'proved',result)
                for name in ('source_selection_ownership','authored_selector_bindings'):self.assertEqual(dims[name],'proved' if row['api']=='AnalyzeQuery' else 'not_exposed',result)
                self.assertEqual(dims['source_provenance'],'unproven')
                self.assertEqual(dims['original_input_consumption'],'unproven')
                dispositions=result['actual_facts']['dispositions']
                for p,v in dispositions.items():
                    if p.endswith('/ValueReference') and v=='semantic':break
                else:
                    if row['case_id'] not in ('literal','literal_equal_name'):self.fail('active reference disposition missing')

    def test_independent_context_certificates_and_production_refusal(self):
        f=FIXTURES[0];c=case(f);src.validate_public_role(c,require_production=False)
        with self.assertRaises(ValueError):src.validate_public_role(c)
        for key in ('publication_sha256','source_record_line_sha256','source_record_canonical_sha256'):
            context=replace(c.public_role_context,**{key:'0'*64})
            with self.subTest(key=key),self.assertRaises(ValueError):src.validate_public_role(replace(c,public_role_context=context),require_production=False)
        for part in ('base_record','public_role_view','lowering_certificate'):
            broken=copy.deepcopy(c);getattr(broken,part)['extra']='bad'
            with self.subTest(part=part),self.assertRaises(ValueError):src.validate_public_role(broken,require_production=False)
        broken=copy.deepcopy(c);broken.base_record['resolved_predicate']['reference_field_identity']='other.id'
        view,cert=src.fieldref_public_role(broken.base_record,publication_sha256=c.public_role_context.publication_sha256,record_line_sha256=c.public_role_context.source_record_line_sha256)
        with self.assertRaises(ValueError):src.validate_public_role(replace(broken,public_role_view=view,lowering_certificate=cert),require_production=False)
        for mode in ('verified-additive-source-v4','verified-additive-source-v5','production'):
            with self.assertRaises(ValueError):src.validate_public_role(replace(c,public_role_context=replace(c.public_role_context,mode=mode)),require_production=False)
        for bad in ('A..B',' A','A.*','A\\.B','é.id',''):
            record=copy.deepcopy(c.base_record);record['resolved_predicate']['field_identity']=bad
            with self.assertRaises(ValueError):src.fieldref_public_role(record,publication_sha256='1'*64,record_line_sha256='2'*64)

    def test_reference_mismatch_and_independent_facets_survive_unsupported_flat(self):
        for changes in ({'ValueReference':''},{'ValueReference':'other.id','Value':'other.id'},{'Field':'other.id'},{'Value':'wrong.id'}):
            row=positive();raw=row['raw_result']
            next(leaves(raw['expression'],True)).update(changes)
            self.assertEqual(run(row)['dimensions']['typed_root_predicate'],'failed')
        for facet in ('metadata','selector','owner','warning','unknownwarning'):
            row=positive();raw=row['raw_result']
            if facet=='metadata':raw['title']='wrong'
            if facet=='selector':raw['condition_expression']={'operator':'quantifier','quantifier':'1','pattern':'s'}
            if facet=='owner':raw['detections'][0]['expression']['condition']['ValueReference']='other.id';raw['detections'][0]['expression']['condition']['Value']='other.id'
            if facet=='warning':raw['warnings']=['legacy flat Conditions projection cannot faithfully represent all Boolean grouping; use Expression to preserve detection semantics']
            if facet=='unknownwarning':raw['warnings']=['unknown future warning']
            wanted={'metadata':('exposed_metadata','failed'),'selector':('authored_selector_bindings','failed'),'owner':('source_selection_ownership','failed'),'warning':('warning_truth','failed'),'unknownwarning':('warning_truth','unproven')}[facet]
            r=run(row);self.assertEqual(r['dimensions'][wanted[0]],wanted[1],r)
        for before in (False,True):
            row=positive();raw=row['raw_result'];bad=copy.deepcopy(raw['conditions'][0]);bad['Value']='mismatch'
            inherited=condition(Field='DestinationIp',Operator='cidrmatch',Value='10.0.0.0/8',Alternatives=['10.0.0.0/8','::1/128'])
            raw['conditions']=[inherited,bad] if before else [bad,inherited]
            raw['conditions'][1]['LogicalOp']='AND'
            self.assertEqual(run(row)['dimensions']['typed_root_predicate'],'failed')

    def test_unsupported_owner_keeps_independent_contradiction_facets(self):
        for before in (False,True):
            for change in ('valid_wrong_reference','empty_reference','metadata','selector','owner'):
                row=positive();raw=row['raw_result'];plain=copy.deepcopy(raw['conditions'][0])
                inherited=condition(Field='DestinationIp',Operator='cidrmatch',Value='10.0.0.0/8',Alternatives=['10.0.0.0/8','::1/128'])
                if change=='valid_wrong_reference':plain.update(Value='wrong.id',ValueReference='wrong.id')
                if change=='empty_reference':plain['ValueReference']=''
                raw['conditions']=[inherited,plain] if before else [plain,inherited]
                raw['conditions'][0]['LogicalOp']='';raw['conditions'][1]['LogicalOp']='AND'
                if change=='metadata':raw['title']='wrong'
                if change=='selector':raw['condition_expression']={'operator':'quantifier','quantifier':'1','pattern':'s'}
                if change=='owner':raw['detections'][0]['expression']['condition'].update(Value='wrong.id',ValueReference='wrong.id')
                wanted={'metadata':'exposed_metadata','selector':'authored_selector_bindings','owner':'source_selection_ownership'}.get(change,'all_exposed_predicate_projections')
                result=run(row)
                self.assertEqual(result['dimensions'][wanted],'failed',(change,before,result))

    def test_opaque_abstract_truth_and_literal_distinction(self):
        from sigma_query_conformance.report import _source_graph
        refs=[case(f).root_predicate() for f in FIXTURES if f['case_id'] in ('same_names','literal_equal_name')]
        self.assertNotEqual(canonical(_source_graph(refs[0])),canonical(_source_graph(refs[1])))
        original=next(f for f in FIXTURES if f['case_id']=='original')['expected']['resolved_predicate']
        graph=_source_graph(original)
        def atoms(t):
            if t[0]=='atom':return [t[1]]
            return sum((atoms(c) for c in t[1:]),[])
        a,b,r=atoms(graph)
        def evaluate(t,values):
            if t[0]=='atom':return values[t[1]]
            if t[0]=='not':return not evaluate(t[1],values)
            return (all if t[0]=='and' else any)(evaluate(c,values) for c in t[1:])
        for av,bv,rv in itertools.product((False,True),repeat=3):self.assertEqual(evaluate(graph,{a:av,b:bv,r:rv}),av and bv and not rv)
