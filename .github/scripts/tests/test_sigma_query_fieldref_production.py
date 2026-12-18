"""Prewritten synthetic V6 authority/partition/REALCLI controls; never actual source admission."""
import copy
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from test_sigma_query_cidr_production import fixture as prior_fixture, newpins as prior_pins, cli_fixture as prior_cli, run_cli
from test_sigma_query_source_input import encoded,digest
from test_sigma_query_fieldref import FIXTURES,case as finite_case,positive,run as finite_compare
from sigma_query_conformance import source_input as source
from sigma_query_conformance.atoms import decode_condition
from test_sigma_query_atoms import condition

FIELDS={'fieldref_delta':'fieldref-source-delta','fieldref_accounting':'fieldref-source-accounting','fieldref_complete':'fieldref-source-complete','fieldref_proof':'fieldref-source-proof','fieldref_freeze':'fieldref-author-freeze','fieldref_review':'fieldref-source-review','fieldref_authorization':'fieldref-generation-authorization','fieldref_reuse':'fieldref-prior-reuse-authorization'}


def fixture(count=2):
    parts=prior_fixture();data,pins,v4,v4pins,v5=parts;vp=prior_pins(v5)
    masters=[json.loads(l) for l in data['base_population_bytes'].splitlines()]
    h='6'*64
    freeze=dict(schema='sigma-independent-source-production-writer-freeze-v6',status='R3-paired-policy-frozen-for-independent-review',implementation_sha256={'bootstrap.py':h,'runtime6/production.py':'7'*64},data_sha256={'control.json':h},root_implementation_authorization_sha256=h,root_design_sha256=h,independent_design_review_sha256=h,mandatory_reuse_clarification_sha256=h,mechanical_origin_freeze_sha256=h,prior_execution_scope='R2 only; no R3 actual prior-gate execution',actual_generate_acquisition_qualification_prior_gate_calls=0,actual_publication_authorized=False,root_acceptance='separate-future-independent-root-proof-required',policy_rule_count=24,policy_owner_count=5)
    fb=encoded(freeze)
    reuse=dict(R3_actual_prior_gate_calls=0,accepted=True,actual_policy_function_source_sha256='8'*64,new_production_full_module_sha256='7'*64,no_automatic_prior_gate_rerun=True,no_new_classifier_claim_from_old_gate=True,old_R2_prior_proof_sha256='9'*64,old_production_full_module_sha256='a'*64,old_proof_reauthenticated_by_this_review=False,production_namespace_changed=True,reuse_map_sha256='b'*64,root_must_bind_function_fullmodule_and_review_pins=True,scope='dependency compatibility only; independent root reuse authorization required',unchanged_policy_constants_data_admission_accounting_lineage_prior_validation_readers_input_bindings=True,whole_production_module_equal=False)
    review=dict(schema='source-r3-implementation-review-v1',actual_calls=0,actual_publication_authorized=False,actual_source_acceptance='not-established',authentication_result_sha256=h,blocking_findings=[],bounded_evidence_reuse=reuse,candidate_freeze_sha256=digest(fb),decision='approve_frozen_source_production_writer_in_controlled_fresh_process_scope',finite_records_byte_exact=12,initial_bootstrap_sha256=h,owned_methods_passed=34,policy_evidence_freeze_sha256=h,replay_result_sha256=h,report_sha256=h)
    rb=encoded(review)
    ra=dict(schema='root-source-r3-prior-evidence-reuse-authorization-v1',decision='authorize_unchanged_closed_prior_evidence_reuse_only',limitation='synthetic bounded unchanged dependency reuse, not admission',new_actual_policy_fragment_sha256='8'*64,new_candidate_prior_gate_calls=0,new_production_module_sha256='7'*64,new_writer_freeze_sha256=digest(fb),new_writer_review_sha256=digest(rb),old_actual_policy_fragment_sha256='8'*64,old_prior_proof_sha256='9'*64,old_production_module_sha256='a'*64,root_intake_sha256=h,source_reuse_map_sha256='b'*64,unchanged_prior_shape_dependency_verification='verified_exact_reachable_sources_and_policy_data',whole_production_module_unchanged=False)
    rab=encoded(ra)
    auth=dict(schema='sigma-independent-source-v6-root-generation-authorization-v1',decision='authorize_one_source_only_production_publication',allowed_production_attempts=1,approved_author_freeze_sha256=digest(fb),attempt_marker='root-production-attempt.json',initial_bootstrap_sha256=h,native_calls_authorized=0,new_candidate_prior_gate_calls=0,old_failed_root='synthetic prior consumed failures',output='population-1',population_promise=None,root_acceptance='separate_independent_root_proof_required',scope='production-control-unadmitted synthetic authority',source_checkout='synthetic-source-label',source_head='source-head',source_tree='source-tree',independent_review_sha256=digest(rb),independent_review_freeze_path='synthetic/review-freeze.json',independent_review_path='synthetic/review.json',root_readonly_prior_proof_sha256='9'*64,root_prior_evidence_reuse_authorization_sha256=digest(rab))
    for key in ['independent_review_freeze_sha256','root_expectations_sha256','root_readonly_prior_authorization_sha256','root_tooling_intake_sha256','root_tooling_review_freeze_sha256','root_tooling_review_sha256','root_verifier_sha256','root_wrapper_sha256','root_writer_review_intake_sha256']:auth[key]=h
    auth.update(root_tooling_review_freeze_path='synthetic/tooling-freeze.json',root_tooling_review_path='synthetic/tooling.json')
    ab=encoded(auth)
    oldmarker=json.loads(v5['cidr_complete_bytes'])
    allauth=dict(oldmarker['reused_artifacts']['reused-v3']['authorities'])
    for key,sha in [('v4_review',h),('v5_authorization',vp['cidr_authorization_sha256']),('v5_completion',vp['cidr_complete_sha256']),('v5_proof',vp['cidr_proof_sha256']),('v5_publication_freeze',h),('v5_review',vp['cidr_review_sha256']),('v5_review_freeze',h)]:allauth[key]=dict(path='synthetic/'+key,sha256=sha)
    origins=copy.deepcopy(oldmarker['reused_artifacts'])
    for value in origins.values():value['subsequent_source_authorities']=copy.deepcopy(allauth)
    origins['reused-source-v5']=dict(approved_v5_writer_freeze_sha256=vp['cidr_freeze_sha256'],initial_bootstrap_sha256='4'*64,artifact=dict(path='synthetic/v5.jsonl',sha256=vp['cidr_delta_sha256']),authorities=allauth)
    authority=dict(prior_source_authority=origins,reference_head=pins['reference_head'],root_authorization_sha256=digest(ab),source_checkout=dict(path='/synthetic-absolute-source',head='source-head',tree='source-tree'),source_content_head='content-head',source_content_tree='content-tree')
    rows=[]
    for i,master in enumerate(masters[3020:3020+count]):
        record=copy.deepcopy(next(f['expected'] for f in FIXTURES if f['case_id']==('original' if i==0 else 'positive')))
        record.update(schema='sigma-independent-source-record-v6',profile=dict(id='sigma-plain-fieldref-source-v6',role='independent-source-only',version=6),case_id=master['case_id'],input_sha256=master['input_sha256'],source_document=dict(stream_bytes='finite'))
        cert=dict(approved_author_freeze_sha256=digest(fb),immutable_v5_author_freeze_sha256=vp['cidr_freeze_sha256'],immutable_v5_initial_bootstrap_sha256='4'*64,initial_bootstrap_sha256=h,mode='verified-additive-source-v6',record_canonical_sha256=digest(encoded(record).rstrip(b'\n')),runtime_event_execution='unproven',source_authority=authority)
        rows.append(dict(schema='sigma-independent-source-delta-row-v6',version=6,role='independent-source-only',case_id=master['case_id'],input_sha256=master['input_sha256'],api_cells=master['api_cells'],admission_certificate=cert,source_record=record))
    delta=b''.join(map(encoded,rows)); newlines=delta.splitlines(keepends=True)
    oldlines={'reused-v3':data['expected_bytes'].splitlines(keepends=True),'reused-source-v4':v4['delta_bytes'].splitlines(keepends=True),'reused-source-v5':v5['cidr_delta_bytes'].splitlines(keepends=True)}
    accounting=[]
    for i,m in enumerate(masters):
        row=dict(m,schema='sigma-additive-source-accounting-v6')
        if i<3020:
            status,start=('reused-v3',0) if i<2923 else ('reused-source-v4',2923) if i<3004 else ('reused-source-v5',3004)
            row.update(status=status,reused_record_line_sha256=digest(oldlines[status][i-start]))
        elif i<3020+count:row.update(status='emitted-source-v6',source_v6_record_line_sha256=digest(newlines[i-3020]))
        else:row.update(status='unproven-unselected',exclusion_reason='prior synthetic exclusion; v6 still outside policy')
        accounting.append(row)
    counts={'reused-v3':2923,'reused-source-v4':81,'reused-source-v5':16,'emitted-source-v6':count,'unproven-unselected':90-count}
    complete=dict(schema='sigma-additive-source-complete-v6',status='additive_source_complete',approved_author_freeze_sha256=digest(fb),authoritative_production=True,counts=counts,initial_bootstrap_sha256=h,master_cells=6220,master_streams=3110,native_calls=0,producer_state='committed_unaccepted',reused_artifacts=authority,role='independent-source-only',root_acceptance='not-established',runtime_event_execution='unproven')
    proof=dict(schema='sigma-fieldref-source-root-publication-proof-v1',verdict='verified_published_source_only_delta',root_acceptance='root_accepted',approved_freeze_sha256=digest(fb),initial_bootstrap_sha256=h,independent_review_sha256=digest(rb),root_authorization_sha256=digest(ab),root_expectations_sha256=h,root_verifier_sha256=h,root_readonly_prior_proof_sha256='9'*64,root_prior_evidence_reuse_authorization_sha256=digest(rab),readonly_prior_gate_execution='original R2 only; explicit unchanged-dependency reuse, zero R3 readonly gate calls',master_streams=3110,master_cells=6220,counts=counts,retained_prior_rows_byte_authority_verified=3020,new_source_occurrences_verified_against_input=sum(len(r['source_record']['source_occurrences']) for r in rows),new_fieldref_occurrences_verified_against_input=count,original_roles_and_eight_abstract_truth_assignments='verified',prior_artifact_authorities_verified=15,all_three_origins_full_authority_lineage='verified',production_generation_attempts=1,native_calls=0,native_conformance='unproven',backend_execution='unproven',whole_population_query_conformance=False,first_scope_complete=False)
    new=dict(fieldref_delta_bytes=delta,fieldref_accounting_bytes=b''.join(map(encoded,accounting)),fieldref_complete_bytes=encoded(complete),fieldref_proof_bytes=encoded(proof),fieldref_freeze_bytes=fb,fieldref_review_bytes=rb,fieldref_authorization_bytes=ab,fieldref_reuse_bytes=rab)
    return parts,refresh(new)


def refresh(new):
    n=dict(new);marker=json.loads(n['fieldref_complete_bytes']);proof=json.loads(n['fieldref_proof_bytes'])
    outputs={'source-v6-delta.jsonl':digest(n['fieldref_delta_bytes']),'accounting.jsonl':digest(n['fieldref_accounting_bytes'])}
    marker['output_sha256']=outputs;n['fieldref_complete_bytes']=encoded(marker)
    proof['output_sha256']={**outputs,'complete.json':digest(n['fieldref_complete_bytes'])};n['fieldref_proof_bytes']=encoded(proof);return n


def newpins(n):
    authority=json.loads(n['fieldref_complete_bytes'])['reused_artifacts']
    return {**{k.removesuffix('_bytes')+'_sha256':digest(v) for k,v in n.items()},'source_authorization_checkout':'synthetic-source-label','source_checkout_path':'/synthetic-absolute-source','source_content_head':'content-head','source_content_tree':'content-tree','prior_proof_sha256':'9'*64,'prior_lineage_sha256':digest(encoded(authority.get('prior_source_authority',{})).rstrip(b'\n'))}


def load(parts,n):
    data,pins,v4,v4pins,v5=parts
    return source.load_frozen_v6(**data,pins=pins,**v4,additive_pins=v4pins,**v5,cidr_pins=prior_pins(v5),**n,fieldref_pins=newpins(n))


def cli(base,parts,n):
    args=prior_cli(base,parts);p=base/'comparison-policy';policy=json.loads(p.read_bytes())
    policy.update(schema='sigma-fixed-additive-v6-comparison-v1',profile=dict(id='fieldref_additive',version=6),fieldref_source_pins=newpins(n))
    p.write_bytes(encoded(policy))
    for name,flag in FIELDS.items():
        path=base/flag;path.write_bytes(n[name+'_bytes']);args+=['--'+flag,str(path)]
    return args


class FieldrefProductionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.parts,cls.new=fixture()
    def test_existing_finite_valid_is_not_production_red(self):
        c=finite_case(FIXTURES[0]);source.validate_public_role(c,require_production=False)
        self.assertEqual(finite_compare(positive())['dimensions']['typed_root_predicate'],'proved')
        # Meaningful preimplementation RED: valid finite authority cannot be the desired production role.
        self.assertNotEqual(c.profile_id,'fieldref_v6')
        with self.assertRaises(ValueError):source.validate_public_role(c)
    def test_complete_zero_new_and_prior_exact(self):
        for count in (0,2):
            parts,n=fixture(count);pop,cases,identity=load(parts,n)
            data,pins,v4,v4pins,v5=parts
            old=source.load_frozen_v5(**data,pins=pins,**v4,additive_pins=v4pins,**v5,cidr_pins=prior_pins(v5))[1]
            self.assertEqual(cases[:3020],old);self.assertEqual(len(pop),3110);self.assertEqual(len(cases),3020+count)
            for c in cases[3020:]:
                self.assertEqual(c.profile_id,'fieldref_v6')
                self.assertEqual(c.public_role_context.mode,'verified-additive-source-v6')
                source.validate_public_role(c)
                source.validate_public_role(c,require_production=False)
                for production in (True,False):
                    for mode in ('finite-unadmitted','production-control-unadmitted'):
                        with self.assertRaises(ValueError):source.validate_public_role(replace(c,public_role_context=replace(c.public_role_context,mode=mode)),require_production=production)
            self.assertEqual(identity['profile'],{'id':'fieldref_additive','version':'6'})
    def test_authority_mutations_and_pins(self):
        for key in self.new:
            n=dict(self.new);n[key]+=b' '
            with self.subTest(key=key),self.assertRaises(ValueError):
                source.load_frozen_v6(**self.parts[0],pins=self.parts[1],**self.parts[2],additive_pins=self.parts[3],**self.parts[4],cidr_pins=prior_pins(self.parts[4]),**n,fieldref_pins=newpins(self.new))
        changes={'fieldref_complete_bytes':{'producer_state':'root_accepted','root_acceptance':'root_accepted','native_calls':1,'authoritative_production':False,'reused_artifacts':{},'extra':True},'fieldref_proof_bytes':{'root_acceptance':'committed_unaccepted','verdict':'uncertain','independent_review_sha256':'f'*64,'root_readonly_prior_proof_sha256':'f'*64,'native_conformance':'proved','production_generation_attempts':2,'prior_artifact_authorities_verified':14,'first_scope_complete':True},'fieldref_review_bytes':{'decision':'finite-approved','blocking_findings':['F1'],'actual_calls':1,'extra':True},'fieldref_authorization_bytes':{'source_checkout':'/synthetic-absolute-source','allowed_production_attempts':2,'new_candidate_prior_gate_calls':1},'fieldref_reuse_bytes':{'new_candidate_prior_gate_calls':1,'whole_production_module_unchanged':True,'old_prior_proof_sha256':'f'*64},'fieldref_freeze_bytes':{'status':'finite-unadmitted','actual_publication_authorized':True,'prior_execution_scope':'R3 executed'}}
        for key,fields in changes.items():
            for field,value in fields.items():
                n=dict(self.new);obj=json.loads(n[key]);obj[field]=value;n[key]=encoded(obj)
                with self.subTest(key=key,field=field),self.assertRaises(ValueError):load(self.parts,refresh(n))
    def test_fixed_actual_policy_rejects_all_synthetic_authority_substitutions(self):
        policy=json.loads((Path(__file__).resolve().parents[3]/'testdata/query_conformance/source-profile-v6.json').read_bytes())
        data,pins,v4,v4pins,v5=self.parts
        for key in self.new:
            with self.subTest(key=key),self.assertRaises(ValueError):
                source.load_frozen_v6(**data,pins=pins,**v4,additive_pins=v4pins,**v5,cidr_pins=prior_pins(v5),**self.new,fieldref_pins=policy['fieldref_source_pins'])

    def test_row_partition_lineage_and_channels(self):
        for field,value in [('mode','finite-unadmitted'),('source_authority',{}),('record_canonical_sha256','f'*64),('extra',True)]:
            n=dict(self.new);rows=[json.loads(l) for l in n['fieldref_delta_bytes'].splitlines()];rows[0]['admission_certificate'][field]=value;n['fieldref_delta_bytes']=b''.join(map(encoded,rows))
            with self.subTest(field=field),self.assertRaises(ValueError):load(self.parts,refresh(n))
        for mode in ('reorder','omit','duplicate','overlap','empty-reason','changed-input','changed-line'):
            n=dict(self.new);rows=[json.loads(l) for l in n['fieldref_accounting_bytes'].splitlines()]
            if mode=='reorder':rows[0],rows[1]=rows[1],rows[0]
            if mode=='omit':rows.pop()
            if mode=='duplicate':rows[-1]=rows[-2]
            if mode=='overlap':rows[3020]['case_id']=rows[0]['case_id']
            if mode=='empty-reason':rows[-1]['exclusion_reason']=''
            if mode=='changed-input':rows[0]['input_sha256']='f'*64
            if mode=='changed-line':rows[0]['reused_record_line_sha256']='f'*64
            n['fieldref_accounting_bytes']=b''.join(map(encoded,rows))
            with self.subTest(mode=mode),self.assertRaises(ValueError):load(self.parts,refresh(n))
        row=condition(Field='TargetFilename',Value='Image',ValueReference='Image')
        self.assertEqual(decode_condition(row,'fieldref_v6'),(('field_equal_field','TargetFilename','Image'),))
        for field,value in [('Value','wrong'),('CaseSensitive',True),('Alternatives',['Image']),('number_text','')]:
            with self.assertRaises(ValueError):decode_condition(dict(row,**{field:value}),'fieldref_v6')
    def test_real_cli_and_no_partial_output(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp).resolve();args=cli(base,self.parts,self.new)
            from test_sigma_query_fieldref import NATIVE,wrapper
            row=wrapper(next(r for r in NATIVE if r['case_id']=='original' and r['api']=='AnalyzeQuery'))
            record=json.loads(self.new['fieldref_delta_bytes'].splitlines()[0])
            row.update(case_id=record['case_id'],input_sha256=record['input_sha256'],parser_revision='original-capture-head')
            (base/'capture').mkdir();(base/'capture/native-results.jsonl').write_bytes(encoded(row))
            r=run_cli(args)
            self.assertEqual(r.returncode,0,r.stderr);summary=json.loads((base/'out/summary.json').read_bytes())
            self.assertEqual(summary['selected_api_cells'],6044);self.assertEqual(summary['remaining_unproven'],176)
            self.assertEqual(summary['source_profile']['profile'],{'id':'fieldref_additive','version':'6'})
            cells=[json.loads(line) for line in (base/'out/cells.jsonl').read_bytes().splitlines()]
            cell=next(c for c in cells if c['case_id']==row['case_id'] and c['api']=='AnalyzeQuery')
            self.assertEqual(cell['dimensions']['typed_root_predicate'],'proved',cell)
            self.assertEqual(cell['dimensions']['source_selection_ownership'],'proved',cell)
            self.assertEqual(cell['dimensions']['warning_truth'],'proved',cell)
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp).resolve();args=cli(base,self.parts,self.new)
            for flag in FIELDS.values():
                i=args.index('--'+flag);partial=args[:i]+args[i+2:]
                self.assertNotEqual(run_cli(partial).returncode,0);self.assertFalse((base/'out').exists())
            n=dict(self.new);p=json.loads(n['fieldref_proof_bytes']);p['root_acceptance']='committed_unaccepted';n['fieldref_proof_bytes']=encoded(p)
            (base/'fieldref-source-proof').write_bytes(n['fieldref_proof_bytes'])
            policy=json.loads((base/'comparison-policy').read_bytes());policy['fieldref_source_pins']=newpins(n);(base/'comparison-policy').write_bytes(encoded(policy))
            self.assertNotEqual(run_cli(args).returncode,0);self.assertFalse((base/'out').exists())
