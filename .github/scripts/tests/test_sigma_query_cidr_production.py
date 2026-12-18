"""Prewritten production-path controls; synthetic authority is not publication proof.

Breaks: missing lineage/admission, finite promotion, changed raw lines, partial
accounting, CLI fallback, unknown profiles, and altered prior certificates.
No external source runtime, workspace publication, network or optional skip.
"""
import copy
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from test_sigma_query_regex import additive_fixture, addpins
from test_sigma_query_source_input import encoded, digest, comparison_policy
from test_sigma_query_cidr import source_record, member, source_case, RANGES
from sigma_query_conformance import source_input as source
from sigma_query_conformance.atoms import decode_condition

PROFILE = 'cidr_v5'
SOURCE_AUTHORIZATION_CHECKOUT = 'synthetic-checkout'
SCRIPTS = Path(__file__).resolve().parents[1]
COUNTS = {'reused-v3':2923, 'reused-source-v4':81, 'emitted-source-v5':16, 'unproven-unselected':90}


def fixture():
    data, pins, v4 = additive_fixture()
    v4pins = addpins(v4)
    masters = [json.loads(x) for x in data['base_population_bytes'].splitlines()]
    prior_auth = {'schema':'root-source-generation-authority-v1', 'authorized_at_utc':'finite',
        'approved_author_freeze_sha256':'d'*64,'independent_review_sha256':'1'*64,
        'verified_frozen_implementation_files':11,'verified_frozen_evidence_files':63,
        'scope':'synthetic source-only','historical_audit_freeze_sha256':'2'*64,
        'working_directory':'/synthetic','command':['synthetic'],'output':'/synthetic/population-1',
        'legacy_artifacts_must_remain_exact':True,'native_access_authorized':False}
    freeze = {'schema':'sigma-independent-source-author-writer-freeze-v5','status':'source-author-writer-frozen-for-review',
        'repair_revision':'r1-F1-F2','frozen_utc':'finite',
        **{k:'3'*64 for k in ('root_design_sha256','root_implementation_authorization_sha256','root_repair_decision_sha256',
           'root_repair_authorization_sha256','rejected_review_sha256','rejected_author_freeze_sha256')},
        'implementation_sha256':{'bootstrap.py':'4'*64,'runtime5/author.py':'5'*64},
        'evidence_sha256':{},'immutable_imported_v4_author_freeze_sha256':'d'*64,
        'immutable_imported_runtime_sha256':{'runtime/author.py':'6'*64},'verification':{},
        'full_generation_authorized':False,'review_required_before_root_generation_authorization':True}
    freeze_bytes=encoded(freeze);freeze_sha=digest(freeze_bytes)
    review={'decision':'approve_frozen_F1_F2_repair_in_controlled_fresh_process_scope',
        'candidate_freeze_sha256':freeze_sha,'initial_bootstrap_sha256':'4'*64,
        'root_repair_decision_sha256':'3'*64,'root_repair_authorization_sha256':'3'*64,
        'closed_findings':['F1','F2'],'blocking_findings':[],'nonblocking_notes':[],
        'focused_checks':'passed','production_generation_runs':0,'native_reads_or_calls':0,
        'candidate_or_immutable_file_edits':False,'publication_authorized_by_this_review':False,'report_sha256':'7'*64}
    review_bytes=encoded(review)
    auth={'schema':'sigma-independent-source-v5-root-generation-authorization-v1',
        'decision':'authorize_one_source_only_production_publication','approved_author_freeze_sha256':freeze_sha,
        'initial_bootstrap_sha256':'4'*64,'independent_review_sha256':digest(review_bytes),
        'independent_review_freeze_sha256':'8'*64,'root_intake_sha256':'9'*64,'expectations_sha256':'a'*64,
        'root_wrapper_sha256':'b'*64,'source_checkout':SOURCE_AUTHORIZATION_CHECKOUT,'source_head':'source-head',
        'source_tree':'source-tree','output':'population-1','allowed_production_attempts':1,
        'native_calls_authorized':0,'population_promise':None,'finite_lineage_note':'synthetic finite is unadmitted',
        'scope':'eight exact opaque CIDR strings; no native execution'}
    auth_bytes=encoded(auth)
    added=[]
    for index,master in enumerate(masters[3004:3020]):
        record=source_record(texts=RANGES[:8 if index<4 else 7]);
        record['source_occurrences'].extend({'occurrence_id':f'ordinary-{i}','authored_modifier_chain':[]} for i in range(8 if index<10 else 7))
        record.update(case_id=master['case_id'],input_sha256=master['input_sha256'],
            schema='sigma-independent-source-record-v5',
            profile={'id':'sigma-finite-cidr-source-v5','role':'independent-source-only','version':5},
            source_document={'stream_bytes':'finite'})
        cert={'approved_author_freeze_sha256':freeze_sha,'immutable_runtime_hashes':{'author.py':'6'*64},
            'immutable_v4_freeze_sha256':'d'*64,'mode':'verified-additive-source-v5',
            'record_canonical_sha256':digest(encoded(record).rstrip(b'\n')),'reference_head':'reference',
            'runtime_hashes':freeze['implementation_sha256'],
            'source_checkout':{'path':'/synthetic-checkout','head':'source-head','tree':'source-tree'},
            'source_content_head':'content-head','source_content_tree':'content-tree'}
        added.append({'schema':'sigma-independent-source-delta-row-v5','version':5,'role':'independent-source-only',
            'case_id':master['case_id'],'input_sha256':master['input_sha256'],'api_cells':master['api_cells'],
            'admission_certificate':cert,'source_record':record})
    delta=b''.join(map(encoded,added)); newlines=delta.splitlines(keepends=True)
    oldv3=data['expected_bytes'].splitlines(keepends=True);oldv4=v4['delta_bytes'].splitlines(keepends=True)
    accounting=[]
    for i,master in enumerate(masters):
        row={'schema':'sigma-additive-source-accounting-v5',**master}
        if i<2923:row.update(status='reused-v3',reused_record_line_sha256=digest(oldv3[i]))
        elif i<3004:row.update(status='reused-source-v4',reused_record_line_sha256=digest(oldv4[i-2923]))
        elif i<3020:row.update(status='emitted-source-v5',source_v5_record_line_sha256=digest(newlines[i-3004]))
        else:row.update(status='unproven-unselected',exclusion_reason='independent synthetic exclusion')
        accounting.append(row)
    authorities={'v3_completion':{'path':'v3/complete.json','sha256':pins['complete_sha256']},
        'v4_authorization':{'path':'v4/authorization.json','sha256':digest(encoded(prior_auth))},
        'v4_completion':{'path':'v4/complete.json','sha256':v4pins['complete_sha256']},
        'v4_proof':{'path':'v4/proof.json','sha256':v4pins['source_proof_sha256']}}
    origins={status:{'approved_v4_writer_freeze_sha256':'d'*64,
        'artifact':{'path':status+'/source.jsonl','sha256':sha},'authorities':copy.deepcopy(authorities)}
        for status,sha in [('reused-v3',pins['expected_sha256']),('reused-source-v4',v4pins['delta_sha256'])]}
    marker={'schema':'sigma-additive-source-complete-v5','status':'additive_source_complete',
        'authoritative_production':True,'role':'independent-source-only','approved_author_freeze_sha256':freeze_sha,
        'immutable_v4_freeze_sha256':'d'*64,'counts':COUNTS,'master_streams':3110,'master_cells':6220,
        'native_calls':0,'runtime_event_execution':'unproven','reused_artifacts':origins}
    proof={'schema':'sigma-cidr-source-root-publication-proof-v1','verdict':'verified_published_source_only_delta',
        'approved_freeze_sha256':freeze_sha,'initial_bootstrap_sha256':'4'*64,'independent_review_sha256':digest(review_bytes),
        'root_authorization_sha256':digest(auth_bytes),'master_streams':3110,'master_cells':6220,'counts':COUNTS,
        'retained_prior_rows_byte_authority_verified':3004,'new_source_occurrences_verified_against_input':238,
        'new_cidr_occurrences_verified_against_input':116,'original_nineteen_atoms_and_whole_not_or':'verified',
        'prior_authority_files_verified':7,'both_reuse_origins_full_completion_proof_authorization_lineage':'verified',
        'production_generation_attempts':1,'native_calls':0,'native_conformance':'unproven','backend_execution':'unproven',
        'whole_population_query_conformance':False,'first_scope_complete':False}
    new={'cidr_delta_bytes':delta,'cidr_accounting_bytes':b''.join(map(encoded,accounting)),
        'cidr_complete_bytes':encoded(marker),'cidr_proof_bytes':encoded(proof),
        'cidr_freeze_bytes':freeze_bytes,'cidr_review_bytes':review_bytes,'cidr_authorization_bytes':auth_bytes,
        'prior_authorization_bytes':encoded(prior_auth)}
    return data,pins,v4,v4pins,refresh(new)


def refresh(new):
    new=dict(new);marker=json.loads(new['cidr_complete_bytes']);proof=json.loads(new['cidr_proof_bytes'])
    outputs={'source-v5-delta.jsonl':digest(new['cidr_delta_bytes']),'accounting.jsonl':digest(new['cidr_accounting_bytes'])}
    marker['output_sha256']=outputs;new['cidr_complete_bytes']=encoded(marker)
    proof['output_sha256']={**outputs,'complete.json':digest(new['cidr_complete_bytes'])};new['cidr_proof_bytes']=encoded(proof)
    return new


def newpins(new):
    return {**{key.removesuffix('_bytes')+'_sha256':digest(value) for key,value in new.items()},
            'source_content_head':'content-head','source_content_tree':'content-tree','source_checkout_path':'/synthetic-checkout',
            'source_authorization_checkout':SOURCE_AUTHORIZATION_CHECKOUT}


def load(parts, new=None):
    data,pins,v4,v4pins,initial=parts;new=initial if new is None else new
    return source.load_frozen_v5(**data,pins=pins,**v4,additive_pins=v4pins,**new,cidr_pins=newpins(new))


def cli_fixture(base, parts):
    data,pins,v4,v4pins,new=parts
    repo=base/'repo';(repo/'.github').mkdir(parents=True)
    masters=[json.loads(line) for line in data['base_population_bytes'].splitlines()]
    manifest=encoded({'cases':masters});(repo/'.github/real-query-corpus.json').write_bytes(manifest)
    proof=b'independent synthetic provenance proof'
    acq=encoded({'manifest_sha256':digest(manifest),'provenance_proof_sha256':digest(proof),
        'source_expectation_v2_sha256':pins['base_expected_sha256'],'population_v2_sha256':pins['base_population_sha256']})
    policy=comparison_policy(data,pins,acq)
    policy.update(schema='sigma-fixed-additive-v5-comparison-v1',profile={'id':'cidr_additive','version':5},
                  additive_source_pins=v4pins,cidr_source_pins=newpins(new))
    artifacts={'policy':acq,'comparison-policy':encoded(policy),'provenance-proof':proof,
        'expectations':data['expected_bytes'],'population':data['population_bytes'],
        'source-complete':data['complete_bytes'],'base-expectations':data['base_expected_bytes'],
        'base-population':data['base_population_bytes'],'source-delta':v4['delta_bytes'],
        'source-accounting':v4['accounting_bytes'],'additive-source-complete':v4['additive_complete_bytes'],
        'additive-source-proof':v4['source_proof_bytes']}
    for flag,key in [('cidr-source-delta','cidr_delta_bytes'),('cidr-source-accounting','cidr_accounting_bytes'),
        ('cidr-source-complete','cidr_complete_bytes'),('cidr-source-proof','cidr_proof_bytes'),
        ('cidr-author-freeze','cidr_freeze_bytes'),('cidr-source-review','cidr_review_bytes'),
        ('cidr-generation-authorization','cidr_authorization_bytes'),('prior-source-authorization','prior_authorization_bytes')]:
        artifacts[flag]=new[key]
    args=['--repo',str(repo),'--capture',str(base/'capture/capture.json'),'--native-results',str(base/'capture/native-results.jsonl'),
        '--capture-sha256','0'*64,'--expected-head','original-capture-head','--expected-tree','original-capture-tree',
        '--expected-common',str(base/'common'),'--output-dir',str(base/'out')]
    for name,value in artifacts.items():
        path=base/name;path.write_bytes(value);args+=['--'+name,str(path)]
    (base/'args.json').write_text(json.dumps(args,indent=2)+'\n')
    return args


def run_cli(args):
    env={k:v for k,v in os.environ.items() if not k.startswith(('SIGMA','PYSIGMA'))}
    env.update(PYTHONPATH=str(SCRIPTS),PYTHONDONTWRITEBYTECODE='1')
    return subprocess.run([sys.executable,'-m','sigma_query_conformance.report',*args],env=env,capture_output=True,text=True)


class ProductionReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.parts=fixture()

    def test_complete_composition_and_prior_roles_exact(self):
        population,cases,identity=load(self.parts)
        data,pins,v4,v4pins,new=self.parts
        _,old,_=source.load_frozen_v4(**data,pins=pins,**v4,additive_pins=v4pins)
        self.assertEqual(len(population),3110);self.assertEqual(len(cases),3020)
        self.assertEqual(cases[:3004],old)
        self.assertEqual(identity['profile'],{'id':'cidr_additive','version':'5'})
        case=cases[3004];self.assertEqual(case.profile_id,PROFILE)
        self.assertEqual(case.public_role_context.mode,'verified-additive-source-v5')
        self.assertEqual(case.public_role_context.publication_sha256,digest(new['cidr_delta_bytes']))
        self.assertEqual(case.public_role_context.source_record_line_sha256,digest(new['cidr_delta_bytes'].splitlines(keepends=True)[0]))
        source.validate_public_role(case)
        self.assertEqual(decode_condition(member(),profile=PROFILE),(('cidr_match','DestinationIp','127.0.0.0/8'),))
        finite=source_case()
        for context in (finite.public_role_context,replace(case.public_role_context,mode='finite-unadmitted')):
            for production in (True,False):
                with self.assertRaises(ValueError):source.validate_public_role(replace(case,public_role_context=context),require_production=production)
        for profile in ('unknown','cidr_future_v6'):
            with self.assertRaises(ValueError):source.validate_public_role(replace(case,profile_id=profile))
        for key in ('publication_sha256','source_record_line_sha256'):
            changed=copy.deepcopy(case);changed.lowering_certificate[key]='f'*64
            with self.assertRaises(ValueError):source.validate_public_role(changed)

    def test_each_artifact_pin_required(self):
        data,pins,v4,v4pins,new=self.parts
        for key in new:
            changed=dict(new);changed[key]+=b' '
            with self.subTest(key=key),self.assertRaises(ValueError):
                source.load_frozen_v5(**data,pins=pins,**v4,additive_pins=v4pins,**changed,cidr_pins=newpins(new))

    def test_repin_does_not_rescue_finite_missing_or_inconsistent_authority(self):
        new=self.parts[-1]
        mutations=[('cidr_complete_bytes','authoritative_production',False),('cidr_complete_bytes','counts',dict(COUNTS,**{'emitted-source-v5':17})),
            ('cidr_complete_bytes','reused_artifacts',{}),('cidr_complete_bytes','native_calls',1),
            ('cidr_proof_bytes','independent_review_sha256','f'*64),('cidr_proof_bytes','native_conformance','proved'),
            ('cidr_proof_bytes','production_generation_attempts',2),('cidr_proof_bytes','first_scope_complete',True),
            ('cidr_review_bytes','decision','finite-approved'),('cidr_review_bytes','blocking_findings',['F1']),
            ('cidr_authorization_bytes','allowed_production_attempts',2),('cidr_authorization_bytes','native_calls_authorized',1),
            ('prior_authorization_bytes','native_access_authorized',True),('cidr_freeze_bytes','immutable_imported_v4_author_freeze_sha256','f'*64)]
        for key,field,value in mutations:
            changed=dict(new);obj=json.loads(changed[key]);obj[field]=value;changed[key]=encoded(obj);changed=refresh(changed)
            with self.subTest(key=key,field=field),self.assertRaises(ValueError):load(self.parts,changed)
        for origin in ('reused-v3','reused-source-v4'):
            for authority in ('v3_completion','v4_authorization','v4_completion','v4_proof'):
                changed=dict(new);marker=json.loads(changed['cidr_complete_bytes'])
                marker['reused_artifacts'][origin]['authorities'][authority]['sha256']='f'*64
                changed['cidr_complete_bytes']=encoded(marker)
                with self.subTest(origin=origin,authority=authority),self.assertRaises(ValueError):load(self.parts,refresh(changed))

    def test_row_admission_and_raw_accounting_fail_closed(self):
        new=self.parts[-1]
        for field,value in [('mode','finite-unadmitted'),('runtime_hashes',{}),('source_content_head','wrong'),
                            ('immutable_runtime_hashes',{}),('record_canonical_sha256','f'*64),('extra',True)]:
            changed=dict(new);rows=[json.loads(x) for x in changed['cidr_delta_bytes'].splitlines()]
            rows[0]['admission_certificate'][field]=value;changed['cidr_delta_bytes']=b''.join(map(encoded,rows))
            with self.subTest(cert=field),self.assertRaises(ValueError):load(self.parts,refresh(changed))
        for field,value in [('case_id','foreign'),('status','emitted-source-v5'),('reused_record_line_sha256','f'*64),('api_cells',['ExtractConditions'])]:
            changed=dict(new);rows=[json.loads(x) for x in changed['cidr_accounting_bytes'].splitlines()]
            rows[0][field]=value;changed['cidr_accounting_bytes']=b''.join(map(encoded,rows))
            with self.subTest(account=field),self.assertRaises(ValueError):load(self.parts,refresh(changed))
        for mode in ('missing','duplicate','reorder','empty-exclusion'):
            changed=dict(new);rows=changed['cidr_accounting_bytes'].splitlines(keepends=True)
            if mode=='missing':rows.pop()
            elif mode=='duplicate':rows[-1]=rows[-2]
            elif mode=='reorder':rows[0],rows[1]=rows[1],rows[0]
            else:
                last=json.loads(rows[-1]);last['exclusion_reason']='';rows[-1]=encoded(last)
            changed['cidr_accounting_bytes']=b''.join(rows)
            with self.subTest(mode=mode),self.assertRaises(ValueError):load(self.parts,refresh(changed))


class ProductionCLITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.parts=fixture()

    def test_real_cli_production_happy_missing_native_matrix(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp).resolve();result=run_cli(cli_fixture(base,self.parts))
            self.assertEqual(result.returncode,0,result.stderr)
            summary=json.loads((base/'out/summary.json').read_bytes())
            self.assertEqual(summary['master_api_cells'],6220);self.assertEqual(summary['selected_api_cells'],6040)
            self.assertEqual(summary['missing_cells'],6220);self.assertEqual(summary['remaining_unproven'],180)
            self.assertEqual(summary['source_profile']['profile'],{'id':'cidr_additive','version':'5'})
            self.assertIn('capture_binding_invalid',summary['integrity_errors'])
            self.assertFalse(summary['first_scope_complete']);self.assertFalse(summary['whole_population_query_conformance'])

    def test_real_cli_missing_changed_partial_and_finite_authority_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp).resolve();args=cli_fixture(base,self.parts)
            for flag in ('cidr-source-delta','cidr-source-accounting','cidr-source-complete','cidr-source-proof',
                         'cidr-author-freeze','cidr-source-review','cidr-generation-authorization','prior-source-authorization'):
                i=args.index('--'+flag);partial=args[:i]+args[i+2:]
                result=run_cli(partial)
                self.assertNotEqual(result.returncode,0);self.assertFalse((base/'out').exists())
                path=Path(args[i+1]);original=path.read_bytes();path.unlink()
                result=run_cli(args);self.assertNotEqual(result.returncode,0);self.assertFalse((base/'out').exists())
                path.write_bytes(original+b' ');result=run_cli(args)
                self.assertNotEqual(result.returncode,0);self.assertFalse((base/'out').exists());path.write_bytes(original)
            wrong=list(args);i=wrong.index('--cidr-source-review');wrong[i+1]=wrong[wrong.index('--cidr-author-freeze')+1]
            self.assertNotEqual(run_cli(wrong).returncode,0)
            changed=dict(self.parts[-1]);marker=json.loads(changed['cidr_complete_bytes']);marker['authoritative_production']=False
            changed['cidr_complete_bytes']=encoded(marker)
            # Independently repin the synthetic authority: semantic rejection must remain.
            policy=json.loads((base/'comparison-policy').read_bytes());policy['cidr_source_pins']=newpins(refresh(changed))
            for flag,key in [('cidr-source-complete','cidr_complete_bytes'),('cidr-source-proof','cidr_proof_bytes')]:
                (base/flag).write_bytes(refresh(changed)[key])
            (base/'comparison-policy').write_bytes(encoded(policy))
            self.assertNotEqual(run_cli(args).returncode,0);self.assertFalse((base/'out').exists())
