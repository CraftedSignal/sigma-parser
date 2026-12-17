"""Independent finite explicit-regex contracts, authored before implementation.

Failure inventory: wrong residual classification, pattern/flag loss, mixed typed
channels, lost NOT/owners/duplicates, forged publication/membership/certificates,
and accidental legacy profile expansion. These are synthetic public JSON/source
fixtures, not new native acquisitions or source-author evidence.
"""
import copy
import itertools
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from sigma_query_conformance.atoms import decode_condition
from sigma_query_conformance.boolean import canonical
from sigma_query_conformance.flat import graph, check
from sigma_query_conformance.projector import project
from sigma_query_conformance import source_input as source
from test_sigma_query_atoms import condition
from test_sigma_query_source_input import fixture, encoded, digest, comparison_policy
from test_sigma_query_projector import extraction as parse_raw, semantic as semantic_raw, leaf as parse_expr

def semantic_expr(c):
 return {"kind":"condition","condition":c}

PROFILE='explicit_regex_v4'
FLAGS=('IGNORECASE','MULTILINE','DOTALL')

def regex_atom(pattern='(?i)a.*b',flags=None):
 return {'kind':'explicit_regex','field_identity':'F','pattern':pattern,
         'modifier_flags':flags or [],'occurrence_ids':['occurrence'],
         'case_policy':'regex-default-sensitive',
         'pattern_policy':'opaque-preserve-decoded-text-no-inserted-anchors-or-wildcards',
         'runtime_match_scope':'not-established-by-source-type'}


def additive_fixture():
 data,pins=fixture();masters=[json.loads(x) for x in data['base_population_bytes'].splitlines()]
 oldlines=data['expected_bytes'].splitlines(keepends=True)
 rows=[]
 for master in masters[2923:3004]:
  atom=regex_atom();record={'case_id':master['case_id'],'input_sha256':master['input_sha256'],
   'resolved_predicate':atom,'selection_inventory':[{'name':'selection','keyword':False,'predicate':copy.deepcopy(atom),'occurrence_ids':['occurrence']}],
   'source_occurrences':[{'occurrence_id':'occurrence','authored_modifier_chain':['re']}],
   'source_document':{'stream_bytes':'finite'}}
  cert={'mode':'verified-additive-source-v4','case_id':master['case_id'],'input_sha256':master['input_sha256'],
   'record_canonical_sha256':digest(encoded(record).rstrip(b'\n')),'reference_head':'reference',
   'runtime_hashes':{'runtime/finite.py':'a'*64},'source_content_head':'source-head','source_content_tree':'source-tree',
   'original_git_blob':'b'*40,'approved_author_freeze_sha256':'d'*64}
  rows.append({'schema':'sigma-independent-source-delta-row-v4','version':4,'role':'independent-source-only',
   'case_id':master['case_id'],'input_sha256':master['input_sha256'],'api_cells':master['api_cells'],
   'admission_certificate':cert,'source_record':record})
 delta=b''.join(map(encoded,rows));deltalines=delta.splitlines(keepends=True)
 accounting=[]
 for n,master in enumerate(masters):
  a={'schema':'sigma-additive-source-accounting-v4',**master}
  if n<2923:a.update(status='reused-v3',reused_record_line_sha256=digest(oldlines[n]))
  elif n<3004:a.update(status='emitted-source-v4',source_v4_record_line_sha256=digest(deltalines[n-2923]))
  else:a.update(status='unproven-unselected',exclusion_reason='finite-excluded')
  accounting.append(a)
 marker={'schema':'sigma-additive-source-complete-v4','status':'additive_source_complete',
  'authoritative_production':True,'mode':'verified-additive-source-v4','role':'independent-source-only',
  'approved_author_freeze_sha256':'d'*64,'reference_head':'reference','native_calls':0,
  'runtime_event_execution':'unproven','runtime_hashes':{'runtime/finite.py':'a'*64},
  'source_checkout':{'head':'finite','tree':'finite','path':'finite'},
  'reused_expected_artifact':'finite/expected-v3.jsonl','reused_expected_sha256':pins['expected_sha256'],
  'input_hashes':{'finite/expected-v3.jsonl':pins['expected_sha256'],'finite/population-v3.jsonl':pins['population_sha256'],
    'finite/complete.json':pins['complete_sha256'],'finite/population-v2.jsonl':pins['base_population_sha256']},
  'counts':{'master_streams':3110,'master_cells':6220,'reused_v3_streams':2923,'new_source_v4_streams':81,
   'unproven_unselected_streams':106,'combined_selected_streams':3004,'combined_selected_cells':6008,'delta_cells':162}}
 add={'delta_bytes':delta,'accounting_bytes':b''.join(map(encoded,accounting)),'additive_complete_bytes':encoded(marker)}
 return data,pins,refresh(add)


def refresh(add):
 add=dict(add);marker=json.loads(add['additive_complete_bytes'])
 marker['output_sha256']={'source-v4-delta.jsonl':digest(add['delta_bytes']),'accounting.jsonl':digest(add['accounting_bytes'])}
 add['additive_complete_bytes']=encoded(marker)
 proof={'verdict':'verified_published_source_only_delta','approved_freeze_sha256':'d'*64,
  'output_sha256':{**marker['output_sha256'],'complete.json':digest(add['additive_complete_bytes'])},
  'accounting':{'reused-v3':2923,'emitted-source-v4':81,'unproven-unselected':106},
  'minimal_frozen_source_predicate_exact':True,'all_reused_line_hashes_exact':True,
  'native_correctness':'unproven','backend_execution':'unproven'}
 add['source_proof_bytes']=encoded(proof)
 return add


def addpins(add):
 return {'delta_sha256':digest(add['delta_bytes']),'accounting_sha256':digest(add['accounting_bytes']),
  'complete_sha256':digest(add['additive_complete_bytes']),'source_proof_sha256':digest(add['source_proof_bytes']),
  'approved_author_freeze_sha256':'d'*64}


class RegexChannelTests(unittest.TestCase):
 def test_all_flags_and_inline_patterns_exact_without_legacy_expansion(self):
  for n in range(8):
   flags=tuple(f for i,f in enumerate(FLAGS) if n&(1<<i))
   for pattern in ('(?i)ab',r'a\b.*?','^ab$','a|b','[A-Z]+','é'):
    row=condition(Operator='matches',Value=pattern,CaseSensitive=not bool(n&1),Multiline=bool(n&2),DotAll=bool(n&4))
    self.assertEqual(decode_condition(row,profile=PROFILE),(('regex_match','F',pattern,flags),))
    with self.assertRaises(ValueError):decode_condition(row)

 def test_wildcard_collision_and_malformed_typed_channels_never_fall_back(self):
  row=condition(Operator='matches',Value='^a.b$',DotAll=True)
  wildcard=dict(row,wildcard_value={'tokens':[{'kind':'literal','value':'a'},{'kind':'any'},{'kind':'literal','value':'b'}]})
  self.assertEqual(decode_condition(wildcard,profile=PROFILE),decode_condition(wildcard))
  self.assertNotEqual(decode_condition(row,profile=PROFILE),decode_condition(wildcard,profile=PROFILE))
  for changes in ({'wildcard_value':None},{'wildcard_value':{}},{'wildcard_value':{'tokens':[]}},
    {'binary_value':{}},{'expansion':{}},{'number_text':'1'},{'null_test':True},{'bool_value':'true'},
    {'Field':''},{'Alternatives':['^a.b$','x']},{'CaseSensitive':1},{'Multiline':'true'},
    {'DotAll':None},{'RequiresExpansion':True},{'PipeStage':True},{'extra':True}):
   with self.subTest(changes=changes),self.assertRaises(ValueError):decode_condition(dict(row,**changes),profile=PROFILE)
  for key in row:
   bad=dict(row);bad.pop(key)
   with self.subTest(missing=key),self.assertRaises(ValueError):decode_condition(bad,profile=PROFILE)

 def test_profile_threads_every_public_owner_and_not_flat_semantics(self):
  # Independent R AND NOT(S OR N OR I), with one satisfying assignment of16.
  r=condition(Operator='matches',Value='.+:assumed-role/aws:.+',CaseSensitive=True)
  leaves=[condition(Field=f,Value=v) for f,v in [('S','ssm.amazonaws.com'),('N','RegisterManagedInstance'),('I','AWS Internal')]]
  raw=parse_raw();raw['Expression']={'Kind':'and','Condition':None,'Threshold':0,'Children':[parse_expr(r),{'Kind':'not','Condition':None,'Threshold':0,'Children':[{'Kind':'or','Condition':None,'Threshold':0,'Children':[parse_expr(x) for x in leaves]}]}]}
  raw['Conditions']=[r,*[dict(x,Negated=True,LogicalOp='AND') for x in leaves]]
  projected=project(raw,'ExtractConditions',profile=PROFILE)
  self.assertEqual(check(projected['expression'],projected['conditions'],False)['verdict'],'proved')
  tree=graph(projected['expression'])
  expected_r=('regex_match','F','.+:assumed-role/aws:.+',())
  expected_s=[('string_match',f,(('literal',v),),'sigma-default-insensitive') for f,v in [('S','ssm.amazonaws.com'),('N','RegisterManagedInstance'),('I','AWS Internal')]]
  self.assertEqual(tree,('and',('atom',expected_r),('not',('or',*[('atom',a) for a in expected_s]))))
  def evaluate(node,assignment):
   if node[0]=='atom':return assignment[node[1]]
   if node[0]=='not':return not evaluate(node[1],assignment)
   return (all if node[0]=='and' else any)(evaluate(x,assignment) for x in node[1:])
  for n in range(16):
   values=[bool(n&(1<<i)) for i in range(4)]
   assignment=dict(zip([expected_r,*expected_s],values))
   self.assertEqual(evaluate(tree,assignment),values[0] and not any(values[1:]))
  with self.assertRaises(ValueError):project(raw,'ExtractConditions')
  sem=semantic_raw();sem['expression']=semantic_expr(r);sem['conditions']=[r]
  sem['detections'][0]['expression']=semantic_expr(r);sem['detections'][0]['conditions']=[r]
  self.assertEqual(project(sem,'AnalyzeQuery',profile=PROFILE)['detections']['selection']['expression']['row']['atoms'][0],('regex_match','F',r['Value'],()))
  # Typed roles survive reordered Boolean peers, duplicates and whole NOT.
  ordinary=dict(r,Value='^a.b$',CaseSensitive=False,DotAll=True,wildcard_value={'tokens':[{'kind':'literal','value':'a'},{'kind':'any'},{'kind':'literal','value':'b'}]})
  explicit=condition(Operator='matches',Value='^a.b$',DotAll=True)
  x=decode_condition(ordinary,profile=PROFILE)[0];y=decode_condition(explicit,profile=PROFILE)[0]
  self.assertNotEqual(x,y)
  self.assertEqual(canonical(('not',('or',('atom',x),('atom',y),('atom',y)))),canonical(('not',('or',('atom',y),('atom',x)))))


class AdditiveReaderTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):cls.data,cls.pins,cls.add=additive_fixture()
 def load(self,add=None):
  a=self.add if add is None else add
  return source.load_frozen_v4(**self.data,pins=self.pins,**a,additive_pins=addpins(a))
 def test_complete_accounting_and_certified_separate_public_view(self):
  pop,cases,identity=self.load();self.assertEqual((len(pop),len(cases)),(3110,3004))
  self.assertEqual(sum(p['status']=='unproven_unselected' for p in pop),106)
  self.assertEqual(cases[0].profile_id,'numeric_keyword_text_v3');case=cases[2923]
  self.assertEqual(case.profile_id,PROFILE)
  self.assertEqual(case.base_record['resolved_predicate']['kind'],'explicit_regex')
  self.assertEqual(case.root_predicate(),{'kind':'regex_match','field_identity':'F','pattern':'(?i)a.*b','modifier_flags':[],'occurrence_ids':['occurrence']})
  self.assertEqual(case.lowering_certificate['profile_id'],PROFILE)
  self.assertEqual(case.lowering_certificate['case_id'],case.base_record['case_id'])
  self.assertNotIn('case_policy',case.root_predicate())
  source.validate_public_role(case)
  forged=copy.deepcopy(case);forged.public_role_view['resolved_predicate']['pattern']='changed'
  with self.assertRaises(ValueError):source.validate_public_role(forged)
 def test_source_flags_and_authored_order_do_not_change_source(self):
  for size in range(4):
   for order in itertools.permutations(('IGNORECASE','MULTILINE','DOTALL'),size):
    atom=regex_atom(flags=list(order));record={'case_id':'finite','input_sha256':'a'*64,'resolved_predicate':atom,
     'selection_inventory':[{'name':'s','predicate':copy.deepcopy(atom)}],'source_occurrences':[]}
    before=copy.deepcopy(record)
    view,cert=source.regex_public_role(record,publication_sha256='b'*64,record_line_sha256='c'*64)
    self.assertEqual(record,before);self.assertEqual(view['resolved_predicate']['modifier_flags'],[f for f in FLAGS if f in order])
    self.assertEqual(cert['lowerings'][0]['occurrence_ids'],['occurrence'])
 def test_each_artifact_hash_and_finite_marker_rejected(self):
  for name in self.add:
   bad=dict(self.add);bad[name]+=b' '
   with self.subTest(name=name),self.assertRaises(ValueError):source.load_frozen_v4(**self.data,pins=self.pins,**bad,additive_pins=addpins(self.add))
  for key,value in [('status','finite_unadmitted_complete'),('mode','finite-unadmitted'),('role','public'),('authoritative_production',False),('approved_author_freeze_sha256','e'*64),('counts',{})]:
   bad=dict(self.add);m=json.loads(bad['additive_complete_bytes']);m[key]=value;bad['additive_complete_bytes']=encoded(m);bad=refresh(bad)
   with self.subTest(key=key),self.assertRaises(ValueError):self.load(bad)
 def test_membership_line_hash_and_certificate_corruption(self):
  for key,value in [('case_id','foreign'),('status','emitted-source-v4'),('api_cells',['ExtractConditions']),('reused_record_line_sha256','e'*64)]:
   lines=self.add['accounting_bytes'].splitlines(keepends=True);r=json.loads(lines[0]);r[key]=value;lines[0]=encoded(r)
   bad=refresh(dict(self.add,accounting_bytes=b''.join(lines)))
   with self.subTest(key=key),self.assertRaises(ValueError):self.load(bad)
  for change in (lambda r:r.update(role='public'),lambda r:r['admission_certificate'].update(record_canonical_sha256='e'*64),lambda r:r['admission_certificate'].update(mode='finite-unadmitted'),lambda r:r['source_record'].update(case_id='foreign')):
   lines=self.add['delta_bytes'].splitlines(keepends=True);r=json.loads(lines[0]);change(r);lines[0]=encoded(r)
   bad=refresh(dict(self.add,delta_bytes=b''.join(lines)))
   with self.assertRaises(ValueError):self.load(bad)
 def test_policy_identity_rejects_mixed_profile_and_forged_code(self):
  acq=b'finite acquisition';p=comparison_policy(self.data,self.pins,acq)
  p.update(schema='sigma-fixed-additive-v4-comparison-v1',profile={'id':'explicit_regex_additive','version':4},additive_source_pins=addpins(self.add))
  checked,_=source.comparison_identity(encoded(p),acq)
  self.assertEqual(checked['profile']['id'],'explicit_regex_additive')
  for change in (lambda p:p.pop('additive_source_pins'),lambda p:p.update(schema='sigma-fixed-v3-comparison-v1'),lambda p:p['comparison_code_sha256'].update({'atoms.py':'e'*64})):
   bad=copy.deepcopy(p);change(bad)
   with self.assertRaises(ValueError):source.comparison_identity(encoded(bad),acq)
