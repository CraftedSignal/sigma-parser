import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parents[1]


class CLITests(unittest.TestCase):
    def test_help_for_both_entrypoints(self):
        env=dict(os.environ, PYTHONPATH=str(SCRIPTS), PYTHONDONTWRITEBYTECODE='1')
        for module in ('capture','report'):
            result=subprocess.run([sys.executable,'-m','sigma_query_conformance.'+module,'--help'],env=env,capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('--expected-head',result.stdout)

    def test_report_rejects_wrong_pinned_input_without_output(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp).resolve(); repo=base/'repo'; repo.mkdir(); run=base/'run'; run.mkdir()
            policy=base/'policy'; policy.write_text(json.dumps({'source_expectation_v2_sha256':'0'*64}))
            paths={}
            for i,name in enumerate(('expected','population','provenance','native-results.jsonl','capture.json','stdout.bin','stderr.bin')):
                path=(run/name if name in ('native-results.jsonl','capture.json','stdout.bin','stderr.bin') else base/name)
                path.write_bytes(('artifact'+str(i)).encode()); paths[name]=path
            args=['--repo',str(repo),'--policy',str(policy),'--expectations',str(paths['expected']),
                  '--population',str(paths['population']),'--provenance-proof',str(paths['provenance']),
                  '--native-results',str(paths['native-results.jsonl']),'--capture',str(paths['capture.json']),
                  '--capture-sha256','0'*64,'--expected-head','head','--expected-tree','tree',
                  '--expected-common',str(base/'common'),'--output-dir',str(base/'out')]
            env=dict(os.environ,PYTHONPATH=str(SCRIPTS),PYTHONDONTWRITEBYTECODE='1')
            result=subprocess.run([sys.executable,'-m','sigma_query_conformance.report',*args],env=env,capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('artifact hash mismatch',result.stderr)
            self.assertFalse((base/'out').exists())


class SourceProfileCLITests(unittest.TestCase):
    def test_partial_v3_configuration_rejects_before_reading_artifacts(self):
        env=dict(os.environ,PYTHONPATH=str(SCRIPTS),PYTHONDONTWRITEBYTECODE='1')
        required=('repo','policy','expectations','population','provenance-proof','native-results','capture',
                  'capture-sha256','expected-head','expected-tree','expected-common','output-dir')
        args=[part for name in required for part in ('--'+name,'/absent/'+name)]
        for supplied in ('comparison-policy','source-complete','base-expectations','base-population'):
            result=subprocess.run([sys.executable,'-m','sigma_query_conformance.report',*args,'--'+supplied,'/absent/optional'],
                                  env=env,capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('v3 requires',result.stderr)
            self.assertNotIn('FileNotFoundError',result.stderr)

    def test_explicit_v3_real_cli_keeps_complete_missing_native_matrix(self):
        # Synthetic fixed accounting, no corpus/native source. Acquisition checkout is
        # intentionally not a Git repo: runtime provenance must remain unproven.
        sys.path.insert(0,str(SCRIPTS/'tests'))
        from test_sigma_query_source_input import fixture,comparison_policy,encoded,digest
        self.assertTrue((SCRIPTS/'sigma_query_conformance/source_input.py').exists(),'fixed adapter missing')
        data,pins=fixture()
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp).resolve();repo=base/'repo';(repo/'.github').mkdir(parents=True)
            masters=[json.loads(line) for line in data['base_population_bytes'].splitlines()]
            manifest=encoded({'cases':masters})
            (repo/'.github/real-query-corpus.json').write_bytes(manifest)
            proof=b'finite provenance proof'
            acquisition=encoded({'manifest_sha256':digest(manifest),'provenance_proof_sha256':digest(proof),
                'source_expectation_v2_sha256':digest(data['base_expected_bytes']),
                'population_v2_sha256':digest(data['base_population_bytes'])})
            policy=base/'policy';policy.write_bytes(acquisition)
            comparison=base/'comparison';comparison.write_bytes(encoded(comparison_policy(data,pins,acquisition)))
            paths={}
            for key,raw in dict(data,provenance=proof).items():
                p=base/key;p.write_bytes(raw);paths[key]=p
            capture=base/'capture';capture.mkdir()
            output=base/'out'
            args=['--repo',str(repo),'--policy',str(policy),'--comparison-policy',str(comparison),
                  '--source-complete',str(paths['complete_bytes']),
                  '--base-expectations',str(paths['base_expected_bytes']),
                  '--base-population',str(paths['base_population_bytes']),
                  '--expectations',str(paths['expected_bytes']),'--population',str(paths['population_bytes']),
                  '--provenance-proof',str(paths['provenance']),
                  '--capture',str(capture/'capture.json'),'--native-results',str(capture/'native-results.jsonl'),
                  '--capture-sha256','0'*64,'--expected-head','old-head','--expected-tree','old-tree',
                  '--expected-common',str(base/'common'),'--output-dir',str(output)]
            env=dict(os.environ,PYTHONPATH=str(SCRIPTS),PYTHONDONTWRITEBYTECODE='1')
            result=subprocess.run([sys.executable,'-m','sigma_query_conformance.report',*args],env=env,capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            summary=json.loads((output/'summary.json').read_bytes())
            self.assertEqual(summary['master_api_cells'],6220)
            self.assertEqual(summary['missing_cells'],6220)
            self.assertEqual(summary['remaining_unproven'],374)
            self.assertEqual(summary['source_profile']['profile'],{'id':'numeric_keyword_text','version':'3'})
            self.assertEqual(summary['comparison_identity']['acquisition_policy_sha256'],digest(acquisition))
            self.assertEqual(summary['comparison_identity']['comparison_code_sha256']['report.py'],digest((SCRIPTS/'sigma_query_conformance/report.py').read_bytes()))
            self.assertIn('capture_binding_invalid',summary['integrity_errors'])
            self.assertFalse(summary['whole_population_query_conformance'])
            cells=[json.loads(line) for line in (output/'cells.jsonl').read_bytes().splitlines()]
            self.assertEqual(cells[0]['dimensions']['original_input_consumption'],'unproven')
