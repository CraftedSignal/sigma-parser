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
