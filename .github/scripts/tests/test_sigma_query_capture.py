import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sigma_query_conformance.capture import check_matrix, output_directory


def row(case='a:0', api='ExtractConditions', digest='abc', revision='rev'):
    return {'case_id':case, 'api':api, 'input_sha256':digest, 'parser_revision':revision,
            'errors':[], 'expression_incomplete':False, 'expression_present':False,
            'condition_count':0, 'internal_failure':False, 'consumption':'unverified',
            'correctness':'unverified', 'expectation_id':None, 'evidence_refs':[], 'raw_result':{}}


class CaptureTests(unittest.TestCase):
    def test_exact_matrix_and_revision(self):
        manifest={'cases':[{'case_id':'a:0','input_sha256':'abc','apis':['ExtractConditions','AnalyzeQuery']}]}
        rows=[row(),row(api='AnalyzeQuery')]
        self.assertEqual(check_matrix(manifest, rows, 'rev'), 2)
        for bad in ([rows[0]], rows+[rows[0]], [rows[0], row(api='AnalyzeQuery', revision='old')],
                    [rows[0], row(api='AnalyzeQuery', digest='bad')]):
            with self.subTest(rows=bad), self.assertRaises(ValueError):
                check_matrix(manifest, bad, 'rev')

    def test_output_must_be_new_and_outside_input_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp).resolve(); repo=base/'repo'; repo.mkdir(); existing=base/'existing'; existing.mkdir()
            with self.assertRaises(ValueError): output_directory(existing, repo)
            with self.assertRaises(ValueError): output_directory(repo/'output', repo)
            link=base/'link'; link.symlink_to(repo, target_is_directory=True)
            with self.assertRaises(ValueError): output_directory(link/'output', repo)
            outside=base/'outside'; outside.mkdir(); alias=base/'alias'; alias.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError): output_directory(alias/'new', repo)
            result=output_directory(base/'new', repo)
            self.assertTrue(result.is_dir())


class CaptureAuthenticationTests(unittest.TestCase):
    def test_hash_and_state_are_required_despite_verified_claim(self):
        from sigma_query_conformance.report import validate_capture
        raw=b'raw\n'; stdout=b'ok'; stderr=b''
        sha=lambda b:hashlib.sha256(b).hexdigest()
        state={'head':'rev','tree':'tree','common_dir':'common','worktree':'repo'}
        side={'pre':state,'post':state,'native_results_sha256':sha(raw), 'policy_sha256':'policy',
              'stdout_sha256':sha(stdout),'stderr_sha256':sha(stderr), 'exit_status':0,
              'capture_code_sha256':'code', 'verified':True, 'command':['go','test','-count=1','-run','^TestCompatibilityReport$','.'], 'environment':{'GOWORK':'off','GOTOOLCHAIN':'local','GOENV':'off','GOFLAGS':'-mod=readonly'}}
        validate_capture(side, raw, stdout, stderr, 'policy', 'code', state)
        for change in ({'native_results_sha256':'forged'}, {'policy_sha256':'wrong'},
                       {'post':dict(state,tree='changed')}, {'capture_code_sha256':'wrong'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_capture(dict(side, **change), raw, stdout, stderr, 'policy', 'code', state)

    def test_input_hardlinks_are_rejected(self):
        from sigma_query_conformance.capture import distinct_inputs
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve(); a=root/'a'; b=root/'b'; a.write_bytes(b'data'); os.link(a,b)
            with self.assertRaises(ValueError): distinct_inputs([a,b])

    def test_fake_go_records_panic_and_continues_to_next_case(self):
        import json
        from unittest.mock import patch
        from types import SimpleNamespace
        from sigma_query_conformance.capture import capture
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp).resolve(); repo=base/'repo'; repo.mkdir()
            policy=base/'policy.json'; policy.write_text('{}')
            manifest={'cases':[{'case_id':'a:0','input_sha256':'abc','apis':['ExtractConditions','AnalyzeQuery']},
                               {'case_id':'b:0','input_sha256':'def','apis':['ExtractConditions','AnalyzeQuery']}]}
            rows=[row(),row(api='AnalyzeQuery'),row(case='b:0',digest='def'),row(case='b:0',api='AnalyzeQuery',digest='def')]
            rows[0]['internal_failure']=True; rows[0]['errors']=['panic during parsing: sentinel']; rows[0]['raw_result']={'panic':'sentinel'}
            def fake_run(command, **kwargs):
                output=Path(kwargs['env']['SIGMA_COMPATIBILITY_RESULTS'])
                output.write_text(''.join(json.dumps(item)+'\n' for item in rows))
                return SimpleNamespace(returncode=0,stdout=b'ok\n',stderr=b'')
            with patch('sigma_query_conformance.capture._state',return_value=({'head':'rev'},manifest)), patch('sigma_query_conformance.capture.subprocess.run',side_effect=fake_run):
                side=capture(repo,policy,base/'out','rev','tree','common')
            self.assertEqual(side['cell_count'],4)
            lines=(base/'out'/'native-results.jsonl').read_text().splitlines()
            self.assertTrue(json.loads(lines[0])['internal_failure'])
            self.assertEqual(json.loads(lines[-1])['case_id'],'b:0')

    def test_wrong_gomod_is_rejected_before_capture(self):
        import json
        from unittest.mock import patch
        from types import SimpleNamespace
        from sigma_query_conformance.capture import _state
        with tempfile.TemporaryDirectory() as tmp:
            repo=Path(tmp).resolve(); (repo/'.github').mkdir()
            manifest=b'{"schema_version":1,"language":"sigma","source_files":{},"cases":[]}'
            (repo/'.github/real-query-corpus.json').write_bytes(manifest)
            policy={'production_base':'base','module_path':'example/sigma','source_hashes':{},'manifest_sha256':hashlib.sha256(manifest).hexdigest()}
            def fake_git(path,*args):
                if '--show-toplevel' in args: return str(repo)
                if '--git-common-dir' in args: return str(repo/'common')
                if 'HEAD^{tree}' in args: return 'tree'
                if 'HEAD' in args: return 'rev'
                return ''
            def fake_command(args,*unused):
                if args[1:] == ['list','-m']: return 'example/sigma'
                return json.dumps({'GOMOD':str(repo/'elsewhere.mod'),'GOWORK':'off','GOTOOLCHAIN':'local'})
            with patch('sigma_query_conformance.capture._git',side_effect=fake_git), patch('sigma_query_conformance.capture._command',side_effect=fake_command), patch('sigma_query_conformance.capture.subprocess.run',return_value=SimpleNamespace()):
                with self.assertRaisesRegex(ValueError,'wrong Go module'):
                    _state(repo,policy,'rev','tree',repo/'common',{})

    def test_failed_fake_go_keeps_exit_and_empty_result_evidence(self):
        import json
        from unittest.mock import patch
        from types import SimpleNamespace
        from sigma_query_conformance.capture import capture
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp).resolve(); repo=base/'repo'; repo.mkdir(); policy=base/'policy'; policy.write_text('{}')
            manifest={'cases':[{'case_id':'a:0','input_sha256':'abc','apis':['ExtractConditions','AnalyzeQuery']}]}
            fake=SimpleNamespace(returncode=1,stdout=b'out',stderr=b'failed')
            with patch('sigma_query_conformance.capture._state',return_value=({'head':'rev'},manifest)), patch('sigma_query_conformance.capture.subprocess.run',return_value=fake):
                side=capture(repo,policy,base/'out','rev','tree','common')
            self.assertEqual(side['exit_status'],1)
            self.assertIn('native_exit_nonzero',side['issues'])
            self.assertEqual((base/'out'/'stderr.bin').read_bytes(),b'failed')
            self.assertEqual(json.loads((base/'out'/'capture.json').read_text())['exit_status'],1)
