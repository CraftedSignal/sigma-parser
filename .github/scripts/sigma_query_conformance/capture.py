"""Capture the existing compatibility adapter with explicit immutable binding."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import shutil
import subprocess
import time
from .json_input import loads

ROW_KEYS = frozenset('case_id api input_sha256 parser_revision errors expression_incomplete expression_present condition_count internal_failure consumption correctness expectation_id evidence_refs raw_result'.split())


def digest(data): return hashlib.sha256(data).hexdigest()


def _safe_path(value):
    path = Path(value).absolute()
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError('symlink path forbidden: ' + str(path))
    return path


def distinct_inputs(paths):
    seen = set()
    for value in paths:
        path = _safe_path(value)
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode): raise ValueError('input must be regular')
        identity = (st.st_dev, st.st_ino)
        if identity in seen: raise ValueError('aliased input files')
        seen.add(identity)


def output_directory(value, repo):
    path = _safe_path(value)
    parent = path.parent.resolve(strict=True)
    repo = Path(repo).resolve(strict=True)
    if path.name in ('', '.', '..') or parent == repo or repo in parent.parents:
        raise ValueError('output must be outside repository')
    target = parent / path.name
    try: target.mkdir(mode=0o700)
    except FileExistsError as error: raise ValueError('output already exists') from error
    return target


def check_matrix(manifest, rows, revision):
    expected = {}
    for item in manifest['cases']:
        for api in item['apis']:
            key = (item['case_id'], api)
            if key in expected or api not in ('ExtractConditions', 'AnalyzeQuery'):
                raise ValueError('invalid manifest matrix')
            expected[key] = item['input_sha256']
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != ROW_KEYS:
            raise ValueError('invalid wrapper fields')
        key = (row['case_id'], row['api'])
        if key not in expected or key in seen or row['input_sha256'] != expected[key] or row['parser_revision'] != revision:
            raise ValueError('native matrix identity mismatch')
        if row['consumption'] != 'unverified' or row['correctness'] not in ('unverified', 'failed'):
            raise ValueError('invalid native status')
        seen.add(key)
    if seen != set(expected): raise ValueError('missing native cells')
    return len(seen)


def _command(args, cwd, env=None):
    return subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout.decode('utf-8').strip()


def _git(repo, *args): return _command(['git', *args], repo)


def _read_regular(path):
    path = _safe_path(path)
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode): raise ValueError('nonregular input: ' + str(path))
    with path.open('rb') as f: return f.read()


def _inventory(repo, manifest):
    listing = subprocess.run(['git', 'ls-files', '-s', '-z', '--', 'testdata/corpus'], cwd=repo,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
    found = {}
    for record in listing.split(b'\0'):
        if not record: continue
        header, name = record.split(b'\t', 1)
        mode, blob, stage = header.decode('ascii').split(' ')
        path = name.decode('utf-8')
        if not path.lower().endswith(('.yml', '.yaml')): continue
        if mode not in ('100644', '100755') or stage != '0' or path in found:
            raise ValueError('invalid tracked corpus entry')
        file_path = repo / path
        data = _read_regular(file_path)
        executable = bool(file_path.stat().st_mode & 0o111)
        if executable != (mode == '100755'): raise ValueError('filesystem mode mismatch: ' + path)
        if data.startswith(b'version https://git-lfs.github.com/spec/v1\n'):
            raise ValueError('LFS pointer')
        actual_blob = hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()
        if actual_blob != blob: raise ValueError('blob mismatch: ' + path)
        found[path] = digest(data)
    if found != manifest['source_files']: raise ValueError('source filesystem/manifest mismatch')
    cases = manifest['cases']
    if len(cases) != len(found): raise ValueError('manifest case count mismatch')
    seen = set()
    for entry in cases:
        case = entry['case_id']
        path = case[:-2] if case.endswith(':0') else ''
        if (path not in found or path in seen or entry['input_sha256'] != found[path] or
            entry['classification'] != 'query' or entry['provenance'] != 'unresolved' or
            entry['apis'] != ['ExtractConditions', 'AnalyzeQuery']):
            raise ValueError('manifest entry mismatch')
        seen.add(path)
    return digest(json.dumps(sorted(found.items()), ensure_ascii=False, separators=(',', ':')).encode())


def _state(repo, policy, expected_head, expected_tree, expected_common, env):
    root = Path(_git(repo, 'rev-parse', '--show-toplevel')).resolve()
    common = Path(_git(repo, 'rev-parse', '--path-format=absolute', '--git-common-dir')).resolve()
    if root != repo or common != Path(expected_common).resolve(): raise ValueError('worktree/common directory mismatch')
    head = _git(repo, 'rev-parse', 'HEAD'); tree = _git(repo, 'rev-parse', 'HEAD^{tree}')
    if head != expected_head or tree != expected_tree: raise ValueError('revision mismatch')
    status = _git(repo, 'status', '--porcelain=v1', '--untracked-files=all')
    if status: raise ValueError('worktree not clean')
    subprocess.run(['git', 'merge-base', '--is-ancestor', policy['production_base'], head], cwd=repo, check=True)
    for path, sha in policy['source_hashes'].items():
        if digest(_read_regular(repo / path)) != sha: raise ValueError('pinned source changed: ' + path)
    module = _command(['go', 'list', '-m'], repo, env)
    if module != policy['module_path']: raise ValueError('wrong module path')
    values = _command(['go', 'env', '-json', 'GOMOD', 'GOWORK', 'GOROOT', 'GOVERSION', 'GOTOOLCHAIN', 'GOOS', 'GOARCH', 'GOMODCACHE'], repo, env)
    goenv = loads(values)
    if Path(goenv['GOMOD']).resolve() != repo / 'go.mod' or goenv['GOWORK'] != 'off' or goenv['GOTOOLCHAIN'] != 'local':
        raise ValueError('wrong Go module or workspace')
    manifest_bytes = _read_regular(repo / '.github/real-query-corpus.json')
    if digest(manifest_bytes) != policy['manifest_sha256']: raise ValueError('manifest hash mismatch')
    manifest = loads(manifest_bytes)
    # Schema version is a lossless Number; verify its exact token.
    if getattr(manifest['schema_version'], 'lexeme', None) != '1' or manifest['language'] != 'sigma':
        raise ValueError('invalid manifest')
    mapping = _inventory(repo, manifest)
    matrix = [(item['case_id'], item['input_sha256'], api) for item in manifest['cases'] for api in item['apis']]
    matrix_sha256 = digest(json.dumps(matrix, ensure_ascii=False, separators=(',', ':')).encode())
    go_binary = Path(shutil.which('go', path=env.get('PATH'))).resolve(strict=True)
    go_binary_sha256 = digest(_read_regular(go_binary))
    toolchain = policy['toolchain']
    if (goenv['GOVERSION'] != toolchain['go_version'] or goenv['GOOS'] != toolchain['goos'] or
        goenv['GOARCH'] != toolchain['goarch'] or go_binary_sha256 != toolchain['go_binary_sha256']):
        raise ValueError('toolchain mismatch')
    return {'head':head, 'tree':tree, 'common_dir':str(common), 'worktree':str(root),
            'module_path':module, 'module_dir':str(repo), 'goenv':goenv, 'go_binary':str(go_binary), 'go_binary_sha256':go_binary_sha256, 'mapping_sha256':mapping, 'input_matrix_sha256':matrix_sha256, 'status':status}, manifest


def capture(repo, policy_path, out, expected_head, expected_tree, expected_common):
    repo = _safe_path(repo).resolve(strict=True)
    policy_bytes = _read_regular(Path(policy_path))
    policy = loads(policy_bytes)
    output = output_directory(out, repo)
    env = os.environ.copy()
    env.update(GOWORK='off', GOTOOLCHAIN='local', GOENV='off', GOFLAGS='-mod=readonly')
    pre, manifest = _state(repo, policy, expected_head, expected_tree, expected_common, env)
    raw_path = output / 'native-results.jsonl'
    env['SIGMA_COMPATIBILITY_RESULTS'] = str(raw_path)
    command = ['go', 'test', '-count=1', '-run', '^TestCompatibilityReport$', '.']
    started = time.time()
    result = subprocess.run(command, cwd=repo, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    finished = time.time()
    with (output / 'stdout.bin').open('xb') as f: f.write(result.stdout)
    with (output / 'stderr.bin').open('xb') as f: f.write(result.stderr)
    issues = []
    if result.returncode != 0: issues.append('native_exit_nonzero')
    native_present = raw_path.exists()
    if not native_present:
        issues.append('native_result_missing')
        with raw_path.open('xb') as f: f.write(b'')
    raw_bytes = _read_regular(raw_path)
    try:
        rows = (loads(line) for line in raw_bytes.splitlines() if line)
        count = check_matrix(manifest, rows, expected_head)
    except (ValueError, KeyError, TypeError):
        count = None
        issues.append('native_matrix_invalid')
    try:
        post, _ = _state(repo, policy, expected_head, expected_tree, expected_common, env)
        if pre != post: issues.append('capture_state_changed')
    except (ValueError, OSError, subprocess.SubprocessError):
        post = None
        issues.append('capture_post_state_invalid')
    sidecar = {'policy_sha256':digest(policy_bytes), 'pre':pre, 'post':post, 'command':command,
               'issues':issues, 'native_result_present':native_present, 'capture_directory':str(output), 'native_results_path':str(raw_path),
               'environment':{k:env[k] for k in ('GOWORK','GOTOOLCHAIN','GOENV','GOFLAGS')},
               'native_results_sha256':digest(raw_bytes), 'stdout_sha256':digest(result.stdout),
               'stderr_sha256':digest(result.stderr), 'exit_status':result.returncode,
               'cell_count':count, 'started_at':started, 'finished_at':finished,
               'capture_code_sha256':digest(Path(__file__).read_bytes()),
               'source_expectation_sha256':policy.get('source_expectation_v2_sha256'),
               'source_population_sha256':policy.get('population_v2_sha256'),
               'source_provenance_sha256':policy.get('provenance_proof_sha256')}
    with (output / 'capture.json').open('x', encoding='utf-8') as f:
        json.dump(sidecar, f, sort_keys=True, indent=2); f.write('\n')
    return sidecar


def main():
    parser = argparse.ArgumentParser()
    for option in ('repo', 'policy', 'output-dir', 'expected-head', 'expected-tree', 'expected-common'):
        parser.add_argument('--' + option, required=True)
    args = parser.parse_args()
    sidecar = capture(args.repo, args.policy, args.output_dir, args.expected_head, args.expected_tree, args.expected_common)
    if sidecar['issues']: raise SystemExit(1)


if __name__ == '__main__': main()
