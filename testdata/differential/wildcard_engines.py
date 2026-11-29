#!/usr/bin/env python3
"""Check exported token fixtures in native PCRE2 and Node, without changing legacy regexes.
Requires Python 3, a loadable libpcre2-8, and node. Run from any directory.
The Go test verifies these same fixtures against actual parser output.
"""
import ctypes
import ctypes.util
import json
import pathlib
import re
import subprocess

cases = json.loads(pathlib.Path(__file__).with_name("wildcard_engines.json").read_text())
lib = ctypes.util.find_library("pcre2-8")
if not lib:
    raise SystemExit("libpcre2-8 is required")
pcre = ctypes.CDLL(lib)
pcre.pcre2_compile_8.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p]
pcre.pcre2_compile_8.restype = ctypes.c_void_p
pcre.pcre2_match_data_create_from_pattern_8.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
pcre.pcre2_match_data_create_from_pattern_8.restype = ctypes.c_void_p
pcre.pcre2_match_8.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
pcre.pcre2_code_free_8.argtypes = [ctypes.c_void_p]
pcre.pcre2_match_data_free_8.argtypes = [ctypes.c_void_p]
count = 0
for case in cases:
    body = "".join({"star": ".*", "any": "."}.get(t["kind"], re.escape(t.get("value", ""))) for t in case["tokens"])
    pattern = (r"(?s)\A" + body + r"\z").encode()
    error, offset = ctypes.c_int(), ctypes.c_size_t()
    code = pcre.pcre2_compile_8(pattern, len(pattern), 0x00080000, ctypes.byref(error), ctypes.byref(offset), None)  # PCRE2_UTF
    if not code:
        raise AssertionError((pattern, error.value, offset.value))
    match_data = pcre.pcre2_match_data_create_from_pattern_8(code, None)
    for value, expected in case["values"]:
        subject = value.encode()
        actual = pcre.pcre2_match_8(code, subject, len(subject), 0, 0, match_data, None) >= 0
        assert actual == expected, ("PCRE2", pattern, value, actual, expected)
        count += 1
    pcre.pcre2_match_data_free_8(match_data)
    pcre.pcre2_code_free_8(code)
node = r"""
const cases=JSON.parse(require('fs').readFileSync(0,'utf8'));
for(const c of cases){
 const body=c.tokens.map(t=>t.kind==='star'?'.*':t.kind==='any'?'.':t.value.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')).join('');
 // JS has no \\z; the negative lookahead asserts no character remains.
 const regex=new RegExp('^(?:'+body+')(?![\\s\\S])','su');
 for(const [v,want] of c.values){if(regex.test(v)!==want)throw Error(JSON.stringify({body,v,want}));}
}
"""
subprocess.run(["node", "-e", node], input=json.dumps(cases), text=True, check=True)
print(f"PCRE2 + Node: {count} truth cases each passed")
