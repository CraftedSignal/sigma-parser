import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sigma_query_conformance.atoms import normalize_tokens


class TokenTests(unittest.TestCase):
    def test_only_safe_reductions(self):
        self.assertEqual(normalize_tokens([
            {'kind': 'literal', 'value': 'a'}, {'kind': 'literal', 'value': ''},
            {'kind': 'literal', 'value': '*'}, {'kind': 'star'}, {'kind': 'star'},
            {'kind': 'any'}, {'kind': 'any'}]),
            (('literal', 'a*'), ('star',), ('any',), ('any',)))

    def test_invalid_tokens_fail_closed(self):
        for tokens in ([{'kind': 'star', 'value': 'x'}], [{'kind': 'unknown'}],
                       [{'kind': 'literal', 'value': 1}], [{'kind': 'star', 'extra': 1}]):
            with self.subTest(tokens=tokens), self.assertRaises(ValueError):
                normalize_tokens(tokens)


def condition(**changes):
    row = {'Field': 'F', 'Operator': '=', 'Value': 'true', 'ValueReference': '',
           'Negated': False, 'CaseSensitive': False, 'Multiline': False,
           'DotAll': False, 'DatePart': '', 'RequiresExpansion': False,
           'PipeStage': 0, 'LogicalOp': '', 'Alternatives': None,
           'IsComputed': False, 'SourceField': ''}
    row.update(changes)
    return row


class ConditionTests(unittest.TestCase):
    def test_typed_values_and_null_do_not_collapse(self):
        from sigma_query_conformance.atoms import decode_condition
        string = decode_condition(condition())[0]
        boolean = decode_condition(condition(bool_value='true'))[0]
        number = decode_condition(condition(Value='1', number_text='1'))[0]
        null = decode_condition(condition(Operator='exists', Value='false', null_test=True))[0]
        self.assertEqual(len({string, boolean, number, null}), 4)
        for row in (condition(bool_value='true', Value='false'),
                    condition(number_text='1', Value='2'),
                    condition(Operator='exists', Value='false'),
                    condition(null_test=True, bool_value='true')):
            with self.subTest(row=row), self.assertRaises(ValueError):
                decode_condition(row)

    def test_wildcard_authority_and_generated_regex(self):
        from sigma_query_conformance.atoms import decode_condition
        star = {'tokens': [{'kind': 'star'}]}
        self.assertEqual(decode_condition(condition(Operator='exists', Value='true', wildcard_value=star))[0][0], 'string_match')
        wildcard = {'tokens': [{'kind': 'literal', 'value': 'a*'}, {'kind': 'any'}, {'kind': 'literal', 'value': 'z'}]}
        valid = condition(Operator='matches', Value=r'^a\*.z$', DotAll=True, wildcard_value=wildcard)
        self.assertTrue(decode_condition(valid))
        for changes in ({'Value': r'^a*.z$'}, {'Value': r'^a\*.z'}, {'DotAll': False}, {'Multiline': True}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                decode_condition(dict(valid, **changes))

    def test_closed_condition_fields(self):
        from sigma_query_conformance.atoms import decode_condition
        for row in (condition(extra='x'), condition(RequiresExpansion=True),
                    condition(Alternatives=['true', 1]), condition(CaseSensitive=True),
                    condition(PipeStage=True), condition(binary_value={})):
            with self.subTest(row=row), self.assertRaises(ValueError):
                decode_condition(row)

    def test_exact_native_decimal_and_legacy_value(self):
        from sigma_query_conformance.atoms import decode_condition
        for legacy, native in [('0','0e999999999999999999999999'),('10','1e1'),('2000','2e3'),('1000000000','1e9'),('12000','120e2')]:
            with self.subTest(native=native):
                self.assertEqual(decode_condition(condition(Value=legacy,number_text=native))[0],('number_equal','F',legacy))
        for legacy,native in [('2001','2e3'),('2000','2e2'),('1','1.5'),('1','-1'),('1','NaN'),('1','01'),('1','1e999999999999999999999999'),('1','10000000000')]:
            with self.subTest(native=native), self.assertRaises(ValueError):
                decode_condition(condition(Value=legacy,number_text=native))
