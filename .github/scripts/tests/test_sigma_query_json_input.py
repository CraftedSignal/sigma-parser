import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sigma_query_conformance.json_input import loads, Number


class LosslessJSONTests(unittest.TestCase):
    def test_numeric_lexemes_and_scalar_types_are_distinct(self):
        value = loads('{"a":true,"b":1,"c":"1","d":1.00,"e":null}')
        self.assertIs(value['a'], True)
        self.assertEqual(value['b'], Number('1'))
        self.assertNotEqual(value['b'], value['a'])
        self.assertNotEqual(value['b'], value['c'])
        self.assertEqual(value['d'], Number('1.00'))
        self.assertIsNone(value['e'])

    def test_duplicate_keys_at_any_depth_are_rejected(self):
        with self.assertRaises(ValueError):
            loads('{"outer":{"x":1,"x":2}}')

    def test_nonfinite_and_trailing_values_are_rejected(self):
        for raw in ('NaN', 'Infinity', '-Infinity', '{} {}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                loads(raw)


if __name__ == '__main__':
    unittest.main()
