import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sigma_query_conformance.boolean import canonical


class BooleanTests(unittest.TestCase):
    def test_ac_idempotence_and_de_morgan(self):
        a, b = ('atom', ('field', 'a')), ('atom', ('field', 'b'))
        self.assertEqual(canonical(('not', ('or', a, b))),
                         canonical(('and', ('not', b), ('not', a), ('not', a))))

    def test_no_distribution_or_absorption(self):
        a, b, c = (('atom', (v,)) for v in ('a', 'b', 'c'))
        self.assertNotEqual(canonical(('and', a, ('or', b, c))),
                            canonical(('or', ('and', a, b), ('and', a, c))))
        self.assertNotEqual(canonical(('or', a, ('and', a, b))), canonical(a))

    def test_boolean_and_number_payloads_remain_distinct(self):
        self.assertNotEqual(canonical(('atom', ('f', True))),
                            canonical(('atom', ('f', 1))))

    def test_bad_arity_is_rejected(self):
        for tree in (('not',), ('not', ('atom', ('a',)), ('atom', ('b',))), ('and',), ('wat',)):
            with self.subTest(tree=tree), self.assertRaises(ValueError):
                canonical(tree)
