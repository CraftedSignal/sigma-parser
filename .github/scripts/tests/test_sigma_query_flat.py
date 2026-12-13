import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sigma_query_conformance.flat import check


def atom(name): return ('string_match', name[0], (('literal', name),), 'sigma-default-insensitive')
def leaf(name, family='='): return {'kind': 'condition', 'row': {'atoms': (atom(name),), 'negated': False, 'connector': '', 'path': '/'+name, 'family': family}, 'path': '/'+name}
def node(op, *children): return {'kind': op, 'children': list(children), 'path': '/'+op}
def row(*names, connector='', negated=False, family='='):
    return {'atoms': tuple(atom(n) for n in names), 'connector': connector, 'negated': negated, 'path': '/flat', 'family': family}


class FlatTests(unittest.TestCase):
    def test_nonadjacent_or_compaction_and_opaque_and(self):
        expression = node('or', leaf('a1'), node('and', leaf('x'), leaf('y')), leaf('a2'))
        self.assertEqual(check(expression, [row('a1','a2'), row('x', connector='OR'), row('y', connector='AND')], True)['verdict'], 'proved')

    def test_crossed_and_and_wrong_negation_fail(self):
        expression = node('or', node('and', leaf('a1'), leaf('a2')), leaf('a3'))
        self.assertEqual(check(expression, [row('a1'), row('a2','a3', connector='AND')], True)['verdict'], 'failed')
        expr = node('or', node('not', leaf('a1')), node('not', leaf('a2')))
        self.assertEqual(check(expr, [row('a1','a2', negated=True)], True)['verdict'], 'failed')

    def test_mixed_connector_duplicate_needs_risk_even_when_lossless(self):
        expression=node('and', leaf('a1'), node('or', leaf('a1'), leaf('a1')))
        self.assertEqual(check(expression, [row('a1')], False)['verdict'], 'failed')
        self.assertEqual(check(expression, [row('a1')], True)['verdict'], 'proved')

    def test_existing_positive_group_can_be_split_losslessly(self):
        expression=leaf('a1')
        expression['row']['atoms']=(atom('a1'),atom('a2'))
        self.assertEqual(check(expression, [row('a1'), row('a2', connector='OR')], False)['verdict'], 'proved')

    def test_group_must_keep_operator_family(self):
        expression = node('or', leaf('a1', '='), leaf('a2', 'startswith'))
        self.assertEqual(check(expression, [row('a1','a2')], True)['verdict'], 'failed')

    def test_loss_requires_risk_and_correct_erasure(self):
        expr = node('and', leaf('a1'), node('or', leaf('b'), leaf('c')))
        rows = [row('a1'), row('b', connector='AND'), row('c', connector='OR')]
        self.assertEqual(check(expr, rows, False)['verdict'], 'failed')
        self.assertEqual(check(expr, rows, True)['verdict'], 'proved')
        self.assertEqual(check(expr, rows[:-1], True)['verdict'], 'failed')

    def test_duplicate_and_ambiguous_region(self):
        expr = node('and', leaf('a1'), leaf('a1'))
        self.assertEqual(check(expr, [row('a1')], False)['verdict'], 'proved')
        expr = node('or', node('and', leaf('a1'), leaf('b')), node('and', leaf('a1'), leaf('c')))
        self.assertEqual(check(expr, [row('a1'), row('b',connector='AND'), row('c',connector='AND')], True)['verdict'], 'unproven')

    def test_repeated_rows_have_bounded_index_work(self):
        costs=[]
        for n in (24,48):
            expr=node('and',*(leaf('a1') for _ in range(n)))
            rows=[row('a1',connector='' if i==0 else 'AND') for i in range(n)]
            result=check(expr,rows,False)
            self.assertEqual(result['verdict'],'proved')
            costs.append(result['work']['candidate_visits'])
        self.assertLessEqual(costs[1],costs[0]*3+4)

    def test_lossy_erasure_allows_whole_group_duplicate(self):
        first=leaf('a1'); first['row']['atoms']=(atom('a1'),atom('a2'))
        second=leaf('a1'); second['row']['atoms']=(atom('a1'),atom('a2'))
        expr=node('and',first,node('or',second,leaf('b')))
        result=check(expr,[row('a1','a2'),row('b',connector='OR')],True)
        self.assertEqual(result['verdict'],'proved')
