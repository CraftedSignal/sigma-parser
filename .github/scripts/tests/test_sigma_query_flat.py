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
        expr = node('or', node('and', leaf('a1'), leaf('b')), node('and', leaf('a1'), leaf('a2')))
        self.assertEqual(check(expr, [row('a1'), row('b',connector='AND'), row('a1','a2',connector='AND')], True)['verdict'], 'unproven')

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

    def test_new_compaction_must_not_erase_singleton(self):
        expression=node('and',node('or',leaf('a1'),leaf('a2')),leaf('a1'))
        self.assertEqual(check(expression,[row('a1','a2')],True)['verdict'],'failed')
        self.assertEqual(check(expression,[row('a1','a2'),row('a1',connector='AND')],False)['verdict'],'proved')

    def test_streaming_indexes_have_bounded_retention(self):
        expr=node('or',*(leaf('a'+str(i)) for i in range(30)))
        rows=[row('a'+str(i),connector='' if i==0 else 'OR') for i in range(30)]
        result=check(expr,rows,False)
        self.assertEqual(result['verdict'],'proved')
        self.assertLessEqual(result['work']['peak_cache_entries'],len(rows))
        self.assertIn('membership_tests',result['work'])

    def test_lossy_trace_work_and_certificates_scale_with_input(self):
        work=[]
        for n in (12,24):
            children=[leaf('a0')]; rows=[row('a0')]
            for i in range(n):
                b='b'+str(i); c='c'+str(i)
                children.append(node('or',leaf(b),leaf(c)))
                rows.extend((row(b,connector='AND'),row(c,connector='OR')))
            result=check(node('and',*children),rows,True)
            self.assertEqual(result['verdict'],'proved')
            self.assertEqual(result['reason'],'declared_erasure')
            self.assertEqual(result['work']['certificate_members'],len(rows))
            self.assertLessEqual(result['work']['peak_witness_entries'],len(rows))
            work.append(result['work']['inspected_containers'])
        self.assertLessEqual(work[1],work[0]*2+1)

    def test_lossless_distinct_groups_retain_only_one_witness_each(self):
        names=['a'+str(i) for i in range(60)]
        expression=node('or',*(leaf(name) for name in names))
        rows=[row(names[i],names[i+1],connector='' if i==0 else 'OR') for i in range(0,len(names),2)]
        result=check(expression,rows,False)
        self.assertEqual(result['verdict'],'proved')
        self.assertEqual(result['work']['peak_cache_entries'],len(rows))
        self.assertEqual(result['work']['peak_witness_entries'],len(rows))
        self.assertEqual(len(result['region_witnesses']),len(rows))
        self.assertGreater(result['work']['membership_tests'],0)

    def test_exact_singleton_dedup_across_regions(self):
        expression=node('or',node('and',leaf('t'),leaf('a')),node('and',leaf('t'),leaf('b')))
        rows=[row('t'),row('a',connector='AND'),row('b',connector='AND')]
        self.assertEqual(check(expression,rows,True)['verdict'],'proved')
        self.assertEqual(check(expression,rows,False)['verdict'],'failed')
        wrong=[row('t'),row('a',connector='AND'),row('x',connector='AND')]
        self.assertNotEqual(check(expression,wrong,True)['verdict'],'proved')
