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


def group(*names, family='=', negated=False):
    result=leaf(names[0],family)
    result['row'].update(atoms=tuple(atom(n) for n in names),negated=negated)
    return result


class FutureContainerTests(unittest.TestCase):
    @staticmethod
    def repeated_group(tail):
        # Independent source: ((A AND b) OR (A AND c)) AND tail.
        expression=node('and',node('or',node('and',group('a1','a2'),leaf('b')),
                                      node('and',group('a1','a2'),leaf('c'))),*tail)
        rows=[row('a1','a2'),row('b',connector='AND'),row('c',connector='AND')]
        return expression,rows

    def assert_first_duplicate_omitted(self, expression, rows):
        result=check(expression,rows,True)
        self.assertEqual((result['verdict'],result['reason']),('proved','declared_erasure'))
        self.assertEqual(result['dedup_certificates'][0]['omitted_position'],2)
        self.assertEqual(result['dedup_certificates'][0]['earlier_flat_pointer'],'/flat')
        return result

    def test_partial_future_container_cannot_consume_repeated_whole_group(self):
        expression,rows=self.repeated_group([leaf('a1')])
        self.assert_first_duplicate_omitted(expression,rows+[row('a1',connector='AND')])

    def test_future_members_split_between_rows_cannot_split_duplicate(self):
        expression,rows=self.repeated_group([leaf('a1'),leaf('a2')])
        self.assert_first_duplicate_omitted(expression,rows+[row('a1',connector='AND'),row('a2',connector='AND')])

    def test_future_container_requires_same_sign_and_family(self):
        for name,tail,last in (
            ('sign',group('a1','a2',negated=True),row('a1','a2',connector='AND',negated=True)),
            ('family',group('a1','a2',family='startswith'),row('a1','a2',connector='AND',family='startswith')),
        ):
            with self.subTest(name=name):
                expression,rows=self.repeated_group([tail])
                self.assert_first_duplicate_omitted(expression,rows+[last])

    def test_future_positive_superset_cannot_cross_actual_or_region(self):
        expression,rows=self.repeated_group([group('a1','a2','a3')])
        self.assert_first_duplicate_omitted(expression,rows+[row('a1','a2','a3',connector='AND')])

    def test_negative_duplicate_cannot_join_future_existing_superset(self):
        expression=node('and',node('not',node('or',node('and',leaf('a1'),leaf('b')),
                                                            node('and',leaf('a1'),leaf('c')))),
                              group('a1','a2',negated=True))
        rows=[row('a1',negated=True),row('b',connector='OR',negated=True),
              row('c',connector='OR',negated=True),row('a1','a2',connector='AND',negated=True)]
        self.assert_first_duplicate_omitted(expression,rows)

    def test_possible_whole_positive_consumer_remains_unproven(self):
        expression=node('and',group('a1','a2'),node('or',group('a1','a2'),leaf('b'),leaf('a3')))
        rows=[row('a1','a2'),row('b',connector='OR'),row('a1','a2','a3',connector='OR')]
        result=check(expression,rows,True)
        self.assertEqual((result['verdict'],result['reason']),('unproven','ambiguous_dedup'))

    def test_possible_exact_negative_consumer_remains_unproven(self):
        expression=node('and',group('a1',negated=True),node('or',group('a1',negated=True),leaf('b')),group('a1',negated=True))
        rows=[row('a1',negated=True),row('b',connector='OR'),row('a1',connector='AND',negated=True)]
        self.assertEqual(check(expression,rows,True)['reason'],'ambiguous_dedup')

    def test_current_superset_guard_stays_conservative(self):
        expression=node('and',node('or',node('and',leaf('a1'),leaf('b')),leaf('a1'),leaf('a2')),leaf('t'))
        rows=[row('a1'),row('b',connector='AND'),row('a1','a2',connector='OR'),row('t',connector='AND')]
        result=check(expression,rows,True)
        self.assertEqual((result['verdict'],result['reason']),('unproven','ambiguous_dedup'))

    def test_omission_still_checks_risk_connectors_and_distinct_rows(self):
        expression,rows=self.repeated_group([leaf('a1')])
        complete=rows+[row('a1',connector='AND')]
        self.assertEqual(check(expression,complete,False)['reason'],'missing_grouping_risk')
        wrong_connector=[*rows[:2],row('c',connector='OR'),complete[-1]]
        self.assertEqual(check(expression,wrong_connector,True)['reason'],'trace_connector')
        self.assertEqual(check(expression,rows,True)['reason'],'distinct_predicate_missing')

    def test_omission_cannot_excuse_changed_signed_typed_group(self):
        expression,rows=self.repeated_group([leaf('a1')])
        for changed in (row('a1'),row('a1','a3'),row('A1','a2'),
                        row('a1','a2',family='startswith'),row('a1','a2',negated=True)):
            with self.subTest(changed=changed):
                self.assertNotEqual(check(expression,[changed,*rows[1:],row('a1',connector='AND')],True)['verdict'],'proved')

    def test_repeated_duplicates_cache_region_query_without_suffix_scans(self):
        costs=[]
        for n in (24,48):
            repeated=[]
            for i in range(n):repeated.extend((group('a1','a2'),leaf('b'+str(i))))
            unrelated=[leaf('u'+str(i)) for i in range(n)]
            expression=node('and',group('a1','a2'),node('or',*repeated),*unrelated,leaf('a1'))
            rows=[row('a1','a2')]+[row('b'+str(i),connector='OR') for i in range(n)]
            rows += [row('u'+str(i),connector='AND') for i in range(n)]+[row('a1',connector='AND')]
            result=check(expression,rows,True)
            self.assertEqual(result['verdict'],'proved')
            self.assertEqual(len(result['dedup_certificates']),n)
            work=result['work'];self.assertLessEqual(work['peak_future_cache_entries'],1)
            self.assertGreaterEqual(work['future_cache_hits'],n-1)
            self.assertLessEqual(work['future_candidate_visits'],1)
            self.assertLessEqual(work['future_index_entries'],3*n+5)
            costs.append(work['future_index_entries']+work['future_membership_tests'])
        self.assertLessEqual(costs[1],costs[0]*2+4)

    def test_future_metrics_do_not_change_lossless_or_invalid_work(self):
        # Indexing belongs only to the declared-erasure route; preserve old
        # lossless/invalid witnesses instead of adding unrelated zero counters.
        for result in (check(leaf('a1'),[row('a1')],False),check(leaf('a1'),[],False)):
            with self.subTest(reason=result['reason']):
                self.assertFalse(any('future' in name for name in result['work']))
