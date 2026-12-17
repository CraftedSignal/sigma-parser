"""Check flat projections against their owning expression's region trace."""

from collections import Counter, defaultdict, deque
from .boolean import canonical


def _row_graph(row):
    atoms = [('atom', atom) for atom in row['atoms']]
    if not atoms:
        raise ValueError('empty condition')
    group = atoms[0] if len(atoms) == 1 else ('or', *atoms)
    return ('not', group) if row['negated'] else group


def graph(node):
    if node['kind'] == 'condition':
        return _row_graph(node['row'])
    return (node['kind'], *(graph(child) for child in node['children']))


def _flat_graph(rows):
    if not rows:
        raise ValueError('empty flat projection')
    terms = []
    current = [_row_graph(rows[0])]
    for row in rows[1:]:
        if row['connector'] == 'AND':
            current.append(_row_graph(row))
        elif row['connector'] == 'OR':
            terms.append(current[0] if len(current) == 1 else ('and', *current))
            current = [_row_graph(row)]
        else:
            raise ValueError('invalid flat connector')
    terms.append(current[0] if len(current) == 1 else ('and', *current))
    return terms[0] if len(terms) == 1 else ('or', *terms)


def _trace(root, expand_groups):
    """Ordered NNF rows with original OR-region and NOT/AND barriers."""
    result = []
    next_region = [0]
    def fresh():
        next_region[0] += 1
        return next_region[0]
    def walk(node, negative, region, connector):
        kind = node['kind']
        if kind == 'condition':
            row = node['row']
            sign = negative != row['negated']
            local_region = region if region is not None else fresh()
            if expand_groups and not sign and len(row['atoms']) > 1:
                for i, atom in enumerate(row['atoms']):
                    result.append({'atoms': (atom,), 'negated': False, 'connector': connector if i == 0 else 'OR',
                                   'region': local_region, 'path': row['path'] + '/Alternatives/' + str(i),
                                   'family': row['family'], 'existing_group': False})
            else:
                result.append({'atoms': row['atoms'], 'negated': sign, 'connector': connector,
                               'region': local_region, 'path': row['path'], 'family': row['family'],
                               'existing_group': len(row['atoms']) > 1})
            return
        if kind == 'not':
            walk(node['children'][0], not negative, None, connector)
            return
        effective = ({'and': 'or', 'or': 'and'}[kind] if negative else kind)
        pure_or = kind == 'or' and not negative
        here = region if pure_or and region is not None else (fresh() if pure_or else None)
        for i, child in enumerate(node['children']):
            walk(child, negative, here, connector if i == 0 else effective.upper())
    walk(root, False, None, '')
    return result


def _compatible(atoms):
    if not atoms or any(a[0] != 'string_match' for a in atoms):
        return False
    return all((a[1], a[3]) == (atoms[0][1], atoms[0][3]) for a in atoms)


def _structural_risk(node, parent=None, negative=False):
    kind = node['kind']
    if kind == 'condition': return False
    if kind == 'not': return _structural_risk(node['children'][0], parent, not negative)
    effective = ({'and': 'or', 'or': 'and'}[kind] if negative else kind)
    return (parent is not None and parent != effective) or any(_structural_risk(x, effective, negative) for x in node['children'])


def check(expression, rows, risk):
    """Use streamed lossless region witnesses or whole-row erasure certificates."""
    if type(risk) is not bool: raise ValueError('risk must be Boolean')
    work = {'candidate_visits':0, 'candidate_regions':0, 'membership_tests':0,
            'posting_advances':0, 'inspected_containers':0, 'certificate_members':0,
            'peak_cache_entries':0, 'peak_witness_entries':0}
    structural_risk = _structural_risk(expression)
    def result(verdict, reason, pointers=(), **extra):
        if 'risk_possible' not in extra: extra['risk_possible'] = True if structural_risk else None
        return {'verdict':verdict, 'reason':reason, 'pointers':sorted(set(pointers)), 'work':dict(work), **extra}
    try:
        lossless = canonical(graph(expression)) == canonical(_flat_graph(rows))
    except (ValueError, TypeError): return result('failed','invalid_graph')
    trace = _trace(expression, False)
    work['trace_rows'] = len(trace)
    def key(item):
        return (item['negated'], item['family'], frozenset(item['atoms']))
    postings = defaultdict(deque)
    region_sets = defaultdict(set)
    region_lists = defaultdict(list)
    exact = defaultdict(list)
    for i, item in enumerate(trace):
        exact[key(item)].append(i)
        for atom in set(item['atoms']):
            index = (item['region'], item['negated'], item['family'], atom)
            postings[index].append(i)
            member_key = (item['negated'],item['family'],atom)
            if item['region'] not in region_sets[member_key]:
                region_sets[member_key].add(item['region'])
                region_lists[member_key].append(item['region'])
    # Lists are immutable throughout streamed membership tests.
    cache = {}
    def group_valid(row):
        ordered_atoms = tuple(dict.fromkeys(row['atoms'])); atoms = frozenset(ordered_atoms); group = key(row)
        if group in cache: return cache[group][:2]
        if not atoms or (len(atoms)>1 and not _compatible(tuple(atoms))):
            answer = (False, None)
        elif row['negated'] and len(atoms)>1:
            entries = exact.get(group, ())
            answer = (bool(entries), trace[entries[0]]['path'] if entries else None)
        else:
            lists = [region_lists.get((row['negated'],row['family'],a), ()) for a in ordered_atoms]
            smallest = min(lists, key=len)
            witness = None
            for region in smallest:
                work['candidate_regions'] += 1; work['candidate_visits'] += 1
                ok = True
                for atom in ordered_atoms:
                    work['membership_tests'] += 1
                    if region not in region_sets[(row['negated'],row['family'],atom)]:
                        ok = False; break
                if ok:
                    witness = trace[postings[(region,row['negated'],row['family'],ordered_atoms[0])][0]]['path']
                    break
            answer = (witness is not None, witness)
        cache[group] = (*answer, row['path'])
        work['peak_cache_entries'] = max(work['peak_cache_entries'], len(cache))
        work['peak_witness_entries'] = max(work['peak_witness_entries'], len(cache))
        return answer
    if lossless:
        for row in rows:
            valid, witness = group_valid(row)
            if not valid: return result('failed','unmatched_or_cross_region',[row['path']])
        source_counts = Counter(key(item) for item in trace)
        output_counts = Counter(key(row) for row in rows)
        output_atoms = Counter((row['negated'],row['family'],atom) for row in rows for atom in set(row['atoms']))
        connectors = {item['connector'] for item in trace if item['connector']}
        mixed_dedup = connectors == {'AND','OR'} and any(count > 1 and (output_atoms[(k[0],k[1],next(iter(k[2])))] if len(k[2]) == 1 else output_counts[k]) < count for k,count in source_counts.items())
        if mixed_dedup and not risk: return result('failed','missing_grouping_risk')
        return result('proved','lossless',risk_possible=_structural_risk(expression) or mixed_dedup,
                      region_witnesses=[{'flat_pointer':flat, 'region_pointer':witness} for valid,witness,flat in cache.values()])

    # A duplicate is only ambiguous when a later row might consume its WHOLE
    # container. Index output rows once; cache the last potential consumer for
    # each source region and signed typed whole key. Query positions increase,
    # so a cached last position is sufficient without rescanning suffixes.
    work.update(future_index_entries=0, future_candidate_visits=0,
                future_membership_tests=0, future_cache_hits=0,
                peak_future_cache_entries=0)
    output_postings = defaultdict(list)
    output_keys = [key(row) for row in rows]
    last_exact = {}
    for index, group in enumerate(output_keys):
        last_exact[group] = index
        for atom in group[2]:
            output_postings[(group[0], group[1], atom)].append(index)
            work['future_index_entries'] += 1
    future_cache = {}
    def potential_future_consumer(item, row_index):
        group = key(item)
        if item['negated']:
            # Independent negative containers cannot form a new NOT(OR).
            return last_exact.get(group, -1) > row_index
        cache_key = (item['region'], group)
        if cache_key in future_cache:
            work['future_cache_hits'] += 1
            return future_cache[cache_key] > row_index
        lists = [output_postings.get((group[0], group[1], atom), ()) for atom in group[2]]
        last = -1
        for index in reversed(min(lists, key=len)):
            if index <= row_index: break
            work['future_candidate_visits'] += 1
            target = output_keys[index][2]
            work['future_membership_tests'] += len(group[2])
            if not group[2].issubset(target): continue
            work['future_membership_tests'] += len(target)
            if len(target) > 1 and not _compatible(tuple(target)): continue
            # Whole-set overlap is still insufficient across an AND/NOT
            # barrier: every target atom must inhabit this actual OR region.
            valid = True
            for atom in target:
                work['future_membership_tests'] += 1
                if item['region'] not in region_sets.get((group[0], group[1], atom), ()):
                    valid = False; break
            if valid:
                last = index; break
        future_cache[cache_key] = last
        work['peak_future_cache_entries'] = max(work['peak_future_cache_entries'], len(future_cache))
        return last > row_index

    used = [False] * len(trace); cursor = 0; completed = {}; certificates = []
    future = Counter(atom for row in rows for atom in set(row['atoms']))
    omitted = []
    def advance_cursor():
        nonlocal cursor
        while cursor < len(trace) and used[cursor]: cursor += 1
    def impossible(container, target):
        # If omitted members cannot occur in this or any later flat row,
        # splitting this whole group is a definite loss.
        return any(atom not in target and future[atom] == 0 for atom in container['atoms'])
    for row_index, row in enumerate(rows):
        target = frozenset(row['atoms'])
        for atom in target: future[atom] -= 1
        if not target or (len(target)>1 and not _compatible(tuple(target))):
            return result('failed','incompatible_group',[row['path']])
        advance_cursor()
        while cursor < len(trace):
            first = trace[cursor]; first_key = key(first)
            compatible = (first['negated'] == row['negated'] and first['family'] == row['family'] and set(first['atoms']).issubset(target))
            if compatible: break
            if first_key in completed:
                earlier = completed[first_key]
                if potential_future_consumer(first, row_index):
                    return result('unproven','ambiguous_dedup',[first['path'],earlier['flat_pointer']])
                used[cursor] = True; omitted.append((cursor,earlier)); work['peak_witness_entries'] = max(work['peak_witness_entries'],work['certificate_members'] + len(omitted)); advance_cursor(); continue
            if impossible(first,target): return result('failed','distinct_predicate_missing',[first['path'],row['path']])
            return result('unproven','conflicting_container',[first['path'],row['path']])
        if cursor == len(trace): return result('failed','unmatched_or_cross_region',[row['path']])
        first = trace[cursor]; group_key = key(first)
        if group_key in completed and frozenset(first['atoms']) != target:
            return result('unproven','ambiguous_dedup',[first['path'],row['path']])
        if row['negated'] and len(target)>1 and (not first['existing_group'] or frozenset(first['atoms']) != target):
            return result('failed','negated_container_mismatch',[first['path'],row['path']])
        selected = {cursor}; selected_order = [cursor]; covered = set(first['atoms']); region = first['region']
        work['inspected_containers'] += 1
        # First occupied position fixes region. Each queue is monotone and
        # selected entries may be discarded because failure ends this check.
        for atom in row['atoms']:
            if atom in covered: continue
            queue = postings.get((region,row['negated'],row['family'],atom))
            if queue is None: return result('failed','unmatched_or_cross_region',[row['path']])
            while queue and (used[queue[0]] or queue[0] in selected):
                queue.popleft(); work['posting_advances'] += 1
            if not queue: return result('failed','unmatched_or_cross_region',[row['path']])
            index = queue[0]; item = trace[index]; work['inspected_containers'] += 1
            if not set(item['atoms']).issubset(target):
                if impossible(item,target): return result('failed','distinct_predicate_missing',[item['path'],row['path']])
                return result('unproven','conflicting_container',[item['path'],row['path']])
            if item['negated'] or item['region'] != region:
                return result('failed','unmatched_or_cross_region',[item['path'],row['path']])
            selected.add(index); selected_order.append(index); covered.update(item['atoms'])
        if covered != set(target): return result('failed','distinct_predicate_missing',[row['path']])
        position = cursor
        if row['connector'] != ('' if row_index == 0 else trace[position]['connector']):
            return result('failed','trace_connector',[row['path']])
        for index in selected: used[index] = True
        cert = {'flat_pointer':row['path'], 'first_position':position, 'container_positions':selected_order,
                'connector':row['connector'], 'region':region,
                'signed_typed_key':{'negated':row['negated'],'family':row['family'],'atoms':row['atoms']}}
        completed.setdefault(key(row), cert); certificates.append(cert)
        work['certificate_members'] += len(selected)
        work['peak_witness_entries'] = max(work['peak_witness_entries'],work['certificate_members'] + len(omitted))
    advance_cursor()
    while cursor < len(trace):
        item = trace[cursor]; witness = completed.get(key(item))
        if witness is None: return result('failed','distinct_predicate_missing',[item['path']])
        used[cursor] = True; omitted.append((cursor,witness)); work['peak_witness_entries'] = max(work['peak_witness_entries'],work['certificate_members'] + len(omitted)); advance_cursor()
    connectors = {item['connector'] for item in trace if item['connector']}
    mixed_dedup = bool(omitted) and connectors == {'AND','OR'}
    if not risk: return result('failed','missing_grouping_risk')
    return result('proved','declared_erasure',risk_possible=_structural_risk(expression) or mixed_dedup,
                  certificates=certificates,
                  dedup_certificates=[{'omitted_position':i, 'omitted_pointer':trace[i]['path'], 'earlier_flat_pointer':c['flat_pointer']} for i,c in omitted])
