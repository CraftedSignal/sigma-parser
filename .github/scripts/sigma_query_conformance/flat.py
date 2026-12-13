"""Check flat projections against their owning expression's region trace."""

from collections import Counter, defaultdict, deque
import heapq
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
    """Check complete-row witnesses, retaining indexed region work counters."""
    if type(risk) is not bool: raise ValueError('risk must be Boolean')
    try:
        lossless = canonical(graph(expression)) == canonical(_flat_graph(rows))
    except (ValueError, TypeError):
        return {'verdict':'failed', 'reason':'invalid_graph', 'pointers':[], 'work':{'candidate_visits':0}}
    # Expanded rows are allowed only for a separately established lossless
    # graph. Erasure witnesses must retain complete original containers.
    trace = _trace(expression, lossless)
    postings = defaultdict(deque)
    regions = defaultdict(set)
    for i, item in enumerate(trace):
        for atom in set(item['atoms']):
            key = (item['negated'], item['family'], atom)
            postings[(item['region'], *key)].append(i)
            regions[key].add(item['region'])
    used = set(); assignments = []; caches = {}; candidate_visits = 0

    def active(region, key, row_atoms):
        nonlocal candidate_visits
        chosen = set()
        for atom in row_atoms:
            posting = postings[(region, *key, atom)]
            while posting and posting[0] in used:
                posting.popleft(); candidate_visits += 1
            if not posting:
                regions[(*key, atom)].discard(region)
                return None
            idx = posting[0]
            # A compacted source container is indivisible in an erasure trace.
            if not set(trace[idx]['atoms']).issubset(row_atoms): return None
            chosen.add(idx)
        if key[0] and len(row_atoms) > 1:
            if len(chosen) != 1: return None
            item = trace[next(iter(chosen))]
            if not item['existing_group'] or set(item['atoms']) != row_atoms: return None
        return sorted(chosen)

    def candidates(key, atoms):
        nonlocal candidate_visits
        group_key = (*key, frozenset(atoms))
        if group_key not in caches:
            lists = [regions[(*key, atom)] for atom in atoms]
            smallest = min(lists, key=len)
            heap = []
            for region in smallest:
                candidate_visits += 1
                if all(region in group for group in lists):
                    indices = active(region, key, atoms)
                    if indices: heapq.heappush(heap, (indices[0], region))
            caches[group_key] = heap
        return caches[group_key]

    def pop_active(heap, key, atoms):
        nonlocal candidate_visits
        while heap:
            position, region = heapq.heappop(heap); candidate_visits += 1
            indices = active(region, key, atoms)
            if indices is None: continue
            if indices[0] != position:
                heapq.heappush(heap, (indices[0], region)); continue
            return position, region, indices
        return None

    def result(verdict, reason, pointers=(), **extra):
        return {'verdict':verdict, 'reason':reason, 'pointers':sorted(set(pointers)),
                'work':{'candidate_visits':candidate_visits, 'trace_rows':len(trace)}, **extra}

    future = Counter(atom for row in rows for atom in set(row['atoms']))
    for row in rows:
        atoms = frozenset(row['atoms'])
        for atom in atoms: future[atom] -= 1
        if not atoms: return result('failed','empty_row',[row['path']])
        if len(atoms) > 1 and not _compatible(tuple(atoms)):
            return result('failed','incompatible_group',[row['path']])
        key = (row['negated'], row['family'])
        heap = candidates(key, atoms)
        choice = pop_active(heap, key, atoms)
        if choice is None: return result('failed','unmatched_or_cross_region',[row['path']])
        if not lossless:
            other = pop_active(heap, key, atoms)
            if other is not None:
                equivalent_whole_rows = (len(atoms) > 1 and len(choice[2]) == len(other[2]) == 1 and
                    trace[choice[0]]['existing_group'] and trace[other[0]]['existing_group'] and
                    frozenset(trace[choice[0]]['atoms']) == atoms and
                    frozenset(trace[other[0]]['atoms']) == atoms and
                    not any(future[a] for a in atoms))
                if not equivalent_whole_rows:
                    pointers = [trace[choice[0]]['path'], trace[other[0]]['path'], row['path']]
                    return result('unproven','ambiguous_region_assignment',pointers)
        position, region, indices = choice
        used.update(indices)
        # The region may still contain further occurrences of this same group.
        heapq.heappush(heap, (position, region))
        assignments.append((position, row))
    seen = set()
    for i, item in enumerate(trace):
        key = (item['negated'], item['family'], frozenset(item['atoms']))
        if i not in used and key not in seen:
            return result('failed','distinct_predicate_missing',[item['path']])
        seen.add(key)
    if any(a[0] >= b[0] for a,b in zip(assignments, assignments[1:])) and not lossless:
        return result('failed','trace_order')
    if not lossless:
        for i, (position, row) in enumerate(assignments):
            if row['connector'] != ('' if i == 0 else trace[position]['connector']):
                return result('failed','trace_connector',[row['path']])
        if not risk: return result('failed','missing_grouping_risk')
    connectors = {item['connector'] for item in trace if item['connector']}
    mixed_dedup = len(used) < len(trace) and connectors == {'AND','OR'}
    if mixed_dedup and not risk: return result('failed','missing_grouping_risk')
    return result('proved', 'lossless' if lossless else 'declared_erasure',
                  risk_possible=_structural_risk(expression) or mixed_dedup)
