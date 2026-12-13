"""Check flat projections against their owning expression's region trace."""

from collections import defaultdict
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


def _trace(root):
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
            if not sign and len(row['atoms']) > 1:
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
    """Return proved, failed or unproven, retaining local trace pointers."""
    if type(risk) is not bool:
        raise ValueError('risk must be Boolean')
    trace = _trace(expression)
    try:
        lossless = canonical(graph(expression)) == canonical(_flat_graph(rows))
    except (ValueError, TypeError):
        return {'verdict': 'failed', 'reason': 'invalid_graph', 'pointers': []}
    postings = defaultdict(list)
    for i, item in enumerate(trace):
        for a in set(item['atoms']):
            postings[(item['region'], item['negated'], item['family'], a)].append(i)
    regions = defaultdict(set)
    for region, negated, family, atom in postings:
        regions[(negated, family, atom)].add(region)
    used = set()
    assignments = []
    ambiguous = []
    for row in rows:
        atoms = tuple(dict.fromkeys(row['atoms']))
        if not atoms:
            return {'verdict': 'failed', 'reason': 'empty_row', 'pointers': [row['path']]}
        if len(atoms) > 1 and not _compatible(atoms):
            return {'verdict': 'failed', 'reason': 'incompatible_group', 'pointers': [row['path']]}
        candidate_regions = None
        for atom in atoms:
            options = regions.get((row['negated'], row['family'], atom), set())
            candidate_regions = options.copy() if candidate_regions is None else candidate_regions & options
        choices = []
        for region in sorted(candidate_regions or ()):
            indices = []
            for atom in atoms:
                available = [i for i in postings[(region, row['negated'], row['family'], atom)] if i not in used]
                if not available:
                    break
                indices.append(available[0])
            else:
                indices = sorted(set(indices))
                # Negated alternatives may only retain an original whole group.
                if row['negated'] and len(atoms) > 1 and not (len(indices) == 1 and trace[indices[0]]['existing_group'] and set(trace[indices[0]]['atoms']) == set(atoms)):
                    continue
                if any(trace[i]['existing_group'] and set(trace[i]['atoms']) != set(atoms) for i in indices):
                    continue
                choices.append(indices)
        if not choices:
            if ambiguous:
                return {'verdict': 'unproven', 'reason': 'ambiguous_region_assignment', 'pointers': sorted(set(ambiguous + [row['path']]))}
            return {'verdict': 'failed', 'reason': 'unmatched_or_cross_region', 'pointers': [row['path']]}
        if len(choices) > 1:
            ambiguous.extend(trace[i]['path'] for choice in choices for i in choice)
        selected = min(choices, key=lambda x: x[0])
        used.update(selected)
        assignments.append((selected[0], row))
    # Unused occurrences must be exact signed duplicates of an earlier row.
    seen = set()
    for i, item in enumerate(trace):
        key = (item['negated'], item['family'], tuple(item['atoms']))
        if i not in used and key not in seen:
            return {'verdict': 'failed', 'reason': 'distinct_predicate_missing', 'pointers': [item['path']]}
        seen.add(key)
    if ambiguous and not lossless:
        return {'verdict': 'unproven', 'reason': 'ambiguous_region_assignment', 'pointers': sorted(set(ambiguous))}
    if any(a[0] >= b[0] for a, b in zip(assignments, assignments[1:])):
        if not lossless:
            return {'verdict': 'failed', 'reason': 'trace_order', 'pointers': []}
    if not lossless:
        for i, (position, row) in enumerate(assignments):
            if row['connector'] != ('' if i == 0 else trace[position]['connector']):
                return {'verdict': 'failed', 'reason': 'trace_connector', 'pointers': [row['path']]}
        if not risk:
            return {'verdict': 'failed', 'reason': 'missing_grouping_risk', 'pointers': []}
    connectors = {item['connector'] for item in trace if item['connector']}
    mixed_dedup = len(used) < len(trace) and connectors == {'AND', 'OR'}
    if mixed_dedup and not risk:
        return {'verdict': 'failed', 'reason': 'missing_grouping_risk', 'pointers': []}
    return {'verdict': 'proved', 'reason': 'lossless' if lossless else 'declared_erasure', 'pointers': [], 'risk_possible': _structural_risk(expression) or mixed_dedup}
