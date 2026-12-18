"""Pure projection of raw API JSON; no source expectations are consulted."""

import re
from . import contract as c
from .atoms import decode_condition, UnsupportedFlatAlternatives, UnsupportedRegexAlternatives, FIELDREF_PROFILE_ID
from .json_input import Number


def _zero(value):
    return (type(value) is int and value == 0) or (isinstance(value, Number) and value.lexeme == '0')


def _row(row, path, profile='v2', *, context):
    atoms = decode_condition(row, profile=profile, context=context)
    return {'atoms': atoms, 'negated': row['Negated'], 'connector': row['LogicalOp'], 'path': path, 'family': row['Operator']}


class UnsupportedFlatProjection(dict):
    """Opaque whole-owner facet. It is never a partial list of decoded rows.

    This JSON-safe marker retains raw pointers; exact raw rows remain in the
    authenticated native artifact. It cannot be consumed as a flat row graph.
    """
    def __init__(self, paths, row_count, reason=UnsupportedRegexAlternatives.reason):
        super().__init__(status='unsupported', reason=reason,
                         paths=paths, row_count=row_count)


def _rows(value, path, profile='v2'):
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError('conditions must be an array')
    rows = []; unsupported = []; reason = None
    for i, value_row in enumerate(value):
        row_path = f'{path}/{i}'
        try:
            row = _row(value_row, row_path, profile, context='flat')
        except UnsupportedFlatAlternatives as error:
            # Only the dedicated post-validation signal is conservative.
            # Continue checking all rows/connectors: a later error must fail.
            unsupported.append(row_path)
            reason = error.reason
        else:
            rows.append(row)
    # Preserve the prior validation order: all row payloads precede connectors.
    for i, value_row in enumerate(value):
        if value_row['LogicalOp'] not in (('',) if i == 0 else ('AND', 'OR')):
            raise ValueError('invalid flat connector')
    if unsupported:
        result = UnsupportedFlatProjection(unsupported, len(value), reason)
        if profile == FIELDREF_PROFILE_ID:
            # Contradiction-only claims, never a partial flat graph or proof.
            result['validated_claims'] = [{'atoms':row['atoms'], 'negated':row['negated'],
                                           'path':row['path']} for row in rows]
        return result
    return rows


def _expression(node, path, semantic, profile='v2'):
    fields = c.SEM_EXPR_FIELDS if semantic else c.PARSE_EXPR_FIELDS
    required = ('kind',) if semantic else fields
    c.keys(node, fields, required)
    kind_key, cond_key, child_key, threshold_key = (('kind', 'condition', 'children', 'threshold') if semantic else ('Kind', 'Condition', 'Children', 'Threshold'))
    kind = node[kind_key]
    threshold = node.get(threshold_key, 0)
    if not _zero(threshold):
        raise ValueError('threshold outside family')
    children = node.get(child_key)
    if children is None: children = []
    if not isinstance(children, list):
        raise ValueError('invalid expression children')
    condition = node.get(cond_key)
    if kind == 'condition':
        if condition is None or children:
            raise ValueError('invalid condition node')
        row = _row(condition, path + '/' + cond_key, profile, context='expression')
        if row['connector']:
            raise ValueError('expression leaf connector')
        return {'kind': 'condition', 'row': row, 'path': path}
    if kind not in ('and', 'or', 'not') or condition is not None or (len(children) != 1 if kind == 'not' else not children):
        raise ValueError('invalid expression union')
    return {'kind': kind, 'children': [_expression(x, f'{path}/{child_key}/{i}', semantic, profile) for i, x in enumerate(children)], 'path': path}


def _selector(node, path):
    c.keys(node, c.SELECTOR_FIELDS, ('operator',))
    op = node['operator']
    children = node.get('children', [])
    if not isinstance(children, list):
        raise ValueError('invalid selector children')
    if op == 'ref':
        if set(node) != {'operator', 'selector'} or type(node['selector']) is not str or not node['selector']:
            raise ValueError('invalid reference')
        return ('ref', node['selector'])
    if op == 'quantifier':
        if set(node) != {'operator', 'quantifier', 'pattern'} or node['quantifier'] not in ('1', 'all') or type(node['pattern']) is not str or not node['pattern']:
            raise ValueError('invalid quantifier')
        if not re.fullmatch(r'[A-Za-z0-9_*-]+', node['pattern']):
            raise ValueError('invalid selector pattern')
        return ('quantifier', node['quantifier'], node['pattern'])
    if op not in ('and', 'or', 'not') or set(node) != {'operator', 'children'} or (len(children) != 1 if op == 'not' else not children):
        raise ValueError('invalid selector union')
    return (op, *(_selector(x, f'{path}/children/{i}') for i, x in enumerate(children)))


def _bindings(tree, names):
    op = tree[0]
    if op == 'ref':
        if tree[1] not in names:
            raise ValueError('unbound selector')
        return {tree[1]}
    if op == 'quantifier':
        pattern = tree[2]
        matcher = re.compile('^' + re.escape(pattern).replace(r'\*', '.*') + '$')
        bound = {n for n in names if not n.startswith('_') and (pattern == 'them' or matcher.fullmatch(n))}
        if not bound:
            raise ValueError('empty selector quantifier')
        return bound
    return set().union(*(_bindings(x, names) for x in tree[1:]))


def _metadata(raw, semantic):
    result = {}
    fields = ('level', 'status', 'title', 'tags', 'scope', 'timeframe')
    for key in fields:
        rawkey = key if semantic else key.title()
        v = raw.get(rawkey, None if key in ('tags', 'scope') else '')
        if key in ('tags', 'scope'):
            v = c.strings(v)
        elif type(v) is not str:
            raise ValueError('invalid metadata string')
        result[key] = v
    if not semantic:
        for key in ('ID', 'Name'):
            if type(raw[key]) is not str:
                raise ValueError('invalid identity')
            result[key.lower()] = raw[key]
    source = raw.get('logsource' if semantic else 'LogSource')
    if source is not None:
        c.keys(source, c.LOGSOURCE_FIELDS, c.LOGSOURCE_FIELDS)
        if any(type(x) is not str for x in source.values()):
            raise ValueError('invalid logsource')
        result['logsource'] = {k.lower(): v for k, v in source.items()}
    else:
        result['logsource'] = None
    if result['scope'] or result['timeframe'] or (not semantic and result['name']):
        raise ValueError('outside-family metadata')
    return result


def _ledger(value, path='', disposition='structural', profile='v2'):
    yield path or '/', disposition
    metadata = {'LogSource','logsource','Level','level','Status','status','Title','title','ID','Name','Tags','tags','Category','Product','Service'}
    diagnostic = {'Errors','errors','Warnings','warnings'}
    defaults = {'Scope','scope','Timeframe','timeframe','GroupByFields','group_by_fields','ComputedFields','computed_fields','Commands','commands','Joins','joins','aggregations','multiple_condition_strings','ExpressionIncomplete','expression_incomplete','Threshold','threshold','ValueReference','DatePart','RequiresExpansion','PipeStage','IsComputed','SourceField','Multiline'}
    compatibility = {'Operator','Value','Alternatives','DotAll','CaseSensitive','number_text','bool_value','null_test','wildcard_value','binary_value','expansion'}
    semantic = {'Conditions','conditions','Expression','expression','Condition','condition','Kind','kind','Children','children','Field','Negated','LogicalOp','detections','name','keyword','conditions_may_lose_grouping','condition_expression','operator','selector','quantifier','pattern','tokens','value'}
    if isinstance(value, dict):
        for key, child in value.items():
            category = ('metadata' if key in metadata else 'diagnostic' if key in diagnostic else
                        'structural_default' if key in defaults else 'typed_compatibility' if key in compatibility else
                        'semantic' if key in semantic else disposition)
            if key == 'ValueReference' and profile == FIELDREF_PROFILE_ID and child:
                category = 'semantic'
            escaped = key.replace('~', '~0').replace('/', '~1')
            yield from _ledger(child, path + '/' + escaped, category, profile)
    elif isinstance(value, list):
        for i, child in enumerate(value):
            yield from _ledger(child, path + '/' + str(i), disposition, profile)


def project(raw, api, contract=None, profile='v2'):
    """Project only actual public data, returning local JSON-pointer witnesses."""
    if api not in ('ExtractConditions', 'AnalyzeQuery'):
        raise ValueError('unknown API')
    semantic = api == 'AnalyzeQuery'
    c.keys(raw, c.SEMANTIC_FIELDS if semantic else c.PARSE_FIELDS, () if semantic else c.PARSE_FIELDS)
    lower = lambda a, b: a if semantic else b
    for key in (('group_by_fields', 'GroupByFields'), ('computed_fields', 'ComputedFields'), ('commands', 'Commands'), ('joins', 'Joins'), ('errors', 'Errors'), ('aggregations', None)):
        name = lower(*key)
        if name is not None:
            value = raw.get(name)
            if name in ('computed_fields', 'ComputedFields'):
                valid = value is None or (type(value) is dict and not value)
            else:
                valid = value is None or (type(value) is list and not value)
            if not valid:
                raise ValueError('nonempty or malformed outside-family field: ' + name)
    for name in (('expression_incomplete', 'ExpressionIncomplete'), ('multiple_condition_strings', None)):
        key = lower(*name)
        if key is not None and c.flag(raw.get(key, False)):
            raise ValueError('incomplete or multiple condition strings')
    key = lower('expression', 'Expression')
    if raw.get(key) is None:
        raise ValueError('missing expression')
    expr = _expression(raw[key], '/' + key, semantic, profile)
    key = lower('conditions', 'Conditions')
    rows = _rows(raw.get(key), '/' + key, profile)
    warnings = c.strings(raw.get(lower('warnings', 'Warnings')))
    result = {'expression': expr, 'conditions': rows, 'metadata': _metadata(raw, semantic), 'warnings': warnings}
    if semantic:
        detections = raw.get('detections')
        if not isinstance(detections, list) or not detections:
            raise ValueError('missing detections')
        named = {}
        for i, det in enumerate(detections):
            c.keys(det, c.DETECTION_FIELDS, ('name', 'expression'))
            name = det['name']
            if type(name) is not str or not name or name in named:
                raise ValueError('invalid or duplicate detection name')
            if c.flag(det.get('expression_incomplete', False)):
                raise ValueError('incomplete detection')
            prefix = f'/detections/{i}'
            named[name] = {'expression': _expression(det['expression'], prefix + '/expression', True, profile),
                           'conditions': _rows(det.get('conditions'), prefix + '/conditions', profile),
                           'keyword': c.flag(det.get('keyword', False)),
                           'risk': c.flag(det.get('conditions_may_lose_grouping', False))}
        if raw.get('condition_expression') is None:
            raise ValueError('missing authored condition expression')
        selector = _selector(raw['condition_expression'], '/condition_expression')
        result.update(detections=named, selector=selector, bound_names=sorted(_bindings(selector, named)))
    result['dispositions'] = dict(_ledger(raw, profile=profile))
    return result
