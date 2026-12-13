"""Closed public JSON schemas for the first Sigma family."""

PARSE_FIELDS = frozenset('Conditions Expression ExpressionIncomplete GroupByFields ComputedFields Commands Joins Errors Warnings LogSource Level Status Title ID Name Tags Scope Timeframe'.split())
SEMANTIC_FIELDS = frozenset('conditions expression expression_incomplete condition_expression detections group_by_fields computed_fields commands joins errors warnings logsource level status title tags scope timeframe aggregations multiple_condition_strings'.split())
DETECTION_FIELDS = frozenset('name conditions expression expression_incomplete conditions_may_lose_grouping keyword'.split())
PARSE_EXPR_FIELDS = frozenset('Kind Condition Children Threshold'.split())
SEM_EXPR_FIELDS = frozenset('kind condition children threshold'.split())
SELECTOR_FIELDS = frozenset('operator selector quantifier pattern children'.split())
LOGSOURCE_FIELDS = frozenset(('Category', 'Product', 'Service'))


def keys(obj, allowed, required=()):
    if not isinstance(obj, dict) or set(obj) - allowed or not set(required) <= set(obj):
        raise ValueError('unknown or missing object fields')


def empty(value):
    return value is None or value == [] or value == {} or value == ''


def strings(value):
    if value is None:
        return []
    if not isinstance(value, list) or any(type(v) is not str for v in value):
        raise ValueError('expected string array')
    return value


def flag(value):
    if type(value) is not bool:
        raise ValueError('expected boolean')
    return value


WRAPPER_FIELDS = frozenset('case_id api input_sha256 parser_revision errors expression_incomplete expression_present condition_count internal_failure consumption correctness expectation_id evidence_refs raw_result'.split())


def validate_wrapper(row):
    """Closed exact-type wrapper validation before identity or status access."""
    from .json_input import Number
    keys(row, WRAPPER_FIELDS, WRAPPER_FIELDS)
    for key in ('case_id', 'api', 'input_sha256', 'parser_revision'):
        if type(row[key]) is not str or not row[key]: raise ValueError('invalid wrapper ' + key)
    for key in ('expression_incomplete', 'expression_present', 'internal_failure'):
        if type(row[key]) is not bool: raise ValueError('invalid wrapper ' + key)
    count = row['condition_count']
    valid_count = type(count) is int and count >= 0
    if isinstance(count, Number):
        token = count.lexeme
        valid_count = token == '0' or (token.isascii() and token.isdecimal() and not token.startswith('0'))
    if not valid_count: raise ValueError('invalid wrapper condition_count')
    for key in ('errors', 'evidence_refs'):
        if type(row[key]) is not list or any(type(item) is not str for item in row[key]):
            raise ValueError('invalid wrapper ' + key)
    if type(row['consumption']) is not str or row['consumption'] != 'unverified':
        raise ValueError('invalid wrapper consumption')
    if type(row['correctness']) is not str or row['correctness'] not in ('unverified', 'failed'):
        raise ValueError('invalid wrapper correctness')
    if row['expectation_id'] is not None and type(row['expectation_id']) is not str:
        raise ValueError('invalid wrapper expectation_id')
    if not isinstance(row['raw_result'], dict): raise ValueError('invalid wrapper raw_result')
