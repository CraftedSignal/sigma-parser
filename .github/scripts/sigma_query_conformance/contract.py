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
