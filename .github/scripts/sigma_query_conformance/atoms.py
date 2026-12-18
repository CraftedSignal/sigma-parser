"""Typed atomic predicate helpers."""


def normalize_tokens(tokens):
    """Normalize only language-preserving wildcard token transformations."""
    if not isinstance(tokens, list):
        raise ValueError('tokens must be a list')
    result = []
    literals = []

    def flush():
        if literals:
            result.append(('literal', ''.join(literals)))
            literals.clear()

    for token in tokens:
        if not isinstance(token, dict) or set(token) - {'kind', 'value'}:
            raise ValueError('invalid token object')
        kind = token.get('kind')
        value = token.get('value', '')
        if type(value) is not str:
            raise ValueError('invalid token value')
        if kind == 'literal':
            if value:
                literals.append(value)
        elif kind in ('star', 'any') and not value:
            flush()
            if kind != 'star' or not result or result[-1] != ('star',):
                result.append((kind,))
        else:
            raise ValueError('invalid token kind or value')
    flush()
    return tuple(result)


def _decimal_integer(text):
    """Normalize a JSON decimal to this family's exact 0..9999999999 domain."""
    import re
    if type(text) is not str:
        raise ValueError('invalid numeric operand')
    match = re.fullmatch(r'(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?)([0-9]+))?', text)
    if not match: raise ValueError('invalid numeric operand')
    integer, fraction, sign, exponent = match.groups()
    fraction = fraction or ''
    digits = (integer + fraction).lstrip('0')
    if not digits: return '0'
    stripped = digits.rstrip('0')
    trailing = len(digits) - len(stripped)
    exponent = (exponent or '0').lstrip('0') or '0'
    # Any exponent beyond the number of input digits plus the source-domain
    # width is provably fractional or out of range; avoid huge-int parsing.
    bound = len(integer) + len(fraction) + 10
    bound_text = str(bound)
    if len(exponent) > len(bound_text) or (len(exponent) == len(bound_text) and exponent > bound_text):
        raise ValueError('numeric operand outside family')
    adjustment = int(exponent)
    if sign == '-': adjustment = -adjustment
    scale = adjustment - len(fraction) + trailing
    if scale < 0 or len(stripped) + scale > 10:
        raise ValueError('numeric operand outside family')
    return stripped + ('0' * scale)


_REQUIRED = {'Field', 'Operator', 'Value', 'ValueReference', 'Negated',
             'CaseSensitive', 'Multiline', 'DotAll', 'DatePart',
             'RequiresExpansion', 'PipeStage', 'LogicalOp', 'Alternatives',
             'IsComputed', 'SourceField'}
_OPTIONAL = {'number_text', 'bool_value', 'null_test', 'wildcard_value',
             'binary_value', 'expansion'}

# Finite profiles stay unadmitted; production roles have separate readers/context.
FIELDREF_PROFILE_ID = 'fieldref_finite_v6'
FIELDREF_PRODUCTION_PROFILE_ID = 'fieldref_v6'
FIELDREF_PROFILES = (FIELDREF_PROFILE_ID, FIELDREF_PRODUCTION_PROFILE_ID)
CIDR_PROFILE_ID = 'cidr_finite_v5'
CIDR_PRODUCTION_PROFILE_ID = 'cidr_v5'
CIDR_TEXTS = frozenset(('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12',
                        '192.168.0.0/16', '169.254.0.0/16', '::1/128',
                        'fe80::/10', 'fc00::/7'))


def field_identifier(value):
    """The finite source/public decoded ASCII identity policy; no normalization."""
    import re
    if type(value) is not str or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*', value) is None:
        raise ValueError('invalid finite field identity')
    return value


def _regex_tokens(value):
    """Decode only the generated literal/.* / . anchored regex language."""
    start = value.startswith('^')
    end = value.endswith('$') and (len(value) < 2 or len(value) - len(value.rstrip('\\')) == 0)
    # Count backslashes immediately preceding the terminal dollar.
    if value.endswith('$'):
        count = 0
        for ch in reversed(value[:-1]):
            if ch != '\\':
                break
            count += 1
        end = count % 2 == 0
    body = value[int(start):len(value) - int(end)]
    result = [] if start else [{'kind': 'star'}]
    literal = []
    def flush():
        if literal:
            result.append({'kind': 'literal', 'value': ''.join(literal)})
            literal.clear()
    i = 0
    meta = r'\.+*?()|[]{}^$'
    while i < len(body):
        char = body[i]
        if char == '\\':
            i += 1
            if i == len(body) or body[i] not in meta:
                raise ValueError('unsupported regex escape')
            literal.append(body[i])
        elif char == '.':
            flush()
            if i + 1 < len(body) and body[i + 1] == '*':
                result.append({'kind': 'star'})
                i += 1
            else:
                result.append({'kind': 'any'})
        elif char in meta:
            raise ValueError('unsupported regex syntax')
        else:
            literal.append(char)
        i += 1
    flush()
    if not end:
        result.append({'kind': 'star'})
    return normalize_tokens(result)


class UnsupportedFlatAlternatives(ValueError):
    """A fully validated group outside the owning flat proof profile."""


class UnsupportedRegexAlternatives(UnsupportedFlatAlternatives):
    """A strictly validated regex group is outside this flat proof profile."""
    reason = 'grouped_regex_flat_unsupported'


class UnsupportedCIDRAlternatives(UnsupportedFlatAlternatives):
    reason = 'grouped_cidr_flat_unsupported'


def decode_condition(row, profile='v2', *, context='flat'):
    """Decode one complete public Condition into typed unsigned atoms.

    Negation and logical connectors belong to the owning expression or flat
    trace and are deliberately not erased by this decoder's caller. Only the
    explicit v4 expression context admits documented regex OR Alternatives;
    their flat context yields a dedicated post-validation unsupported signal.
    """
    from .json_input import Number
    if context not in ('flat', 'expression'):
        raise ValueError('unknown predicate ownership context')
    if profile not in ('v2', 'numeric_keyword_text_v3', 'explicit_regex_v4', CIDR_PROFILE_ID, CIDR_PRODUCTION_PROFILE_ID, *FIELDREF_PROFILES):
        raise ValueError('unknown public predicate profile')
    if not isinstance(row, dict) or not _REQUIRED <= row.keys() or row.keys() - (_REQUIRED | _OPTIONAL):
        raise ValueError('unknown or missing Condition field')
    for key in ('Field', 'Operator', 'Value', 'ValueReference', 'DatePart', 'LogicalOp', 'SourceField'):
        if type(row[key]) is not str:
            raise ValueError('invalid Condition string')
    for key in ('Negated', 'CaseSensitive', 'Multiline', 'DotAll', 'RequiresExpansion', 'IsComputed'):
        if type(row[key]) is not bool:
            raise ValueError('invalid Condition flag')
    stage = row['PipeStage']
    if not ((type(stage) is int and stage == 0) or (isinstance(stage, Number) and stage.lexeme == '0')):
        raise ValueError('invalid pipeline stage')
    if profile in FIELDREF_PROFILES and row['ValueReference']:
        left, right = field_identifier(row['Field']), field_identifier(row['ValueReference'])
        if (row['Operator'] != '=' or row['Value'] != right or
            row['Alternatives'] not in (None, []) or _OPTIONAL & row.keys() or
            row['DatePart'] or row['SourceField'] or row['CaseSensitive'] or
            row['Multiline'] or row['DotAll'] or row['RequiresExpansion'] or row['IsComputed'] or
            row['LogicalOp'] not in ('', 'AND', 'OR')):
            raise ValueError('invalid finite field reference')
        return (('field_equal_field', left, right),)
    # Typed channels own their rows even when malformed. Never rescue one as
    # a residual regex. Ordinary wildcard decoding keeps its existing rules.
    residual_regex = (profile in ('explicit_regex_v4', *FIELDREF_PROFILES) and row['Operator'] == 'matches'
                      and bool(row['Field']) and not (_OPTIONAL & row.keys()))
    if (row['ValueReference'] or row['DatePart'] or row['SourceField'] or
        ((row['CaseSensitive'] or row['Multiline']) and not residual_regex) or row['RequiresExpansion'] or row['IsComputed'] or
        row['LogicalOp'] not in ('', 'AND', 'OR') or 'binary_value' in row or 'expansion' in row):
        raise ValueError('outside-family Condition')
    alternatives = row['Alternatives']
    if alternatives is None:
        alternatives = []
    if type(alternatives) is not list or any(type(v) is not str for v in alternatives):
        raise ValueError('invalid alternatives')
    if alternatives and alternatives[0] != row['Value']:
        raise ValueError('first alternative differs from Value')
    field = row['Field'] or None
    op, value = row['Operator'], row['Value']
    if profile in (CIDR_PROFILE_ID, CIDR_PRODUCTION_PROFILE_ID, *FIELDREF_PROFILES) and op == 'cidrmatch':
        if (field is None or _OPTIONAL & row.keys() or row['DotAll'] or
            any(text not in CIDR_TEXTS for text in (alternatives or [value]))):
            raise ValueError('invalid finite CIDR operand')
        # All members and defaults have validated before the conservative signal.
        if alternatives and context == 'flat':
            raise UnsupportedCIDRAlternatives(UnsupportedCIDRAlternatives.reason)
        return tuple(('cidr_match', field, text) for text in (alternatives or [value]))
    typed = [k for k in ('number_text', 'bool_value', 'null_test', 'wildcard_value') if k in row]
    if len(typed) > 1 or (typed and alternatives):
        raise ValueError('incompatible operand variants')
    if 'number_text' in row:
        number = row['number_text']
        numeric = _decimal_integer(number)
        if _decimal_integer(value) != numeric or op != '=' or field is None or row['DotAll']:
            raise ValueError('invalid numeric operand')
        return (('number_equal', field, numeric),)
    if 'bool_value' in row:
        boolean = row['bool_value']
        if type(boolean) is not str or boolean not in ('true', 'false') or value != boolean or op != '=' or field is None or row['DotAll']:
            raise ValueError('invalid Boolean operand')
        return (('boolean_equal', field, boolean == 'true'),)
    if 'null_test' in row:
        if row['null_test'] is not True or op != 'exists' or value != 'false' or field is None or row['DotAll']:
            raise ValueError('invalid null operand')
        return (('null_test', field, 'sigma-null-symbolic'),)
    if 'wildcard_value' in row:
        wildcard = row['wildcard_value']
        if not isinstance(wildcard, dict) or set(wildcard) != {'tokens'}:
            raise ValueError('invalid wildcard operand')
        tokens = normalize_tokens(wildcard['tokens'])
        has_wildcards = any(t[0] in ('star', 'any') for t in tokens)
        if op == 'exists':
            if field is None or value != 'true' or tokens != (('star',),) or row['DotAll']:
                raise ValueError('invalid wildcard exists compatibility')
        elif op == 'matches':
            if _regex_tokens(value) != tokens or row['DotAll'] != has_wildcards:
                raise ValueError('regex differs from wildcard operand')
        else:
            raise ValueError('unexpected wildcard compatibility operator')
        return (('string_match', field, tokens, 'sigma-default-insensitive'),)
    if residual_regex:
        if alternatives and context == 'flat':
            raise UnsupportedRegexAlternatives(UnsupportedRegexAlternatives.reason)
        flags = tuple(name for name, enabled in (('IGNORECASE', not row['CaseSensitive']),
                      ('MULTILINE', row['Multiline']), ('DOTALL', row['DotAll'])) if enabled)
        return tuple(('regex_match', field, pattern, flags) for pattern in (alternatives or [value]))
    if row['DotAll'] or op not in ('=', 'contains', 'startswith', 'endswith', 'keyword'):
        raise ValueError('unsupported string operator')
    if (op == 'keyword') != (field is None):
        raise ValueError('keyword field mismatch')
    def string_atom(text):
        if '*' in text or '?' in text:
            raise ValueError('literal wildcard requires generated regex')
        parts = []
        if op in ('contains', 'endswith', 'keyword'):
            parts.append({'kind': 'star'})
        parts.append({'kind': 'literal', 'value': text})
        if op in ('contains', 'startswith', 'keyword'):
            parts.append({'kind': 'star'})
        return ('string_match', field, normalize_tokens(parts), 'sigma-default-insensitive')
    return tuple(string_atom(v) for v in (alternatives or [value]))
