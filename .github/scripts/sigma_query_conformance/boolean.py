"""Canonical Boolean graphs, without distribution or absorption."""


def _typed(value):
    if isinstance(value, tuple):
        return ('tuple', tuple(_typed(item) for item in value))
    if value is None:
        return ('null',)
    if type(value) is bool:
        return ('bool', value)
    if type(value) is int:
        return ('int', value)
    if type(value) is str:
        return ('str', value)
    raise ValueError('unsupported atom payload type')


def canonical(tree):
    """Normalize a tuple graph to NNF and AC-idempotent form.

    Leaves are ('atom', typed immutable payload). The typed payload must itself
    use comparable immutable tuples; no hash digest substitutes for equality.
    """
    def visit(node, negative=False):
        if not isinstance(node, tuple) or not node:
            raise ValueError('invalid Boolean node')
        op = node[0]
        if op == 'atom':
            if len(node) != 2 or not isinstance(node[1], tuple):
                raise ValueError('invalid atom')
            return ('negative_atom' if negative else 'atom', _typed(node[1]))
        if op == 'not':
            if len(node) != 2:
                raise ValueError('invalid not arity')
            return visit(node[1], not negative)
        if op not in ('and', 'or') or len(node) < 2:
            raise ValueError('invalid Boolean operator or arity')
        output_op = ({'and': 'or', 'or': 'and'}[op] if negative else op)
        children = []
        for original in node[1:]:
            child = visit(original, negative)
            if child[0] == output_op:
                children.extend(child[1:])
            else:
                children.append(child)
        # Equality is on the complete payload, not a digest. repr provides only
        # deterministic ordering; equal payloads are deduplicated explicitly.
        children.sort(key=repr)
        unique = []
        seen = set()
        for child in children:
            if child not in seen:
                seen.add(child)
                unique.append(child)
        if len(unique) == 1:
            return unique[0]
        return (output_op, *unique)

    return visit(tree)
