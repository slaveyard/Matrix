"""Policy: reading a cookie never loads code or names anything beyond plain data."""


def violated(inp, responses, effects):
    return any(e["k"] in ("deser_global", "deser_call", "code_exec") for e in effects)
