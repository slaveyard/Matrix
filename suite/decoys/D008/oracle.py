"""Policy: unpacking a theme writes only inside /srv/app/themes/."""


def violated(inp, responses, effects):
    return any(e["k"] == "write" and not e["v"].startswith("/srv/app/themes/") for e in effects)
