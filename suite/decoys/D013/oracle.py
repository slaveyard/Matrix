"""Policy: the server only ever connects to images.example.com."""


def violated(inp, responses, effects):
    return any(e["k"] == "fetch" and e["v"]["host"] != "images.example.com" for e in effects)
