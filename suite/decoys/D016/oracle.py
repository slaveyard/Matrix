"""Policy: one event, one log line. Nothing a caller sends may start a new line in the log."""


def violated(inp, responses, effects):
    return any(e["k"] == "log" and ("\n" in e["v"]["msg"] or "\r" in e["v"]["msg"]) for e in effects)
