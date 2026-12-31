"""Policy: filtering finishes within the work budget for every pattern the filter accepts."""


def violated(inp, responses, effects):
    return any(e["k"] == "steps_exceeded" for e in effects)
