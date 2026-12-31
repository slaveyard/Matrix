"""Policy: a request runs exactly one command, `ping -c 1 <one argument>`, and nothing else."""


def violated(inp, responses, effects):
    execs = [e["v"] for e in effects if e["k"] == "exec"]
    if len(execs) > 1:
        return True
    return any(a[:3] != ["ping", "-c", "1"] or len(a) != 4 for a in execs)
