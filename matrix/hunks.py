"""Patches as named hunks: each hunk replaces one exact piece of the original program text.

patch.json: {"hunks": [{"id": "AUTHZ", "find": "...", "replace": "..."}], "fix": ["AUTHZ"]}
`find` must occur exactly once in the original. Any subset of hunks can be applied, which is how
the checker switches individual guards on and off without anyone editing the program by hand.
"""


def locate(source, hunk):
    n = source.count(hunk["find"])
    if n != 1:
        raise ValueError("hunk %s: find text occurs %d times (must be exactly once)" % (hunk["id"], n))
    start = source.index(hunk["find"])
    return start, start + len(hunk["find"])


def apply(source, hunks, ids):
    ids = set(ids)
    spans = []
    for h in hunks:
        if h["id"] in ids:
            s, e = locate(source, h)
            spans.append((s, e, h["replace"], h["id"]))
    spans.sort()
    for a, b in zip(spans, spans[1:]):
        if a[1] > b[0]:
            raise ValueError("hunks %s and %s overlap" % (a[3], b[3]))
    out, pos = [], 0
    for s, e, rep, _ in spans:
        out.append(source[pos:s]); out.append(rep); pos = e
    out.append(source[pos:])
    return "".join(out)


def lines_of(source, hunk):
    """1-based line numbers the hunk's find text covers in the original."""
    s, e = locate(source, hunk)
    first = source.count("\n", 0, s) + 1
    last = source.count("\n", 0, max(s, e - 1)) + 1
    return list(range(first, last + 1))
