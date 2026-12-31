"""Finite input domains. A CLEAN claim is exactly 'no input in this domain violates', nothing wider.

A domain is one of:
  {"inputs": [ ... ]}                                   an explicit list
  {"template": T, "vars": {"name": [v1, v2, ...]}}     every combination, placeholders @@name@@
  {"union": [domain, domain, ...]}                     the domains one after another
A string that is exactly "@@name@@" becomes the value itself (any JSON); elsewhere the value is
pasted in as text. Enumeration order is fixed: variables in sorted name order, last one fastest.
"""
import hashlib, itertools, json, re

_PH = re.compile(r"@@([A-Za-z_][A-Za-z0-9_]*)@@")


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _fill(t, env):
    if isinstance(t, str):
        m = _PH.fullmatch(t)
        if m and m.group(1) in env:
            return env[m.group(1)]
        return _PH.sub(lambda m: str(env[m.group(1)]) if m.group(1) in env else m.group(0), t)
    if isinstance(t, list):
        return [_fill(x, env) for x in t]
    if isinstance(t, dict):
        return {_fill(k, env) if isinstance(k, str) else k: _fill(v, env) for k, v in t.items()}
    return t


def expand(d):
    if "inputs" in d:
        return [json.loads(canon(x)) for x in d["inputs"]]
    if "union" in d:
        out = []
        for sub in d["union"]:
            out.extend(expand(sub))
        return out
    names = sorted(d.get("vars", {}))
    out = []
    for combo in itertools.product(*[d["vars"][n] for n in names]):
        out.append(json.loads(canon(_fill(d["template"], dict(zip(names, combo))))))
    return out


def digest(inputs):
    h = hashlib.sha256()
    for x in inputs:
        h.update(canon(x).encode())
        h.update(b"\n")
    return h.hexdigest()
