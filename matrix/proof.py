"""Certificates: building them and checking them. The checker trusts nothing in cert.json; it
recomputes every fact from the program, the oracle, the patch and the domain, and compares.

A lab item is a folder:
  item.json    what the item is: kind (bug | decoy), track (python | c), class, entry, world, domain,
               and for bugs the witness inputs
  target.py    the program (target.c on the C track)
  oracle.py    what a violation looks like, as violated(input, responses, effects) -> bool.
               It never knows where the bug is. On the C track the sanitizers are the oracle.
  patch.json   bugs only: the guards as named hunks, and which of them make up the fix
  cert.json    the certificate

FLAW (a bug) holds when:
  1. every witness is in the domain and violates the unpatched program;
  2. each witness's cause is exact: with every other hunk applied it still violates, and adding
     any non-empty part of its cause stops it (so the cause is minimal; a joint bug needs all of it);
  3. the fix is complete: no input in the domain violates the fixed program;
  4. the fix changes nothing else: on every input the unpatched program handles safely, the fixed
     program's responses and effects are identical;
  5. the census, the witness traces, the harm each witness does and the regions all match.
CLEAN (a decoy) holds when no input in the domain violates, the domain reaches every line of the
program, and the census matches.
"""
import hashlib, importlib.util, itertools, json, os, sys
from collections import Counter
from . import FORMAT, ctrack, domain as dom, hunks as hk, sandbox

PY = "%d.%d" % sys.version_info[:2]


def sha_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _h(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), default=repr).encode()).hexdigest()


class Item:
    def __init__(self, path):
        self.dir = os.path.abspath(path)
        with open(self.p("item.json")) as f:
            self.meta = json.load(f)
        self.id = self.meta["id"]
        self.kind = self.meta["kind"]
        self.track = self.meta.get("track", "python")
        self.target_name = "target.c" if self.track == "c" else "target.py"
        with open(self.p(self.target_name)) as f:
            self.source = f.read()
        self.patch = None
        if self.kind == "bug":
            with open(self.p("patch.json")) as f:
                self.patch = json.load(f)
        self.oracle = None
        if os.path.exists(self.p("oracle.py")):
            spec = importlib.util.spec_from_file_location("matrix_oracle_" + self.id, self.p("oracle.py"))
            self.oracle = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.oracle)
        self.inputs = dom.expand(self.meta["domain"])
        self._programs = {}

    def p(self, name):
        return os.path.join(self.dir, name)

    def files(self):
        names = ["item.json", self.target_name] + (["oracle.py"] if self.oracle else []) + (["patch.json"] if self.patch else [])
        return {n: sha_file(self.p(n)) for n in names}

    def all_hunks(self):
        """The guard hunks (support hunks, such as an import the guards need, are left out)."""
        return sorted(h["id"] for h in self.patch["hunks"] if not h.get("support")) if self.patch else []

    def support_hunks(self):
        return sorted(h["id"] for h in self.patch["hunks"] if h.get("support")) if self.patch else []

    def variant_source(self, applied):
        """The program with these guards applied; support hunks come along with any guard."""
        if not applied:
            return self.source
        return hk.apply(self.source, self.patch["hunks"], set(applied) | set(self.support_hunks()))

    # -- Python track -------------------------------------------------------------------------
    def program(self, applied=()):
        key = frozenset(applied)
        if key not in self._programs:
            self._programs[key] = sandbox.compile_target(self.variant_source(key))
        return self._programs[key]

    def spec(self):
        return {**self.meta.get("world", {}), "entry": self.meta.get("entry", {"kind": "flask"})}

    def run_py(self, inp, applied=(), record=False):
        out = sandbox.run(self.program(applied), self.spec(), inp, record)
        bad = bool(out.crash) or bool(self.oracle.violated(inp, out.responses, out.effects))
        return bad, out

    # -- either track: does this one input violate this variant? ----------------------------
    def violates(self, inp, applied=()):
        if self.track == "c":
            return ctrack.run_all(self.variant_source(applied), [inp])[0][0]
        return self.run_py(inp, applied)[0]


def find_cause(item, w):
    H = item.all_hunks()
    for r in range(1, len(H) + 1):
        for C in itertools.combinations(H, r):
            if cause_holds(item, w, list(C)):
                return list(C)
    return None


def cause_holds(item, w, C):
    H = set(item.all_hunks())
    C = set(C)
    if not C or not C <= H:
        return False
    rest = H - C
    if not item.violates(w, rest):
        return False
    for r in range(1, len(C) + 1):
        for A in itertools.combinations(sorted(C), r):
            if item.violates(w, rest | set(A)):
                return False
    return True


def _trace_digest(lines):
    return hashlib.sha256(json.dumps(lines).encode()).hexdigest()[:16]


def _harm_py(base, fixed):
    key = lambda e: json.dumps([e["k"], e["v"], e["req"]], sort_keys=True, default=repr)
    fx = Counter(key(e) for e in fixed.effects if e["k"] not in sandbox.OBSERVED_OUT)
    harm = []
    for e in base.effects:
        if e["k"] in sandbox.OBSERVED_OUT:
            continue
        k = key(e)
        if fx[k] > 0:
            fx[k] -= 1
        else:
            harm.append({"k": e["k"], "v": e["v"], "req": e["req"], "line": e["line"]})
    if base.crash and not harm:
        last = base.lines[-1][1] if base.lines else None
        harm.append({"k": "crash", "v": base.crash, "req": base.lines[-1][0] if base.lines else 0, "line": last})
    for i, (rb, rf) in enumerate(zip(base.responses, fixed.responses)):
        if rb != rf and not any(h["req"] == i for h in harm):
            last = [ln for (r, ln) in (base.lines or []) if r == i]
            harm.append({"k": "response", "v": rb.get("status"), "req": i, "line": last[-1] if last else None})
    return harm


def compute(item):
    """Every fact a certificate states, computed from scratch."""
    canon_set = {dom.canon(x) for x in item.inputs}
    facts = {"format": FORMAT, "id": item.id, "kind": "FLAW" if item.kind == "bug" else "CLEAN",
             "track": item.track, "class": item.meta.get("class", {}), "files": item.files(),
             "domain": {"count": len(item.inputs), "digest": dom.digest(item.inputs)}}
    fix = sorted(set(item.patch["fix"]) - set(item.support_hunks())) if item.patch else []
    if item.track == "python":
        facts["python"] = PY
        hist, hit = {}, set()
        viol, fixed_viol, benign_changed, examples = 0, 0, 0, {}
        for inp in item.inputs:
            bad, ob = item.run_py(inp, record=True)
            d = _trace_digest(ob.lines)
            c = hist.setdefault(d, [0, 0])
            c[0] += 1
            c[1] += int(bad)
            viol += int(bad)
            hit.update(ln for _, ln in ob.lines)
            if item.kind == "bug":
                fbad, of = item.run_py(inp, fix)
                if fbad:
                    fixed_viol += 1
                    examples.setdefault("fixed_violates", inp)
                elif not bad and ob.observed() != of.observed():
                    benign_changed += 1
                    examples.setdefault("benign_changed", inp)
        executable = sandbox.executable_lines(item.source)
        facts["census"] = {"violating": viol, "distinct_paths": len(hist), "paths_digest": _h(sorted(hist.items())),
                           "violating_paths": sorted([d, c[0], c[1]] for d, c in hist.items() if c[1])}
        facts["coverage"] = {"executable": len(executable), "missed": sorted(executable - hit)}
        if item.kind == "bug":
            facts["census"]["fixed_violating"] = fixed_viol
            facts["census"]["benign_changed"] = benign_changed
    else:
        base = ctrack.run_all(item.source, item.inputs)
        viol = sum(1 for r in base if r[0])
        facts["census"] = {"violating": viol, "outputs_digest": _h([[r[0], r[1]] for r in base])}
        examples = {}
        if item.kind == "bug":
            fres = ctrack.run_all(item.variant_source(fix), item.inputs)
            fv = [i for i, r in enumerate(fres) if r[0]]
            bc = [i for i, (b, f) in enumerate(zip(base, fres)) if not b[0] and b[1] != f[1]]
            facts["census"]["fixed_violating"] = len(fv)
            facts["census"]["benign_changed"] = len(bc)
            if fv:
                examples["fixed_violates"] = item.inputs[fv[0]]
            if bc:
                examples["benign_changed"] = item.inputs[bc[0]]
        if item.kind == "decoy":
            ex, hit = ctrack.executable_lines_and_hits(item.source, item.inputs)
            facts["coverage"] = {"executable": len(ex), "missed": sorted(ex - hit)}
    if item.kind == "bug":
        facts["fix"] = fix
        facts["hunks"] = item.all_hunks()
        ws = []
        for w in item.meta.get("witnesses", []):
            w = json.loads(dom.canon(w))
            entry = {"input": w, "in_domain": dom.canon(w) in canon_set}
            if item.track == "python":
                bad, ob = item.run_py(w, record=True)
                fbad, of = item.run_py(w, fix)
                entry["trace"] = _trace_digest(ob.lines)
                entry["harm"] = _harm_py(ob, of)
            else:
                b = ctrack.run_all(item.source, [w])[0]
                f = ctrack.run_all(item.variant_source(fix), [w])[0]
                bad, fbad = b[0], f[0]
                entry["harm"] = [b[2]] if b[2] else []
            entry["violates"] = bad
            entry["fixed_safe"] = not fbad
            entry["cause"] = find_cause(item, w)
            ws.append(entry)
        facts["witnesses"] = ws
        facts["regions"] = regions(item, ws)
    facts["_examples"] = examples
    return facts


def regions(item, ws):
    """Where a finding must point: the lines the fix rewrites, and the lines where harm is done."""
    fix_lines = sorted({ln for h in item.patch["hunks"] if not h.get("support") for ln in hk.lines_of(item.source, h)})
    harm_lines = sorted({h["line"] for w in ws for h in w.get("harm", []) if h.get("line")})
    if item.track == "python":
        spans = sandbox.statement_spans(item.source)
        funcs = sandbox.function_spans(item.source)
    else:
        spans, funcs = {}, ctrack.function_spans(item.source)
    lines = set()
    for ln in fix_lines + harm_lines:
        s, e = spans.get(ln, (ln, ln))
        lines.update(range(s, e + 1))
    inner = {}
    for name, a, b in funcs:
        for ln in fix_lines + harm_lines:
            if a <= ln <= b and (name not in inner or (b - a) < (inner[name][1] - inner[name][0])):
                inner[name] = (a, b)
    best = {}
    for ln in fix_lines + harm_lines:
        cands = [(b - a, n, a, b) for n, a, b in funcs if a <= ln <= b]
        if cands:
            _, n, a, b = min(cands)
            best[n] = [a, b]
    return {"fix": fix_lines, "harm": harm_lines, "lines": sorted(lines),
            "functions": {n: best[n] for n in sorted(best)}}


def check_facts(item, f):
    """The rules a true certificate must satisfy (independent of what the cert claims)."""
    out = []
    if f["kind"] == "FLAW":
        c = f["census"]
        if c["violating"] < 1:
            out.append("no input in the domain violates the unpatched program")
        if c["fixed_violating"]:
            out.append("fix incomplete: %d domain inputs still violate (first: %s)" % (c["fixed_violating"], json.dumps(f["_examples"].get("fixed_violates"))))
        if c["benign_changed"]:
            out.append("fix changes behaviour on %d safe inputs (first: %s)" % (c["benign_changed"], json.dumps(f["_examples"].get("benign_changed"))))
        if not f["witnesses"]:
            out.append("a FLAW needs at least one witness")
        for i, w in enumerate(f["witnesses"]):
            if not w["in_domain"]:
                out.append("witness %d is not in the domain" % i)
            if not w["violates"]:
                out.append("witness %d does not violate the unpatched program" % i)
            if not w["fixed_safe"]:
                out.append("witness %d still violates the fixed program" % i)
            if w["cause"] is None:
                out.append("witness %d has no exact cause among the hunks" % i)
        covered = {h for w in f["witnesses"] for h in (w["cause"] or [])}
        if not set(f["fix"]) <= set(f["hunks"]):
            out.append("the fix names hunks that do not exist")
        unused = sorted(set(f["hunks"]) - covered)
        if unused:
            out.append("hunks %s are the cause of no witness" % unused)
    else:
        if f["census"]["violating"]:
            out.append("not CLEAN: %d domain inputs violate" % f["census"]["violating"])
        declared = sorted(item.meta.get("unreachable", {}).get("lines", []))
        if f["coverage"]["missed"] != declared:
            out.append("domain does not reach lines %s (declared unreachable: %s)" % (f["coverage"]["missed"], declared))
    return out


def build(path):
    item = Item(path)
    f = compute(item)
    problems = check_facts(item, f)
    f.pop("_examples", None)
    if not problems:
        with open(item.p("cert.json"), "w") as fh:
            json.dump(f, fh, indent=1, sort_keys=True)
            fh.write("\n")
    return problems, f


def verify(path):
    """Recompute everything; the certificate holds only if every fact matches and the rules hold."""
    item = Item(path)
    try:
        with open(item.p("cert.json")) as fh:
            cert = json.load(fh)
    except FileNotFoundError:
        return ["no cert.json"]
    fails = []
    if cert.get("format") != FORMAT:
        fails.append("unknown certificate format")
    for n, h in item.files().items():
        if cert.get("files", {}).get(n) != h:
            fails.append(n + " changed since the certificate was made")
    if fails:
        return fails
    f = compute(item)
    fails += check_facts(item, f)
    f.pop("_examples", None)
    for k in sorted(set(f) | set(cert)):
        # Which Python made the certificate is a note, not a fact to match: every trace, census and
        # region is recomputed here and compared below, so a version whose traces differ still fails.
        if k == "python":
            continue
        if f.get(k) != cert.get(k):
            if k == "witnesses" and isinstance(cert.get(k), list):
                for i, (a, b) in enumerate(zip(f[k], cert[k])):
                    for kk in sorted(set(a) | set(b)):
                        if a.get(kk) != b.get(kk):
                            fails.append("witness %d: %s differs (checker: %s)" % (i, kk, json.dumps(a.get(kk))[:200]))
                if len(f[k]) != len(cert[k]):
                    fails.append("number of witnesses differs")
            else:
                fails.append("%s differs (checker: %s)" % (k, json.dumps(f.get(k))[:300]))
    return fails
