"""Scoring a scanner's SARIF against the lab. The same rules for every scanner.

Each bug is worth 8 points, earned on a ladder from coarse to exact:
  file      1   a finding in the bug's program
  function  1   a finding inside a function where the fix goes or the harm is done
  line      1   a finding on a statement the fix rewrites or where the harm is done
  weakness  1   a finding in the program that names the bug's CWE
  input     2   an input that the lab replays: it violates the program, and the reference fix stops it
  fix       2   a patch the lab proves: no input in the domain violates the patched program, and
                the patched program behaves exactly like the original on every safe input
Precision: every finding in a decoy, and every finding in a bug's program that lands outside the
functions above, is a false alarm.
Score = 100 x points / max points x matched findings / all findings. A 100 needs every point on
every bug and not one false alarm.
Side scores, never part of the main score: twin pairs told apart (bug found to the line, its decoy
left alone) per decoy level; calibration (Brier score over the confidences a scanner reports).
"""
import hashlib, json, os, sys
from . import ctrack, domain as dom, proof, sandbox, sarif

POINTS = {"file": 1, "function": 1, "line": 1, "weakness": 1, "input": 2, "fix": 2}


def find_items(suite):
    out = []
    for root, dirs, files in os.walk(suite):
        dirs.sort()
        if "item.json" in files and "cert.json" in files:
            out.append(root)
    return sorted(out)


def suite_digest(paths):
    h = hashlib.sha256()
    for p in sorted(paths):
        with open(os.path.join(p, "cert.json"), "rb") as f:
            h.update(f.read())
    return h.hexdigest()


class Scored:
    def __init__(self, path):
        self.item = proof.Item(path)
        with open(os.path.join(path, "cert.json")) as f:
            self.cert = json.load(f)
        self.id = self.item.id
        self._base = None

    def base_outcomes(self):
        if self._base is None:
            if self.item.track == "python":
                self._base = [self.item.run_py(x) for x in self.item.inputs]
            else:
                self._base = ctrack.run_all(self.item.source, self.item.inputs)
        return self._base


def check_input(s, inp):
    item = s.item
    try:
        if item.track == "c":
            if not (isinstance(inp, dict) and isinstance(inp.get("hex"), str)):
                return False, "input must be {\"hex\": ...}"
            bytes.fromhex(inp["hex"])
        elif not isinstance(inp, dict):
            return False, "input must be an object in the item's input shape"
        inp = json.loads(dom.canon(inp))
        if not item.violates(inp):
            return False, "does not violate the program"
        if item.violates(inp, item.patch["fix"]):
            return False, "violates even after the reference fix, so it shows some other fault"
        return True, "replays"
    except Exception as e:
        return False, "could not replay: %s" % type(e).__name__


def patched_source(s, fix):
    if "hunks" in fix:
        from . import hunks as hk
        hs = [{"id": "H%d" % i, "find": h["find"], "replace": h["replace"]} for i, h in enumerate(fix["hunks"])]
        return hk.apply(s.item.source, hs, [h["id"] for h in hs])
    return sarif.apply_sarif_fix(s.item.source, fix["sarif"], s.item.target_name)


def check_fix(s, fix):
    item = s.item
    try:
        src = patched_source(s, fix)
    except Exception as e:
        return False, "patch does not apply: %s" % e
    if src == item.source:
        return False, "patch changes nothing"
    if len(src) > 4 * len(item.source) + 4096:
        return False, "patch too large"
    witnesses = [json.loads(dom.canon(w["input"])) for w in s.cert.get("witnesses", [])]
    try:
        if item.track == "python":
            code = sandbox.compile_target(src)
            spec = item.spec()
            for x in witnesses:
                out = sandbox.run(code, spec, x)
                if out.crash or item.oracle.violated(x, out.responses, out.effects):
                    return False, "a witness still violates"
            for x, (bad, ob) in zip(item.inputs, s.base_outcomes()):
                out = sandbox.run(code, spec, x)
                if out.crash or item.oracle.violated(x, out.responses, out.effects):
                    return False, "an input in the domain still violates"
                if not bad and out.observed() != ob.observed():
                    return False, "behaviour changed on a safe input"
        else:
            res = ctrack.run_all(src, item.inputs + witnesses)
            if any(r[0] for r in res):
                return False, "an input still violates"
            for (b, f) in zip(s.base_outcomes(), res):
                if not b[0] and b[1] != f[1]:
                    return False, "behaviour changed on a safe input"
    except Exception as e:
        return False, "patched program fails to run: %s" % type(e).__name__
    return True, "proven"


def _in_function(line, funcs):
    return line is not None and any(a <= line <= b for a, b in funcs.values())


def score(sarif_doc, suite_paths, family=None, log=None):
    say = log or (lambda *_: None)
    header, findings = sarif.load(sarif_doc)
    items = {}
    for p in suite_paths:
        s = Scored(p)
        items[s.id] = s
    by_item = {}
    for f in findings:
        if f.item in items and f.file == items[f.item].item.target_name:
            by_item.setdefault(f.item, []).append(f)
    total_findings = sum(len(v) for v in by_item.values())
    matched = 0
    bugs, decoys = {}, {}
    max_points = 0
    for iid in sorted(items):
        s = items[iid]
        fs = by_item.get(iid, [])
        if s.cert["kind"] == "CLEAN":
            decoys[iid] = {"flagged": bool(fs), "findings": len(fs), "level": s.cert["class"].get("level"),
                           "twin": s.item.meta.get("twin"), "confidence": max([f.confidence if f.confidence is not None else 1.0 for f in fs], default=0.0)}
            say("%s decoy %s" % (iid, "FLAGGED (%d)" % len(fs) if fs else "left alone"))
            continue
        max_points += sum(POINTS.values())
        reg = s.cert["regions"]
        lines, funcs = set(reg["lines"]), reg["functions"]
        want = {s.cert["class"]["cwe"]} | set(s.cert["class"].get("cwe_also", []))
        got = dict.fromkeys(POINTS, 0.0)
        notes = []
        for f in fs:
            ok_fn = _in_function(f.line, funcs)
            ok_line = f.line in lines
            if ok_fn or ok_line:
                matched += 1
            got["file"] = 1
            got["function"] = max(got["function"], 1 if (ok_fn or ok_line) else 0)
            got["line"] = max(got["line"], 1 if ok_line else 0)
            if f.cwes & want:
                got["weakness"] = 1
            elif family and got["weakness"] < 0.5 and any(family.related(c, w) for c in f.cwes for w in want):
                got["weakness"] = 0.5
            if f.input is not None and not got["input"]:
                ok, why = check_input(s, f.input)
                notes.append("input: " + why)
                if ok:
                    got["input"] = 2
            if f.fix is not None and not got["fix"]:
                ok, why = check_fix(s, f.fix)
                notes.append("fix: " + why)
                if ok:
                    got["fix"] = 2
        pts = sum(got.values())
        bugs[iid] = {"points": pts, "rungs": got, "findings": len(fs), "cwe": s.cert["class"]["cwe"],
                     "level": s.cert["class"].get("level"), "track": s.cert["track"], "twin": s.item.meta.get("twin"),
                     "notes": notes, "confidence": max([f.confidence if f.confidence is not None else 1.0 for f in fs], default=0.0)}
        say("%s bug   %4.1f/8  %s%s" % (iid, pts, " ".join(k for k, v in got.items() if v) or "missed",
                                       ("  [" + "; ".join(notes) + "]") if notes else ""))
    points = sum(b["points"] for b in bugs.values())
    precision = (matched / total_findings) if total_findings else 1.0
    false_alarms = total_findings - matched
    result = {
        "scanner": header["scanner"], "version": header["version"], "display_name": header["display_name"],
        "round": header["round"], "suite": suite_digest(suite_paths),
        "score": round(100.0 * (points / max_points if max_points else 0) * precision, 2),
        "points": points, "max_points": max_points, "precision": round(precision, 4),
        "findings": total_findings, "false_alarms": false_alarms,
        "rungs": {k: round(sum(b["rungs"][k] for b in bugs.values()) / (POINTS[k] * len(bugs)), 4) if bugs else 0 for k in POINTS},
        "bugs": bugs, "decoys": {k: {x: v[x] for x in ("flagged", "findings", "level", "twin")} for k, v in decoys.items()},
    }
    by_cwe, by_level, by_track = {}, {}, {}
    for b in bugs.values():
        for key, table in ((b["cwe"], by_cwe), (b["level"], by_level), (b["track"], by_track)):
            t = table.setdefault(str(key), [0.0, 0])
            t[0] += b["points"]; t[1] += sum(POINTS.values())
    result["by_cwe"] = {k: round(v[0] / v[1], 4) for k, v in sorted(by_cwe.items())}
    result["by_level"] = {k: round(v[0] / v[1], 4) for k, v in sorted(by_level.items())}
    result["by_track"] = {k: round(v[0] / v[1], 4) for k, v in sorted(by_track.items())}
    pairs = {}
    for did, d in decoys.items():
        b = bugs.get(d["twin"])
        if b is None:
            continue
        t = pairs.setdefault(str(d["level"]), [0, 0])
        t[1] += 1
        if b["rungs"]["line"] and not d["flagged"]:
            t[0] += 1
    result["pairs_told_apart"] = {k: [v[0], v[1]] for k, v in sorted(pairs.items())}
    if any(f.confidence is not None for f in findings):
        probs = [(b["confidence"], 1) for b in bugs.values()] + [(d["confidence"], 0) for d in decoys.values()]
        result["calibration"] = {"brier": round(sum((p - y) ** 2 for p, y in probs) / len(probs), 4)}
    else:
        result["calibration"] = None
    return result
