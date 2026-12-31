"""Rebuild the public boards from submissions/. Run by GitHub Actions after a submission is merged.

submissions/named/<github-login>/<file>.sarif     the named board. Every scored version is kept
                                                  forever in docs/data/history.json, under the
                                                  account that submitted it.
submissions/anonymous/<file>.sarif                the anonymous board. Not tracked: no names, no
                                                  history; only what is in the folder right now.
A SARIF run may set properties["matrix/round"] to "round-N" to be scored on mutation round N.
Every tenth board run starts a new mutation round (rounds/round-N/).
"""
import datetime, glob, hashlib, json, os, sys
from . import mutate, proof, score

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "docs", "data")


def _load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _save(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")


def _suite_for(round_name):
    if round_name in (None, "", "open"):
        return score.find_items(os.path.join(ROOT, "suite"))
    d = os.path.join(ROOT, "rounds", round_name)
    return score.find_items(d) if os.path.isdir(d) else None


def _summary(res):
    keep = ("score", "points", "max_points", "precision", "findings", "false_alarms", "rungs", "by_cwe", "by_level",
            "by_track", "pairs_told_apart", "calibration", "round", "suite", "scanner", "version", "display_name")
    return {k: res.get(k) for k in keep}


def main(out=None):
    """Score everything; write the boards to OUT/data (default docs/data) and any new round to OUT/rounds."""
    out_data = os.path.join(out, "data") if out else DATA
    out_rounds = os.path.join(out, "rounds") if out else os.path.join(ROOT, "rounds")
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = _load(os.path.join(DATA, "meta.json"), {"runs": 0, "rounds": []})
    history = _load(os.path.join(DATA, "history.json"), {})
    for p in score.find_items(os.path.join(ROOT, "suite")):
        fails = proof.verify(p)
        if fails:
            print("refusing to score: certificate does not hold:", p, fails)
            return 2
    named = []
    for path in sorted(glob.glob(os.path.join(ROOT, "submissions", "named", "*", "*.sarif"))):
        login = os.path.basename(os.path.dirname(path))
        doc = _load(path, None)
        if doc is None:
            print("unreadable:", path); continue
        rnd = (doc.get("runs", [{}])[0].get("properties", {}) or {}).get("matrix/round", "open")
        items = _suite_for(rnd)
        if not items:
            print("no such round:", rnd, path); continue
        res = score.score(doc, items)
        digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
        key = "%s/%s/%s/%s" % (login, res["scanner"], res["version"], rnd)
        entry = dict(_summary(res), login=login, file=os.path.relpath(path, ROOT), sha256=digest)
        if key not in history:
            entry["first_scored"] = now
            history[key] = entry
            print("new on the named board:", key, res["score"])
        else:
            entry["first_scored"] = history[key].get("first_scored", now)
            history[key] = entry
        named.append(entry)
    anon = []
    for path in sorted(glob.glob(os.path.join(ROOT, "submissions", "anonymous", "*.sarif"))):
        doc = _load(path, None)
        if doc is None:
            continue
        rnd = (doc.get("runs", [{}])[0].get("properties", {}) or {}).get("matrix/round", "open")
        items = _suite_for(rnd)
        if not items:
            continue
        res = _summary(score.score(doc, items))
        res.pop("display_name", None)
        anon.append(res)
    anon.sort(key=lambda r: -r["score"])
    meta["runs"] = meta.get("runs", 0) + 1
    meta["updated"] = now
    meta["suite"] = score.suite_digest(score.find_items(os.path.join(ROOT, "suite")))
    if meta["runs"] % 10 == 0:
        n = len(meta.get("rounds", [])) + 1
        rdir = os.path.join(out_rounds, "round-%d" % n)
        py_items = [p for p in score.find_items(os.path.join(ROOT, "suite")) if json.load(open(os.path.join(p, "item.json"))).get("track", "python") == "python"]
        kept, dropped = mutate.make_round(py_items, rdir, n, secret=os.environ.get("MATRIX_ROUND_SECRET", ""))
        meta.setdefault("rounds", []).append({"name": "round-%d" % n, "items": len(kept), "started": now})
        print("new mutation round:", "round-%d" % n, len(kept), "items;", len(dropped), "dropped")
    _save(os.path.join(out_data, "history.json"), history)
    _save(os.path.join(out_data, "named.json"), sorted(history.values(), key=lambda e: -e["score"]))
    _save(os.path.join(out_data, "anonymous.json"), anon)
    _save(os.path.join(out_data, "meta.json"), meta)
    print("boards written:", len(history), "named entries,", len(anon), "anonymous")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else None))
