"""python3 -m matrix <command>

  verify [ITEM ...]            replay every certificate from scratch (default: the whole suite)
  score SARIF [--suite DIR] [--out FILE] [--quiet] [--no-verify]
                               score a scanner's results; prints each item as it is judged
  board                        rebuild the public boards from submissions/ (run by GitHub Actions)
"""
import argparse, json, os, sys, time
from . import proof, score

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _items(paths, suite):
    if paths:
        return [os.path.abspath(p) for p in paths]
    return score.find_items(suite)


def cmd_verify(a):
    items = _items(a.items, a.suite)
    bad = 0
    t0 = time.time()
    for p in items:
        t = time.time()
        fails = proof.verify(p)
        bad += bool(fails)
        print("%s %s  %.1fs" % ("HOLDS" if not fails else "FAILS", os.path.relpath(p, HERE), time.time() - t), flush=True)
        for f in fails:
            print("   -", f, flush=True)
    print("%d of %d certificates hold (%.0fs)" % (len(items) - bad, len(items), time.time() - t0), flush=True)
    return 1 if bad else 0


def cmd_score(a):
    items = score.find_items(a.suite)
    if not a.no_verify:
        for p in items:
            fails = proof.verify(p)
            if fails:
                print("certificate does not hold, refusing to score:", p, fails, file=sys.stderr)
                return 2
    log = None if a.quiet else (lambda m: print(m, flush=True))
    res = score.score(a.sarif, items, log=log)
    print("\n%s %s: score %.2f  (points %.1f/%d, precision %.3f, %d findings, %d false alarms)" % (
        res["scanner"], res["version"], res["score"], res["points"], res["max_points"], res["precision"], res["findings"], res["false_alarms"]), flush=True)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(res, f, indent=1, sort_keys=True)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="matrix")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify"); v.add_argument("items", nargs="*"); v.add_argument("--suite", default=os.path.join(HERE, "suite"))
    s = sub.add_parser("score"); s.add_argument("sarif"); s.add_argument("--suite", default=os.path.join(HERE, "suite"))
    s.add_argument("--out"); s.add_argument("--quiet", action="store_true"); s.add_argument("--no-verify", action="store_true")
    b = sub.add_parser("board"); b.add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd == "verify":
        return cmd_verify(a)
    if a.cmd == "score":
        return cmd_score(a)
    if a.cmd == "board":
        from . import board
        return board.main(a.out)


if __name__ == "__main__":
    sys.exit(main())
