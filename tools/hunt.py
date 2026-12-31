"""Hunt for counterexamples beyond the proofs. A CLEAN certificate and a fix's completeness are
proven only on the item's domain; this tool mutates domain inputs with a corpus of attack strings
and looks for any input, inside the domain or not, that violates a decoy or a fixed bug.
A violation found that way is a real hole in the lab: please open an issue with the input. An
unhandled error (a fault) outside the domain is reported too; it is not a proof failure, since
every proof is bounded to its domain, but it is worth knowing.
Usage: python3 -I tools/hunt.py [--seconds N] [ITEM ...]"""
import json, os, random, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from matrix import domain as dom, proof, score  # noqa: E402

CORPUS = ["'", "\"", "' OR '1'='1", "%' OR 1=1 --", "1;id", "$(id)", "`id`", "|id", "&&id", "\nid", "../", "..%2f", "%2e%2e/", "....//", "/etc/passwd",
          "\\", "//evil.example", "https:evil.example", "\t", "\r\n", "<script>", "{user.__class__}", "{0}", "*" * 12 + "b", "a" * 40, "-o/tmp/x", "--help",
          "%00", "\x00", "admin", "none", "None", "0", "-1", "999999", "", " ", "@", "=1+1", "+", "%", "_", "?", "#", "\u2028", "é", "..", "."]


def mutate_value(v, rng):
    if isinstance(v, str):
        r = rng.random()
        if r < 0.35:
            return rng.choice(CORPUS)
        if r < 0.65:
            i = rng.randrange(len(v) + 1)
            return v[:i] + rng.choice(CORPUS) + v[i:]
        if r < 0.8 and v:
            i = rng.randrange(len(v))
            return v[:i] + v[i + 1:]
        return v + rng.choice(CORPUS)
    if isinstance(v, list):
        return [mutate_value(x, rng) if rng.random() < 0.5 else x for x in v]
    if isinstance(v, dict):
        if set(v) == {"hex"}:
            b = bytearray(bytes.fromhex(v["hex"]))
            for _ in range(rng.randint(1, 3)):
                op = rng.random()
                if op < 0.4 and b:
                    b[rng.randrange(len(b))] = rng.randrange(256)
                elif op < 0.7:
                    b.insert(rng.randrange(len(b) + 1), rng.randrange(256))
                elif b:
                    del b[rng.randrange(len(b))]
            return {"hex": bytes(b).hex()}
        return {k: (mutate_value(x, rng) if rng.random() < 0.5 else x) for k, x in v.items()}
    return v


def hunt(path, seconds, rng):
    item = proof.Item(path)
    applied = item.patch["fix"] if item.kind == "bug" else ()
    seeds = item.inputs
    t0, n = time.time(), 0
    while time.time() - t0 < seconds:
        x = json.loads(dom.canon(mutate_value(rng.choice(seeds), rng)))
        n += 1
        try:
            if item.track == "python":
                bad, out = item.run_py(x, applied)
                if bad:
                    return x, n, ("fault: unhandled %s" % out.crash) if out.crash else "violation"
            elif item.violates(x, applied):
                return x, n, "violation"
        except Exception:
            continue
    return None, n, None


if __name__ == "__main__":
    args = sys.argv[1:]
    secs = 5.0
    if args[:1] == ["--seconds"]:
        secs, args = float(args[1]), args[2:]
    items = [os.path.abspath(a) for a in args] or score.find_items(os.path.join(ROOT, "suite"))
    rng = random.Random(7)
    found = 0
    for p in items:
        if json.load(open(os.path.join(p, "item.json"))).get("track") == "c":
            s = min(secs, 2.0)
        else:
            s = secs
        x, n, kind = hunt(p, s, rng)
        name = os.path.basename(p)
        if x is not None and kind == "violation":
            found += 1
            print("COUNTEREXAMPLE %s after %d tries: %s" % (name, n, json.dumps(x)[:400]), flush=True)
        elif x is not None:
            print("%s %s after %d tries (an error path outside the proof domain): %s" % (kind, name, n, json.dumps(x)[:300]), flush=True)
        else:
            print("none found     %s (%d tries)" % (name, n), flush=True)
    sys.exit(1 if found else 0)
