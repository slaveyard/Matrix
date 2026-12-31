"""Build (or rebuild) certificates for lab items, then verify each one from scratch.
python3 -I tools/build_items.py suite/bugs/B001 suite/decoys/D001 ..."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from matrix import proof

ok = True
for p in [os.path.abspath(a) for a in sys.argv[1:]]:
    t = time.time()
    problems, f = proof.build(p)
    if problems:
        ok = False
        print("NOT BUILT", p)
        for x in problems:
            print("   -", x)
        continue
    fails = proof.verify(p)
    ok &= not fails
    c = f["census"]
    print(("HOLDS " if not fails else "FAILS ") + p, "inputs=%d violating=%d" % (f["domain"]["count"], c["violating"]),
          ("causes=" + ",".join("+".join(w["cause"]) for w in f["witnesses"])) if f["kind"] == "FLAW" else "",
          "%.1fs" % (time.time() - t))
    for x in fails:
        print("   -", x)
sys.exit(0 if ok else 1)
