"""The held-out set: items nobody can tune on, published only as a hash until they are revealed.

  python3 -I tools/heldout.py pack HELDOUT_DIR heldout.tar    write the pack (byte-identical for the
                                                              same files) and print its SHA-256
  python3 -I tools/heldout.py score heldout.tar RESULTS.sarif  check the pack against HELDOUT.sha256,
                                                              replay its certificates, score
Revealing: publish heldout.tar. Anyone can then check it against HELDOUT.sha256 and re-run every
held-out score with the public checker."""
import hashlib, io, json, os, sys, tarfile, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def pack(src, out):
    src = os.path.abspath(src)
    names = []
    for root, dirs, files in os.walk(src):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for f in sorted(files):
            names.append(os.path.relpath(os.path.join(root, f), os.path.dirname(src)))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for n in sorted(names):
            data = open(os.path.join(os.path.dirname(src), n), "rb").read()
            ti = tarfile.TarInfo(n)
            ti.size, ti.mtime, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = len(data), 0, 0o644, 0, 0, "", ""
            t.addfile(ti, io.BytesIO(data))
    raw = buf.getvalue()
    with open(out, "wb") as f:
        f.write(raw)
    return hashlib.sha256(raw).hexdigest()


def score_pack(tar_path, sarif_path):
    from matrix import proof, score
    raw = open(tar_path, "rb").read()
    digest = hashlib.sha256(raw).hexdigest()
    want = open(os.path.join(ROOT, "HELDOUT.sha256")).read().split()[0]
    if digest != want:
        print("this pack is not the committed held-out set: %s != %s" % (digest, want))
        return 2
    with tempfile.TemporaryDirectory() as d:
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            t.extractall(d, filter="data")
        items = score.find_items(d)
        for p in items:
            fails = proof.verify(p)
            if fails:
                print("certificate does not hold:", os.path.relpath(p, d), fails)
                return 2
        res = score.score(sarif_path, items, log=print)
    res["heldout_sha256"] = digest
    print("\nheld-out score %.2f  (points %.1f/%d, precision %.3f)" % (res["score"], res["points"], res["max_points"], res["precision"]))
    json.dump(res, open("heldout-score.json", "w"), indent=1, sort_keys=True)
    return 0


if __name__ == "__main__":
    if sys.argv[1] == "pack":
        print(pack(sys.argv[2], sys.argv[3]))
    elif sys.argv[1] == "score":
        sys.exit(score_pack(sys.argv[2], sys.argv[3]))
