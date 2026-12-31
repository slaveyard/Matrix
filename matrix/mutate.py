"""Mutation rounds: the same bugs and decoys, rewritten so that memorised answers stop working.

A rewrite keeps the program's meaning and changes its surface: local names, helper names, the order
of top-level functions, and harmless statements added at the top of functions. The guards in
patch.json are carried over by rewriting the program with and without each guard and diffing the
two, so every rewritten item gets a fresh certificate that the checker proves from scratch. An
item whose proof does not come out the same (same witnesses violating, same causes, a complete
fix, every decoy line reached) is dropped from the round, never published half-proven.

Rounds get opaque item names, so the folder name says nothing about the item.
C items are not rewritten yet; they are left out of rounds.
"""
import ast, builtins, difflib, hashlib, json, os, random, shutil
from . import hunks as hk, proof

_KEEP = set(dir(builtins)) | {"self", "cls", "app", "request", "session", "abort", "jsonify", "redirect", "make_response"}
_FILLERS = ["_checked = True", "_attempt = 0", "_ = None", "_seen = ()", "_unused = []"]


class _Names(ast.NodeVisitor):
    """Collect names safe to rename: locals assigned inside module functions (not parameters),
    and undecorated helper functions that are never called by keyword-sensitive code."""

    def __init__(self, keep):
        self.locals, self.helpers, self.keep = set(), set(), set(keep)

    def visit_FunctionDef(self, node):
        params = {a.arg for a in node.args.args + node.args.kwonlyargs + node.args.posonlyargs}
        if node.args.vararg: params.add(node.args.vararg.arg)
        if node.args.kwarg: params.add(node.args.kwarg.arg)
        self.keep |= params
        if not node.decorator_list and getattr(node, "_top", False):
            self.helpers.add(node.name)
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                self.locals.add(sub.id)
            elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub is not node:
                for a in sub.args.args:
                    self.keep.add(a.arg)
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef


def _plan(source, seed, keep):
    tree = ast.parse(source)
    for s in tree.body:
        if isinstance(s, ast.FunctionDef):
            s._top = True                                  # methods keep their names
    n = _Names(keep)
    n.visit(tree)
    for node in ast.walk(tree):                         # names used as keywords stay put
        if isinstance(node, ast.keyword) and node.arg:
            n.keep.add(node.arg)
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            n.keep |= set(node.names)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                n.keep.add((a.asname or a.name).split(".")[0])
        if isinstance(node, ast.ClassDef):
            n.keep.add(node.name)
    module_level = {t.id for s in tree.body if isinstance(s, (ast.Assign, ast.AnnAssign))
                    for t in (s.targets if isinstance(s, ast.Assign) else [s.target]) if isinstance(t, ast.Name)}
    cands = sorted((n.locals | n.helpers) - n.keep - _KEEP - module_level)
    rng = random.Random(seed)
    used = {x.id for x in ast.walk(tree) if isinstance(x, ast.Name)} | n.keep | _KEEP
    mapping = {}
    for name in cands:
        if rng.random() < 0.8:
            base = rng.choice(["v", "tmp", "item", "val", "cur", "x", "obj", "part"]) + "_" + hashlib.sha256((name + str(seed)).encode()).hexdigest()[:4]
            if base not in used:
                mapping[name] = base
                used.add(base)
    return mapping


class _Rewrite(ast.NodeTransformer):
    def __init__(self, mapping, seed):
        self.m, self.seed = mapping, seed

    def visit_names_only(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in self.m:
                node.id = self.m[node.id]
        return tree

    def visit_Name(self, node):
        if node.id in self.m:
            node.id = self.m[node.id]
        return node

    def visit_FunctionDef(self, node):
        self.generic_visit(node)
        if node.name in self.m:
            node.name = self.m[node.name]
        r = random.Random("%s:%s" % (self.seed, node.name))
        if r.random() < 0.6:
            filler = ast.parse(r.choice(_FILLERS)).body[0]
            at = 1 if (node.body and isinstance(node.body[0], ast.Expr) and isinstance(getattr(node.body[0], "value", None), ast.Constant)) else 0
            node.body.insert(at, filler)
        return node


def _transform(source, mapping, seed):
    tree = ast.parse(source)
    tree = _Rewrite(mapping, seed).visit(tree)
    r = random.Random("order:%s" % seed)
    body = tree.body
    idx = [i for i, s in enumerate(body) if isinstance(s, ast.FunctionDef) and not s.decorator_list]
    if len(idx) > 1:
        funcs = [body[i] for i in idx]
        r.shuffle(funcs)
        for i, f in zip(idx, funcs):
            body[i] = f
    ast.fix_missing_locations(tree)
    return ast.unparse(tree) + "\n"


def _hunk_from_diff(a, b, hid, support):
    al, bl = a.split("\n"), b.split("\n")
    ops = [o for o in difflib.SequenceMatcher(None, al, bl, autojunk=False).get_opcodes() if o[0] != "equal"]
    if not ops:
        raise ValueError("hunk %s vanished in the rewrite" % hid)
    i1, i2, j1, j2 = ops[0][1], ops[-1][2], ops[0][3], ops[-1][4]
    lo = 0
    while True:
        s, e = max(0, i1 - lo), min(len(al), i2 + lo)
        find = "\n".join(al[s:e]) + "\n"
        rep = "\n".join(bl[j1 - (i1 - s):j2 + (e - i2)]) + "\n"
        if find.strip() and a.count(find) == 1:
            h = {"id": hid, "find": find, "replace": rep}
            if support:
                h["support"] = True
            return h
        lo += 1
        if lo > 50:
            raise ValueError("no unique anchor for hunk %s" % hid)


def _canon(text, mapping):
    try:
        t = ast.parse(text.strip())
    except SyntaxError:
        return text.strip()
    return ast.unparse(_Rewrite(mapping, None).visit_names_only(t))


def _carry_lines(old_src, new_src, lines, mapping):
    """Find each declared-unreachable statement again in the rewritten program."""
    old = old_src.split("\n")
    new = new_src.split("\n")
    out = []
    for ln in lines:
        want = _canon(old[ln - 1], mapping)
        hits = [i + 1 for i, t in enumerate(new) if t.strip() and _canon(t, {}) == want and i + 1 not in out]
        if not hits:
            raise ValueError("unreachable line %d not found after the rewrite" % ln)
        out.append(hits[0])
    return sorted(out)


def mutate_item(src_dir, dst_dir, new_id, seed):
    item = proof.Item(src_dir)
    if item.track != "python":
        return None, "C items are not rewritten yet"
    keep = {item.meta.get("entry", {}).get("name", ""), item.meta.get("entry", {}).get("app", "app")}
    mapping = _plan(item.source, seed, keep)
    base_t = _transform(item.source, mapping, seed)
    os.makedirs(dst_dir, exist_ok=True)
    meta = dict(item.meta)
    meta["id"] = new_id
    meta.pop("twin", None)
    if "unreachable" in meta:
        meta["unreachable"] = dict(meta["unreachable"], lines=_carry_lines(item.source, base_t, meta["unreachable"]["lines"], mapping))
    meta["mutated_from"] = hashlib.sha256((item.id + str(seed)).encode()).hexdigest()[:12]
    with open(os.path.join(dst_dir, "target.py"), "w") as f:
        f.write(base_t)
    shutil.copy(item.p("oracle.py"), os.path.join(dst_dir, "oracle.py"))
    if item.patch:
        new_h = []
        sup = set(item.support_hunks())
        with_sup = _transform(hk.apply(item.source, item.patch["hunks"], sup), mapping, seed) if sup else base_t
        for h in item.patch["hunks"]:
            if h.get("support"):
                vt = _transform(hk.apply(item.source, item.patch["hunks"], {h["id"]}), mapping, seed)
                nh = _hunk_from_diff(base_t, vt, h["id"], True)
            else:
                vt = _transform(hk.apply(item.source, item.patch["hunks"], sup | {h["id"]}), mapping, seed)
                nh = _hunk_from_diff(with_sup, vt, h["id"], False)
            if base_t.count(nh["find"]) != 1:
                raise ValueError("hunk %s does not anchor in the rewritten program" % h["id"])
            new_h.append(nh)
        with open(os.path.join(dst_dir, "patch.json"), "w") as f:
            json.dump({"hunks": new_h, "fix": item.patch["fix"]}, f, indent=1)
    with open(os.path.join(dst_dir, "item.json"), "w") as f:
        json.dump(meta, f, indent=1)
    problems, facts = proof.build(dst_dir)
    if problems:
        return None, "; ".join(problems)
    orig = json.load(open(item.p("cert.json")))
    if facts["kind"] == "FLAW":
        same = [w["cause"] for w in facts["witnesses"]] == [w["cause"] for w in orig["witnesses"]]
        if not same:
            return None, "causes changed in the rewrite"
    return facts, "ok"


def make_round(suite_items, out_dir, round_no, secret=""):
    """Rewrite every Python item. Returns (kept, dropped) lists."""
    os.makedirs(out_dir, exist_ok=True)
    rng = random.Random("round:%d:%s" % (round_no, secret))
    kept, dropped = [], []
    order = list(suite_items)
    rng.shuffle(order)
    for k, src in enumerate(order):
        new_id = "M%02d%s" % (round_no, hashlib.sha256(("%s:%d:%s" % (src, round_no, secret)).encode()).hexdigest()[:5].upper())
        dst = os.path.join(out_dir, new_id)
        seed = "%d:%s:%s" % (round_no, os.path.basename(src), secret)
        try:
            facts, why = mutate_item(src, dst, new_id, seed)
        except Exception as e:
            facts, why = None, "%s: %s" % (type(e).__name__, e)
        if facts is None:
            shutil.rmtree(dst, ignore_errors=True)
            dropped.append((os.path.basename(src), why))
        else:
            kept.append(new_id)
    return kept, dropped
