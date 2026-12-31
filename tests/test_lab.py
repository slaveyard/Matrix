"""The lab's own tests: the checker accepts true certificates and refuses every kind of false one;
the program world keeps lab programs away from the real machine; scoring is fair.
Run: python3 -I -m unittest discover -s tests"""
import copy, json, os, shutil, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
sys.path.insert(0, LAB)
from matrix import proof, sandbox, score, sarif  # noqa: E402

SUITE = os.path.join(LAB, "suite")


def _text(path):
    with open(path) as f:
        return f.read()


def _json(path):
    return json.loads(_text(path))


def copy_item(rel):
    d = tempfile.mkdtemp(prefix="matrix-test-")
    dst = os.path.join(d, os.path.basename(rel))
    shutil.copytree(os.path.join(SUITE, rel), dst)
    return dst


def edit_json(path, fn):
    with open(path) as f:
        d = json.load(f)
    fn(d)
    with open(path, "w") as f:
        json.dump(d, f, indent=1)


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


class Certificates(unittest.TestCase):
    def test_every_python_certificate_holds(self):
        for p in score.find_items(SUITE):
            if _json(os.path.join(p, "item.json")).get("track", "python") == "python":
                self.assertEqual(proof.verify(p), [], p)

    def test_every_c_certificate_holds(self):
        for p in score.find_items(SUITE):
            if _json(os.path.join(p, "item.json")).get("track") == "c":
                self.assertEqual(proof.verify(p), [], p)

    def test_changed_program_is_refused(self):
        d = copy_item("bugs/B001")
        with open(os.path.join(d, "target.py"), "a") as f:
            f.write("\n# edited\n")
        self.assertTrue(any("changed" in x for x in proof.verify(d)))

    def test_wrong_cause_is_refused(self):
        d = copy_item("bugs/B002")
        edit_json(os.path.join(d, "cert.json"), lambda c: c["witnesses"][0].__setitem__("cause", ["CANCEL_OWNER"]))
        self.assertTrue(proof.verify(d))

    def test_cause_naming_both_holes_is_refused(self):
        d = copy_item("bugs/B002")
        edit_json(os.path.join(d, "cert.json"), lambda c: c["witnesses"][0].__setitem__("cause", ["CANCEL_OWNER", "SHOW_OWNER"]))
        self.assertTrue(proof.verify(d))

    def test_joint_cause_named_as_single_is_refused(self):
        d = copy_item("bugs/B025")
        edit_json(os.path.join(d, "cert.json"), lambda c: c["witnesses"][0].__setitem__("cause", ["CONTAIN"]))
        self.assertTrue(proof.verify(d))

    def test_census_tamper_is_refused(self):
        d = copy_item("bugs/B003")
        edit_json(os.path.join(d, "cert.json"), lambda c: c["census"].__setitem__("violating", c["census"]["violating"] - 1))
        self.assertTrue(proof.verify(d))

    def test_region_tamper_is_refused(self):
        d = copy_item("bugs/B005")
        edit_json(os.path.join(d, "cert.json"), lambda c: c["regions"].__setitem__("lines", [1]))
        self.assertTrue(proof.verify(d))

    def test_witness_that_does_not_violate_cannot_be_built(self):
        d = copy_item("bugs/B001")
        edit_json(os.path.join(d, "item.json"), lambda m: m.__setitem__("witnesses", [{"requests": [{"path": "/docs/1", "cookies": {"session": "t-alice"}}]}]))
        problems, _ = proof.build(d)
        self.assertTrue(any("does not violate" in x for x in problems))

    def test_witness_outside_the_domain_cannot_be_built(self):
        d = copy_item("bugs/B001")
        edit_json(os.path.join(d, "item.json"), lambda m: m.__setitem__("witnesses", [{"requests": [{"path": "/docs/3", "cookies": {"session": "t-bob"}, "headers": {"X": "1"}}]}]))
        problems, _ = proof.build(d)
        self.assertTrue(any("not in the domain" in x for x in problems))

    def test_incomplete_fix_cannot_be_built(self):
        d = copy_item("bugs/B002")
        edit_json(os.path.join(d, "patch.json"), lambda p: p.__setitem__("fix", ["SHOW_OWNER"]))
        problems, _ = proof.build(d)
        self.assertTrue(any("fix incomplete" in x for x in problems))

    def test_fix_that_refuses_everyone_cannot_be_built(self):
        d = copy_item("bugs/B001")
        edit_json(os.path.join(d, "patch.json"), lambda p: p["hunks"][0].__setitem__("replace", "    abort(404)\n"))
        problems, _ = proof.build(d)
        self.assertTrue(any("changes behaviour" in x for x in problems))

    def test_buggy_program_cannot_pass_as_decoy(self):
        d = copy_item("decoys/D001")
        shutil.copy(os.path.join(SUITE, "bugs/B001/target.py"), os.path.join(d, "target.py"))
        problems, _ = proof.build(d)
        self.assertTrue(any("not CLEAN" in x for x in problems))

    def test_decoy_must_reach_every_line(self):
        d = copy_item("decoys/D001")
        with open(os.path.join(d, "target.py"), "a") as f:
            f.write("\n\ndef never_called():\n    return 1\n")
        problems, _ = proof.build(d)
        self.assertTrue(any("does not reach" in x for x in problems))

    def test_c_incomplete_fix_cannot_be_built(self):
        d = copy_item("bugs/B030")
        edit_json(os.path.join(d, "patch.json"), lambda p: p["hunks"][0].__setitem__("replace", "    size_t n = size < CAP ? size : CAP;\n    (void)0;\n"))
        problems, _ = proof.build(d)
        self.assertTrue(any("fix incomplete" in x for x in problems))


class World(unittest.TestCase):
    def run_prog(self, src, spec=None, inp=None):
        spec = dict(spec or {}, entry={"kind": "function", "name": "f"})
        return sandbox.run(sandbox.compile_target(src), spec, inp or {"calls": [[]]})

    def test_files_never_touch_the_disk(self):
        marker = os.path.join(tempfile.gettempdir(), "matrix-must-not-exist")
        out = self.run_prog("def f():\n    open(%r, 'w').write('x')\n" % marker, {"dirs": [tempfile.gettempdir()]})
        self.assertFalse(os.path.exists(marker))
        self.assertEqual(out.effects[0]["k"], "write")

    def test_commands_never_run(self):
        marker = os.path.join(tempfile.gettempdir(), "matrix-pwned")
        out = self.run_prog("import subprocess, os\ndef f():\n    subprocess.run('touch %s', shell=True)\n    os.system('touch %s')\n" % (marker, marker))
        self.assertFalse(os.path.exists(marker))
        self.assertEqual([e["v"] for e in out.effects if e["k"] == "exec"], [["touch", marker], ["touch", marker]])

    def test_unpickling_never_resolves_globals(self):
        out = self.run_prog("import pickle\ndef f():\n    return pickle.loads(b\"cos\\nsystem\\n(S'touch /tmp/x'\\ntR.\")\n")
        kinds = [e["k"] for e in out.effects]
        self.assertIn("deser_global", kinds)
        self.assertIn("deser_call", kinds)

    def test_network_modules_are_absent(self):
        out = self.run_prog("import socket\ndef f():\n    return 1\n")
        self.assertEqual(out.crash, "ImportError")

    def test_eval_records_code(self):
        out = self.run_prog("def f():\n    return eval(\"__import__('os').system('id')\")\n")
        self.assertIn("code_exec", [e["k"] for e in out.effects])

    def test_shell_words(self):
        sc = sandbox._shell_commands
        self.assertEqual(sc("ping -c 1 'a;b'"), [["ping", "-c", "1", "a;b"]])
        self.assertEqual(sc("ping a;id"), [["ping", "a"], ["id"]])
        self.assertEqual(sc('echo "$(whoami)"'), [["whoami"], ["echo", "$(...)"]])
        self.assertEqual(sc("a && b || c | d"), [["a"], ["b"], ["c"], ["d"]])
        self.assertEqual(sc("x > /tmp/y"), [["(redirect)", ">", "/tmp/y"], ["x"]])

    def test_runaway_loop_is_stopped(self):
        out = sandbox.run(sandbox.compile_target("def f():\n    while True:\n        pass\n"),
                          {"entry": {"kind": "function", "name": "f"}, "budget": 1000}, {"calls": [[]]})
        self.assertEqual(out.crash, "StepsExceeded")


def sarif_doc(results, name="t", version="1"):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": name, "version": version}}, "results": results}]}


def result(item, line, cwe=None, **props):
    p = {"cwe": cwe} if cwe else {}
    p.update(props)
    folder = "bugs" if item.startswith("B") else "decoys"
    ext = "c" if item in ("B026", "B027", "B028", "B029", "B030", "D026", "D027", "D028", "D029", "D030") else "py"
    return {"ruleId": "r", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "suite/%s/%s/target.%s" % (folder, item, ext)}, "region": {"startLine": line}}}],
            "properties": p}


class Scoring(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = [p for p in score.find_items(SUITE) if os.path.basename(p) in ("B001", "D001", "B007", "D007")]

    def test_nothing_found_scores_zero(self):
        r = score.score(sarif_doc([]), self.items)
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["precision"], 1.0)

    def test_full_ladder_on_one_bug(self):
        cert = _json(os.path.join(SUITE, "bugs/B001/cert.json"))
        patch = _json(os.path.join(SUITE, "bugs/B001/patch.json"))
        res = result("B001", cert["regions"]["harm"][0], "CWE-862", **{"matrix/input": cert["witnesses"][0]["input"],
                                                                     "matrix/hunks": [{"find": h["find"], "replace": h["replace"]} for h in patch["hunks"]]})
        r = score.score(sarif_doc([res]), self.items)
        self.assertEqual(r["bugs"]["B001"]["points"], 8)

    def test_flagging_a_decoy_costs_precision(self):
        cert = _json(os.path.join(SUITE, "bugs/B007/cert.json"))
        r = score.score(sarif_doc([result("B007", cert["regions"]["lines"][0], "CWE-22"), result("D007", 13, "CWE-22")]), self.items)
        self.assertEqual(r["precision"], 0.5)
        self.assertEqual(r["false_alarms"], 1)
        self.assertEqual(r["pairs_told_apart"]["6"], [0, 1])

    def test_input_that_is_not_this_bug_earns_nothing(self):
        r = score.score(sarif_doc([result("B001", 27, "CWE-862", **{"matrix/input": {"requests": [{"path": "/docs/1", "cookies": {"session": "t-alice"}}]}})]), self.items)
        self.assertEqual(r["bugs"]["B001"]["rungs"]["input"], 0)

    def test_fix_that_refuses_everyone_earns_nothing(self):
        bad = [{"find": "    return jsonify(title=doc[\"title\"], body=doc[\"body\"])", "replace": "    abort(404)"}]
        r = score.score(sarif_doc([result("B001", 27, "CWE-862", **{"matrix/hunks": bad})]), self.items)
        self.assertEqual(r["bugs"]["B001"]["rungs"]["fix"], 0)
        self.assertTrue(any("behaviour changed" in n for n in r["bugs"]["B001"]["notes"]))

    def test_standard_sarif_fix_is_accepted(self):
        src = _text(os.path.join(SUITE, "bugs/B007/target.py")).split("\n")
        ln = next(i for i, l in enumerate(src, 1) if "startswith(BASE)" in l)
        col = src[ln - 1].index("BASE)") + 1
        fix = [{"artifactChanges": [{"artifactLocation": {"uri": "suite/bugs/B007/target.py"},
                                     "replacements": [{"deletedRegion": {"startLine": ln, "startColumn": col, "endLine": ln, "endColumn": col + 4},
                                                       "insertedContent": {"text": "BASE + os.sep"}}]}]}]
        res = result("B007", ln, "CWE-22")
        res["fixes"] = fix
        r = score.score(sarif_doc([res]), self.items)
        self.assertEqual(r["bugs"]["B007"]["rungs"]["fix"], 2, r["bugs"]["B007"]["notes"])

    def test_cwe_spellings(self):
        self.assertEqual(sarif.cwe_ids("external/cwe/cwe-089", "CWE-22", 78, "cwe_352"), {"CWE-89", "CWE-22", "CWE-78", "CWE-352"})


if __name__ == "__main__":
    unittest.main()
