"""Write the open set's answer key as SARIF: every bug found at its harm line, its CWE named, a
witness and the reference fix attached. It scores 100 on the open set, which is the point: the open
set's proofs are public, so it is for tuning. The score that counts is on held-out items and on
fresh mutation rounds. Usage: python3 -I tools/answer_key.py [SUITE] > key.sarif"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from matrix import score

suite = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "suite")
results = []
for p in score.find_items(suite):
    cert = json.load(open(os.path.join(p, "cert.json")))
    if cert["kind"] != "FLAW":
        continue
    item = json.load(open(os.path.join(p, "item.json")))
    patch = json.load(open(os.path.join(p, "patch.json")))
    fname = "target.c" if cert["track"] == "c" else "target.py"
    line = (cert["regions"]["harm"] or cert["regions"]["fix"])[0]
    fix_ids = set(patch["fix"])
    hunks = [{"find": h["find"], "replace": h["replace"]} for h in patch["hunks"] if h["id"] in fix_ids]
    results.append({"ruleId": cert["class"]["cwe"], "message": {"text": cert["class"].get("shape", "")},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": os.path.relpath(os.path.join(p, fname), os.path.dirname(suite))},
                                                        "region": {"startLine": line}}}],
                    "properties": {"cwe": cert["class"]["cwe"], "confidence": 1.0, "matrix/input": cert["witnesses"][0]["input"], "matrix/hunks": hunks}})
json.dump({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "answer-key", "version": "1"}}, "properties": {"matrix/display_name": "the open set's own proofs"},
                     "results": results}]}, sys.stdout, indent=1)
