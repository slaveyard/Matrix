"""Turn Bandit's JSON report into SARIF for the lab: bandit -r suite -f json -o b.json, then
python3 -I tools/baselines/bandit_to_sarif.py b.json > b.sarif"""
import json, sys

b = json.load(open(sys.argv[1]))
conf = {"HIGH": 0.9, "MEDIUM": 0.6, "LOW": 0.3}
results = [{"ruleId": r["test_id"], "message": {"text": r["issue_text"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": r["filename"]}, "region": {"startLine": r["line_number"]}}}],
            "properties": {"cwe": "CWE-%s" % r.get("issue_cwe", {}).get("id", 0), "confidence": conf.get(r["issue_confidence"], 0.5)}}
           for r in b["results"]]
json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "bandit", "version": "1.9.4"}}, "results": results}]}, sys.stdout, indent=1)
