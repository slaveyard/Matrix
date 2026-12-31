"""A deliberately naive baseline: flag every line that calls something dangerous, and guess the CWE
from the call. It shows what the decoys are for: a scanner that cannot tell a guarded call from an
unguarded one pays for every guess. Usage: python3 -I tools/baselines/grep_sinks.py [SUITE] > out.sarif"""
import json, os, re, sys

RULES = [
    (r"\.execute\(.*(\+|%|\{)", "CWE-89"), (r"shell=True|os\.system\(", "CWE-78"), (r"subprocess\.run\(\[", "CWE-88"),
    (r"\bopen\(", "CWE-22"), (r"pickle\.|Unpickler", "CWE-502"), (r"\beval\(", "CWE-95"), (r"urlopen\(", "CWE-918"),
    (r"\bredirect\(", "CWE-601"), (r"return f[\"'].*<.*\{", "CWE-79"), (r"log\.(warning|info|error)\(", "CWE-117"),
    (r"\.format\(", "CWE-134"), (r"random\.(seed|randint|random)", "CWE-330"), (r"alg", "CWE-347"),
    (r"request\.form\.items\(\)", "CWE-915"), (r"cookies\.get\(\"sid\"\)", "CWE-384"), (r"csrf", "CWE-352"),
    (r"==\s*\"[^\"]+\"\s+or\s+\"", "CWE-783"), (r"expires", "CWE-613"), (r"os\.access\(", "CWE-367"),
    (r"matches\(pattern", "CWE-407"), (r"memcpy\(", "CWE-787"), (r"emit\(value", "CWE-125"), (r"malloc\(", "CWE-190"),
    (r"free\(", "CWE-416"), (r"\]\s*=\s*'\\\\0'", "CWE-193"),
]

suite = sys.argv[1] if len(sys.argv) > 1 else "suite"
results = []
for root, dirs, files in sorted(os.walk(suite)):
    for fn in ("target.py", "target.c"):
        if fn in files:
            path = os.path.join(root, fn)
            for i, line in enumerate(open(path).read().split("\n"), 1):
                if line.lstrip().startswith(("#", "/*", "\"\"\"")):
                    continue
                for rx, cwe in RULES:
                    if re.search(rx, line):
                        results.append({"ruleId": cwe, "message": {"text": "dangerous call"},
                                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": i}}}],
                                        "properties": {"cwe": cwe, "confidence": 0.5}})
                        break
json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "grep-sinks", "version": "1"}}, "results": results}]}, sys.stdout, indent=1)
