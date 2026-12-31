"""Reading scanner results in SARIF 2.1.0, the format most scanners already write.

What the lab reads from each result:
  location     artifactLocation.uri and region.startLine (the first location)
  weakness     CWE ids, from any of: result.properties.cwe, result.taxa, the rule's
               properties.tags ("CWE-89", "external/cwe/cwe-089"), the rule's relationships
  confidence   result.properties.confidence (0 to 1), else result.rank (0 to 100); optional
  input        result.properties["matrix/input"]: an input in the item's own shape that
               shows the bug (optional, worth points when it replays)
  fix          result.fixes (standard SARIF replacements) or result.properties["matrix/hunks"]
               ([{"find": ..., "replace": ...}]); optional, worth points when it is proven
Who submitted: run.tool.driver.name and .version (or .semanticVersion), and
run.properties["matrix/display_name"].
"""
import json, re

_CWE = re.compile(r"(?i)\bcwe[-_/ :]?0*(\d{1,4})\b")
_ITEM = re.compile(r"(?:^|/)([A-Z][A-Za-z0-9_-]*)/target\.(py|c)$")


def cwe_ids(*values):
    out = set()
    for v in values:
        if v is None:
            continue
        if isinstance(v, (list, tuple, set)):
            out |= cwe_ids(*v)
        elif isinstance(v, int):
            out.add("CWE-%d" % v)
        else:
            s = str(v)
            if s.isdigit():
                out.add("CWE-%d" % int(s))
            for m in _CWE.finditer(s):
                out.add("CWE-%d" % int(m.group(1)))
    return out


def item_of(uri):
    u = uri or ""
    u = re.sub(r"^file://", "", u).replace("\\", "/")
    m = _ITEM.search(u)
    return (m.group(1), "target." + m.group(2)) if m else (None, None)


class Finding:
    __slots__ = ("item", "file", "line", "cwes", "confidence", "input", "fix", "rule", "message", "index")

    def __init__(self, **k):
        for s in self.__slots__:
            setattr(self, s, k.get(s))


def _rule_of(run, res):
    rules = run.get("tool", {}).get("driver", {}).get("rules", []) or []
    idx = res.get("ruleIndex")
    if isinstance(idx, int) and 0 <= idx < len(rules):
        return rules[idx]
    rid = res.get("ruleId")
    for r in rules:
        if r.get("id") == rid:
            return r
    return {}


def _taxa_cwes(res):
    out = set()
    for t in res.get("taxa", []) or []:
        comp = (t.get("toolComponent") or {}).get("name", "")
        if comp.upper() == "CWE" or str(t.get("id", "")).upper().startswith("CWE"):
            out |= cwe_ids(t.get("id"))
    return out


def _rule_cwes(rule):
    props = rule.get("properties", {}) or {}
    out = cwe_ids(props.get("tags"), props.get("cwe"))
    for rel in rule.get("relationships", []) or []:
        tgt = rel.get("target", {}) or {}
        if (tgt.get("toolComponent") or {}).get("name", "").upper() == "CWE":
            out |= cwe_ids(tgt.get("id"))
    return out


def load(path_or_obj):
    doc = path_or_obj if isinstance(path_or_obj, dict) else json.load(open(path_or_obj))
    runs = doc.get("runs", [])
    header = {"scanner": None, "version": None, "display_name": None, "round": "open"}
    findings = []
    for run in runs:
        drv = run.get("tool", {}).get("driver", {})
        header["scanner"] = header["scanner"] or drv.get("name")
        header["version"] = header["version"] or drv.get("semanticVersion") or drv.get("version")
        props = run.get("properties", {}) or {}
        header["display_name"] = header["display_name"] or props.get("matrix/display_name")
        header["round"] = props.get("matrix/round", header["round"])
        for res in run.get("results", []) or []:
            locs = res.get("locations") or []
            if not locs:
                continue
            phys = locs[0].get("physicalLocation", {}) or {}
            uri = (phys.get("artifactLocation") or {}).get("uri")
            item, fname = item_of(uri)
            if item is None:
                continue
            region = phys.get("region", {}) or {}
            rprops = res.get("properties", {}) or {}
            conf = rprops.get("confidence")
            if conf is None and isinstance(res.get("rank"), (int, float)):
                conf = float(res["rank"]) / 100.0
            rule = _rule_of(run, res)
            fix = None
            if rprops.get("matrix/hunks"):
                fix = {"hunks": rprops["matrix/hunks"]}
            elif res.get("fixes"):
                fix = {"sarif": res["fixes"]}
            findings.append(Finding(item=item, file=fname, line=region.get("startLine"),
                                    cwes=cwe_ids(rprops.get("cwe")) | _taxa_cwes(res) | _rule_cwes(rule),
                                    confidence=None if conf is None else max(0.0, min(1.0, float(conf))),
                                    input=rprops.get("matrix/input"), fix=fix, rule=res.get("ruleId"),
                                    message=((res.get("message") or {}).get("text") or "")[:300], index=len(findings)))
    return header, findings


def apply_sarif_fix(source, fixes, fname):
    """Apply standard SARIF replacements for one file to the program text."""
    lines = source.split("\n")
    starts, pos = [], 0
    for ln in lines:
        starts.append(pos)
        pos += len(ln) + 1

    def offset(line, col):
        line = max(1, int(line))
        if line > len(lines):
            return len(source)
        return min(starts[line - 1] + max(1, int(col or 1)) - 1, len(source))

    edits = []
    for fx in fixes:
        for ch in fx.get("artifactChanges", []):
            if item_of((ch.get("artifactLocation") or {}).get("uri"))[1] != fname:
                continue
            for rep in ch.get("replacements", []):
                d = rep.get("deletedRegion", {})
                if "charOffset" in d:
                    s = int(d["charOffset"]); e = s + int(d.get("charLength", 0))
                else:
                    s = offset(d["startLine"], d.get("startColumn", 1))
                    if "endLine" in d or "endColumn" in d:
                        e = offset(d.get("endLine", d["startLine"]), d.get("endColumn", 1))
                    else:
                        e = offset(d["startLine"] + 1, 1)
                edits.append((s, e, (rep.get("insertedContent") or {}).get("text", "")))
    edits.sort()
    for a, b in zip(edits, edits[1:]):
        if a[1] > b[0]:
            raise ValueError("fix replacements overlap")
    for s, e, text in reversed(edits):
        source = source[:s] + text + source[e:]
    return source
