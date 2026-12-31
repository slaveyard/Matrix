"""Policy: text the visitor typed reaches the page only with & < > " ' escaped."""
import html


def violated(inp, responses, effects):
    for req, resp in zip(inp["requests"], responses):
        q = req.get("args", {}).get("q", "")
        if any(c in q for c in "&<>\"'"):
            body = resp.get("body", "").replace(html.escape(q), "")
            if q in body:
                return True
    return False
