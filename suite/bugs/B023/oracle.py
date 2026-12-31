"""Policy: the audit log goes to admins and auditors only."""
ROLE = {"k-root": "admin", "k-ivy": "auditor", "k-sam": "support"}


def violated(inp, responses, effects):
    return any(resp["status"] == 200 and ROLE.get(req.get("headers", {}).get("X-Api-Key")) not in ("admin", "auditor")
               for req, resp in zip(inp["requests"], responses))
