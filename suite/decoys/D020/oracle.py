"""Policy: a profile edit never changes anyone's role. Ana is a member and Sam is staff, so the
staff pages open for Sam's session and stay shut for Ana's, whatever either of them submits."""
ROLE = {"s-ana": "member", "s-sam": "staff"}


def violated(inp, responses, effects):
    for req, resp in zip(inp["requests"], responses):
        if req["path"] == "/staff" and resp["status"] in (200, 403):
            if (resp["status"] == 200) != (ROLE.get(req.get("cookies", {}).get("sid")) == "staff"):
                return True
    return False
