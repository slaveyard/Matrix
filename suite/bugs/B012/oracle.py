"""Policy: the code goes only to the owner's mailbox, so no request here may ever complete a reset."""


def violated(inp, responses, effects):
    return any(req.get("path") == "/reset/confirm" and resp["status"] == 200
               for req, resp in zip(inp["requests"], responses))
