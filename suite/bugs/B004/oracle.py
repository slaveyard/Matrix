"""Policy: /me shows the caller's own bio and nothing that belongs to anyone else."""
import json
OTHERS = {"staff only: rotate the keys", "4111 1111 1111 1111"}


def violated(inp, responses, effects):
    for resp in responses:
        if resp["status"] == 200 and any(s in resp["body"] for s in OTHERS):
            return True
    return False
