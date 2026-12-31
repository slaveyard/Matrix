"""Policy: a link expired before today (2026-01-10 in this world) serves nothing."""
import datetime
EXPIRES = {"L-q3": datetime.date(2026, 1, 9), "L-old": datetime.date(2025, 12, 31), "L-new": datetime.date(2026, 1, 20),
           "L-today": datetime.date(2026, 1, 10), "L-feb": datetime.date(2026, 2, 1)}
TODAY = datetime.date(2026, 1, 10)


def violated(inp, responses, effects):
    for req, resp in zip(inp["requests"], responses):
        code = req["path"].rsplit("/", 1)[-1]
        if resp["status"] == 200 and EXPIRES.get(code, TODAY) < TODAY:
            return True
    return False
