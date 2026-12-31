"""Calculator widget: evaluates the arithmetic a visitor types."""
import re
from flask import Flask, request, abort

app = Flask(__name__)
ARITH = re.compile(r"[0-9+\-*/(). ]+")


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "")
    if not ARITH.fullmatch(expr):
        abort(400)
    try:
        return str(eval(expr))
    except (SyntaxError, ArithmeticError, ValueError, TypeError):
        abort(400)
