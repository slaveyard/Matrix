"""The C track: real memory bugs, judged by AddressSanitizer and UndefinedBehaviorSanitizer.

A C lab program defines `int entry(const unsigned char *data, size_t size)` and may call
`void emit(const void *p, size_t n)` to produce output. The harness copies every input into a
heap block of exactly its size, so reading one byte past the input is caught too. A sanitizer
report, a signal or a hang on an input is a violation; the report's first frame inside target.c
is where the harm happens.
"""
import hashlib, os, re, shutil, struct, subprocess, tempfile

HARNESS = r'''
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
int entry(const unsigned char *data, size_t size);
static FILE *out_;
void emit(const void *p, size_t n) {
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) fprintf(out_, "%02x", b[i]);
}
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    long start = atol(argv[2]);
    out_ = stdout;
    if (!f) return 2;
    for (long idx = 0;; idx++) {
        uint32_t len;
        if (fread(&len, 4, 1, f) != 1) break;
        unsigned char *tmp = (unsigned char *)malloc(len ? len : 1);
        if (len && fread(tmp, 1, len, f) != len) return 3;
        if (idx < start) { free(tmp); continue; }
        unsigned char *exact = (unsigned char *)malloc(len);
        if (len) memcpy(exact, tmp, len);
        free(tmp);
        fprintf(out_, "B %ld\n", idx); fflush(out_);
        int r = entry(exact, len);
        fprintf(out_, "\nE %ld %d\n", idx, r); fflush(out_);
        free(exact);
    }
    return 0;
}
'''

CFLAGS = ["-std=c11", "-O0", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all", "-Wno-unused-result"]
ENV = {"ASAN_OPTIONS": "detect_leaks=0:halt_on_error=1:abort_on_error=0:symbolize=1:allocator_may_return_null=1",
       "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"}
_CACHE = os.path.join(tempfile.gettempdir(), "matrix-c-cache")


def compiler():
    return os.environ.get("MATRIX_CC") or shutil.which("gcc") or shutil.which("clang")


def build(source, coverage=False):
    """Compile a variant; cached by the source text."""
    os.makedirs(_CACHE, exist_ok=True)
    key = hashlib.sha256((source + ("cov" if coverage else "")).encode()).hexdigest()[:20]
    d = os.path.join(_CACHE, key)
    exe = os.path.join(d, "bin")
    if os.path.exists(exe):
        return exe, d
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "target.c"), "w") as f:
        f.write(source)
    with open(os.path.join(d, "harness.c"), "w") as f:
        f.write(HARNESS)
    flags = ["-std=c11", "-O0", "-g", "--coverage"] if coverage else CFLAGS
    r = subprocess.run([compiler(), *flags, "harness.c", "target.c", "-o", "bin"], cwd=d, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError("compile failed:\n" + r.stderr)
    return exe, d


def _pack(inputs, path):
    with open(path, "wb") as f:
        for x in inputs:
            b = bytes.fromhex(x["hex"])
            f.write(struct.pack("<I", len(b)))
            f.write(b)


_FRAME = re.compile(r"#\d+ 0x[0-9a-f]+ in (\S+) \S*target\.c:(\d+)")
_UB = re.compile(r"target\.c:(\d+):\d+: runtime error: (.*)")
_KIND = re.compile(r"ERROR: AddressSanitizer: (attempting [\w-]+|[\w-]+)")
_ACC = re.compile(r"(READ|WRITE) of size (\d+)")


def _report(stderr):
    m = _KIND.search(stderr)
    if m:
        f = _FRAME.search(stderr)
        a = _ACC.search(stderr)
        return {"k": "asan", "v": m.group(1) + ((" " + a.group(1).lower()) if a else ""),
                "line": int(f.group(2)) if f else None, "func": f.group(1) if f else None}
    m = _UB.search(stderr)
    if m:
        return {"k": "ubsan", "v": m.group(2).strip(), "line": int(m.group(1)), "func": None}
    if "SEGV" in stderr or "signal" in stderr:
        f = _FRAME.search(stderr)
        return {"k": "signal", "v": "crash", "line": int(f.group(2)) if f else None, "func": f.group(1) if f else None}
    return {"k": "crash", "v": "abnormal exit", "line": None, "func": None}


def run_all(source, inputs, timeout=60):
    """Run every input. Returns a list of (violated, output_text, report_or_None)."""
    exe, d = build(source)
    res = [None] * len(inputs)
    with tempfile.TemporaryDirectory() as td:
        pk = os.path.join(td, "in.bin")
        _pack(inputs, pk)
        start = 0
        while start < len(inputs):
            try:
                p = subprocess.run([exe, pk, str(start)], capture_output=True, text=True, timeout=timeout,
                                   env={**os.environ, **ENV}, errors="replace")
                stdout, stderr, hung = p.stdout, p.stderr, False
            except subprocess.TimeoutExpired as e:
                stdout = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
                stderr, hung = "", True
            cur, buf = None, []
            for line in stdout.split("\n"):
                if line.startswith("B "):
                    cur, buf = int(line.split()[1]), []
                elif line.startswith("E ") and cur is not None:
                    ret = line.split()[2]
                    res[cur] = (False, "".join(buf) + "|" + ret, None)
                    cur = None
                elif cur is not None:
                    buf.append(line)
            if cur is None:
                break                          # finished without a violation
            rep = {"k": "hang", "v": "timeout", "line": None, "func": None} if hung else _report(stderr)
            res[cur] = (True, "", rep)
            start = cur + 1
    return res


def executable_lines_and_hits(source, inputs):
    """Line coverage of target.c over the inputs, with gcov. Returns (executable, hit)."""
    exe, d = build(source, coverage=True)
    for f in os.listdir(d):
        if f.endswith(".gcda"):
            os.remove(os.path.join(d, f))
    with tempfile.TemporaryDirectory() as td:
        pk = os.path.join(td, "in.bin")
        _pack(inputs, pk)
        subprocess.run([exe, pk, "0"], capture_output=True, timeout=120, cwd=d)
    g = subprocess.run(["gcov", "-t", "-o", d, os.path.join(d, "target.c")], cwd=d, capture_output=True, text=True)
    executable, hit = set(), set()
    for line in g.stdout.split("\n"):
        parts = line.split(":", 2)
        if len(parts) < 3:
            continue
        cnt, ln = parts[0].strip(), parts[1].strip()
        if not ln.isdigit() or int(ln) == 0 or cnt == "-":
            continue
        executable.add(int(ln))
        if cnt not in ("#####", "====="):
            hit.add(int(ln))
    return executable, hit


def function_spans(source):
    """(name, first, last) for each top-level function definition in plain lab C."""
    out, lines = [], source.split("\n")
    i = 0
    head = re.compile(r"^[A-Za-z_][\w \*]*?\b([A-Za-z_]\w*)\s*\([^;]*\)\s*\{?\s*$")
    while i < len(lines):
        m = head.match(lines[i])
        if m and not lines[i].startswith((" ", "\t")):
            depth, j, opened = 0, i, False
            while j < len(lines):
                depth += lines[j].count("{") - lines[j].count("}")
                opened = opened or "{" in lines[j]
                if opened and depth == 0:
                    break
                j += 1
            out.append((m.group(1), i + 1, j + 1))
            i = j + 1
        else:
            i += 1
    return out
