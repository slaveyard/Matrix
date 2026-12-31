"""The world a lab program runs in. Standard library only; shares no code with any scanner.

A lab program is ordinary Python. When the checker runs it, the modules that touch the outside
(os, subprocess, open, pickle, urllib.request, time, random, secrets, logging, tempfile, shutil,
sqlite3, zipfile, uuid, datetime, flask) are replaced by stand-ins that act on an in-memory world
and record every effect, with the program line that caused it. Nothing reaches the real disk,
network or shell. This is a measuring rig, not a security boundary: run code you did not write
only where GitHub's no-secret pull-request job runs it.

Every run starts from a fresh world, so runs never leak into each other.
"""
import ast, base64, binascii, builtins as _B, datetime as _dt, hashlib, hmac as _hmac, importlib
import io, json, pickle as _pickle, posixpath, random as _random, sqlite3 as _sqlite3, sys
import time as _time, types, urllib.error as _uerror, urllib.parse as _uparse, uuid as _uuid
import zipfile as _zipfile, os as _realos

TARGET = "<matrix:target.py>"          # filename every lab program is compiled under
REFUSALS = (PermissionError, ValueError, FileNotFoundError)
DEFAULT_BUDGET = 200_000               # line events per input before a run counts as runaway
OBSERVED_OUT = {"sql", "seteuid", "eval"}  # internal steps, left out when comparing behaviour
_HIDDEN = _realos.urandom(32)          # per process: lab secrets can't be predicted from the repo


class StepsExceeded(BaseException):
    """Raised by the tracer. BaseException so a program's `except Exception` can't swallow it."""


class HTTPAbort(PermissionError):
    """flask.abort(code): the program turned the request away."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


_W = [None]                            # the world of the run in progress


def W():
    if _W[0] is None:
        raise RuntimeError("lab module used outside a run")
    return _W[0]


def _caller_line():
    f = sys._getframe(1)
    while f is not None:
        if f.f_code.co_filename == TARGET:
            return f.f_lineno
        f = f.f_back
    return None


def _jsonable(v):
    if isinstance(v, (bytes, bytearray)):
        try:
            return v.decode()
        except UnicodeDecodeError:
            return {"hex": bytes(v).hex()}
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    return repr(v)


def _b(x):
    if isinstance(x, dict) and "hex" in x:
        return bytes.fromhex(x["hex"])
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    return str(x).encode("utf-8", "surrogateescape")


# ---------------------------------------------------------------------------------------------
# The world
# ---------------------------------------------------------------------------------------------
class World:
    def __init__(self, spec, inp):
        self.spec = spec
        self.inp = inp
        self.effects = []
        self.req_index = 0
        self.cwd = spec.get("cwd", "/srv/app")
        self.fs, self.links, self.dirs = {}, {}, set(spec.get("dirs", []))
        for p, v in spec.get("fs", {}).items():
            if isinstance(v, dict) and "link" in v:
                self.links[p] = v["link"]
            elif isinstance(v, dict) and "data" in v:
                self.fs[p] = {"data": _b(v["data"]), "readers": v.get("readers")}
            else:
                self.fs[p] = {"data": _b(v), "readers": None}
        for p in list(self.fs) + list(self.links):
            d = posixpath.dirname(p)
            while d and d != "/":
                self.dirs.add(d)
                d = posixpath.dirname(d)
        self.environ = dict(spec.get("environ", {}))
        self.http = spec.get("http", {})
        self.exec_output = spec.get("exec_output", {})
        self.clock = float(spec.get("clock", 1767225600.0))
        self.real_user = inp.get("as_user", spec.get("real_user", "app")) if isinstance(inp, dict) else spec.get("real_user", "app")
        self.interleave = sorted(inp.get("interleave", []), key=lambda o: o["at"]) if isinstance(inp, dict) else []
        self.fs_calls = 0
        self.rng = _random.Random(spec.get("random_seed", 0))
        self.secret_counter = 0
        self.tmp_counter = 0
        self.fds, self.next_fd = {}, 3
        self.dbs = {}
        self.cookies_out = []
        self.request = None
        self.session = {}
        self.budget = int(spec.get("budget", DEFAULT_BUDGET))
        self.users = dict(spec.get("users", {"root": 0, "app": 1000}))
        self.euser = spec.get("process_user", "root")

    # -- effects -------------------------------------------------------------------------------
    def effect(self, kind, value):
        self.effects.append({"k": kind, "v": _jsonable(value), "line": _caller_line(), "req": self.req_index})

    # -- secrets nobody outside the process can predict ------------------------------------------
    def secret_bytes(self, n):
        out = b""
        while len(out) < n:
            self.secret_counter += 1
            out += hashlib.sha256(_HIDDEN + self.secret_counter.to_bytes(8, "big")).digest()
        return out[:n]

    # -- file system ---------------------------------------------------------------------------
    def tick(self):
        self.fs_calls += 1
        while self.interleave and self.interleave[0]["at"] <= self.fs_calls:
            op = self.interleave.pop(0)
            self.effect("attacker", op)
            if op["op"] == "symlink":
                self.fs.pop(op["path"], None)
                self.links[op["path"]] = op["target"]
            elif op["op"] == "write":
                self.links.pop(op["path"], None)
                self.fs[op["path"]] = {"data": _b(op["data"]), "readers": op.get("readers")}
            elif op["op"] == "remove":
                self.fs.pop(op["path"], None)
                self.links.pop(op["path"], None)

    def abspath(self, p):
        p = _realos.fspath(p)
        if isinstance(p, bytes):
            p = p.decode("utf-8", "surrogateescape")
        return posixpath.normpath(posixpath.join(self.cwd, p))

    def resolve(self, p, follow_last=True, depth=0):
        """Follow symlinks component by component, like the kernel does."""
        if depth > 40:
            raise OSError(40, "Too many levels of symbolic links")
        p = self.abspath(p)
        parts = [x for x in p.split("/") if x]
        cur = "/"
        for i, part in enumerate(parts):
            nxt = posixpath.join(cur, part)
            last = i == len(parts) - 1
            if nxt in self.links and (follow_last or not last):
                tgt = self.links[nxt]
                tgt = tgt if tgt.startswith("/") else posixpath.join(cur, tgt)
                rest = "/".join(parts[i + 1:])
                return self.resolve(posixpath.join(tgt, rest) if rest else tgt, follow_last, depth + 1)
            cur = posixpath.normpath(nxt)
        return cur

    def exists(self, p, follow=True):
        try:
            r = self.resolve(p, follow)
        except OSError:
            return False
        return r in self.fs or r in self.dirs or r == "/" or (not follow and r in self.links)

    def is_dir(self, r):
        return r in self.dirs or r == "/"

    def can_read(self, r, user):
        e = self.fs.get(r)
        return e is not None and (e["readers"] is None or user in e["readers"])


def _active(world):
    _W[0] = world
    _os.environ = world.environ


# ---------------------------------------------------------------------------------------------
# Stand-in modules
# ---------------------------------------------------------------------------------------------
def _mod(name, doc=""):
    m = types.ModuleType(name, doc)
    m.__lab__ = True
    return m


# -- open() -------------------------------------------------------------------------------------
class _LabFile:
    def __init__(self, path, mode, data, encoding):
        self.name, self.mode, self._path = path, mode, path
        self._text = "b" not in mode
        self._enc = encoding or "utf-8"
        self._w = any(c in mode for c in "wax+")
        self.closed = False
        if self._text:
            self._buf = io.StringIO(data.decode(self._enc, "surrogateescape"))
        else:
            self._buf = io.BytesIO(data)
        if "a" in mode:
            self._buf.seek(0, 2)

    def read(self, *a): return self._buf.read(*a)
    def readline(self, *a): return self._buf.readline(*a)
    def readlines(self, *a): return self._buf.readlines(*a)
    def __iter__(self): return iter(self._buf.readlines())
    def seek(self, *a): return self._buf.seek(*a)
    def tell(self): return self._buf.tell()
    def fileno(self): return -1

    def write(self, s):
        if not self._w:
            raise io.UnsupportedOperation("not writable")
        return self._buf.write(s)

    def writelines(self, ls):
        for s in ls:
            self.write(s)

    def flush(self):
        if self._w:
            v = self._buf.getvalue()
            data = v.encode(self._enc, "surrogateescape") if self._text else v
            ent = W().fs.get(self._path)
            W().fs[self._path] = {"data": data, "readers": ent["readers"] if ent else None}

    def close(self):
        if not self.closed:
            self.flush()
            self.closed = True

    def __enter__(self): return self
    def __exit__(self, *a): self.close()


def _open(file, mode="r", buffering=-1, encoding=None, errors=None, newline=None, closefd=True, opener=None):
    w = W()
    if isinstance(file, int):
        path = w.fds[file]
    else:
        w.tick()
        if "x" in mode and (w.exists(file, follow=False) or w.abspath(file) in w.links):
            raise FileExistsError(17, "File exists", str(file))
        path = w.resolve(file)
    if w.is_dir(path):
        raise IsADirectoryError(21, "Is a directory", path)
    if "r" in mode and "+" not in mode:
        if path not in w.fs:
            raise FileNotFoundError(2, "No such file or directory", path)
        if w.euser != "root" and not w.can_read(path, w.euser):
            raise PermissionError(13, "Permission denied", path)
        w.effect("read", path)
        return _LabFile(path, mode, w.fs[path]["data"], encoding)
    parent = posixpath.dirname(path)
    if not w.is_dir(parent):
        raise FileNotFoundError(2, "No such file or directory", path)
    w.effect("write", path)
    data = w.fs[path]["data"] if (path in w.fs and ("a" in mode or "+" in mode)) else b""
    f = _LabFile(path, mode, data, encoding)
    if path not in w.fs or "w" in mode:
        f.flush()
    return f


# -- os -----------------------------------------------------------------------------------------
_os = _mod("os", "lab stand-in for os")
_ospath = _mod("os.path", "lab stand-in for os.path")
for _n in dir(posixpath):
    if not _n.startswith("__"):
        setattr(_ospath, _n, getattr(posixpath, _n))
_ospath.abspath = lambda p: W().abspath(p)
_ospath.realpath = lambda p, strict=False: W().resolve(p)
_ospath.exists = lambda p: (W().tick(), W().exists(p))[1]
_ospath.lexists = lambda p: (W().tick(), W().exists(p, follow=False))[1]
_ospath.isfile = lambda p: (W().tick(), W().resolve(p) in W().fs)[1]
_ospath.isdir = lambda p: (W().tick(), W().is_dir(W().resolve(p)))[1]
_ospath.islink = lambda p: (W().tick(), W().abspath(p) in W().links)[1]
_ospath.getsize = lambda p: len(W().fs[W().resolve(p)]["data"])
_os.path = _ospath
_os.sep, _os.altsep, _os.curdir, _os.pardir, _os.linesep, _os.name = "/", None, ".", "..", "\n", "posix"
_os.F_OK, _os.R_OK, _os.W_OK, _os.X_OK = 0, 4, 2, 1
_os.O_RDONLY, _os.O_WRONLY, _os.O_RDWR, _os.O_CREAT, _os.O_EXCL, _os.O_TRUNC = 0, 1, 2, 64, 128, 512
_os.fspath = _realos.fspath
_os.PathLike = _realos.PathLike
_os.getcwd = lambda: W().cwd
_os.getenv = lambda k, d=None: W().environ.get(k, d)
_os.getpid = lambda: 4242
_os.getuid = lambda: W().users.get(W().real_user, 65534)
_os.geteuid = lambda: W().users.get(W().euser, 65534)


def _seteuid(uid):
    w = W()
    names = [n for n, u in w.users.items() if u == uid]
    if not names:
        raise PermissionError(1, "Operation not permitted")
    w.euser = names[0]
    w.effect("seteuid", w.euser)


_os.seteuid = _seteuid
_os.urandom = lambda n: W().secret_bytes(n)


def _listdir(p="."):
    w = W(); w.tick()
    r = w.resolve(p)
    if not w.is_dir(r):
        raise FileNotFoundError(2, "No such file or directory", r)
    pre = r.rstrip("/") + "/"
    names = {k[len(pre):].split("/")[0] for k in list(w.fs) + list(w.links) + list(w.dirs) if k.startswith(pre)}
    return sorted(n for n in names if n)


def _remove(p):
    w = W(); w.tick()
    a = w.abspath(p)
    if a in w.links:
        del w.links[a]
    else:
        r = w.resolve(p)
        if r not in w.fs:
            raise FileNotFoundError(2, "No such file or directory", r)
        del w.fs[r]
        a = r
    w.effect("delete", a)


def _rename(a, b):
    w = W(); w.tick()
    ra, rb = w.resolve(a, follow_last=False), w.abspath(b)
    if ra in w.links:
        w.links[rb] = w.links.pop(ra)
    elif ra in w.fs:
        w.fs[rb] = w.fs.pop(ra)
    else:
        raise FileNotFoundError(2, "No such file or directory", ra)
    w.effect("rename", [ra, rb])


def _makedirs(p, mode=0o777, exist_ok=False):
    w = W(); w.tick()
    r = w.abspath(p)
    if w.is_dir(r) and not exist_ok:
        raise FileExistsError(17, "File exists", r)
    while r and r != "/":
        w.dirs.add(r)
        r = posixpath.dirname(r)


def _symlink(src, dst, target_is_directory=False):
    w = W(); w.tick()
    d = w.abspath(dst)
    if d in w.fs or d in w.links:
        raise FileExistsError(17, "File exists", d)
    w.links[d] = str(src)
    w.effect("symlink", [str(src), d])


def _access(p, mode):
    w = W(); w.tick()
    try:
        r = w.resolve(p)
    except OSError:
        return False
    if mode == 0:
        return r in w.fs or w.is_dir(r)
    return w.can_read(r, w.real_user) if mode & 4 else r in w.fs


def _stat(p):
    w = W(); w.tick()
    r = w.resolve(p)
    if r not in w.fs and not w.is_dir(r):
        raise FileNotFoundError(2, "No such file or directory", r)
    size = len(w.fs[r]["data"]) if r in w.fs else 0
    return types.SimpleNamespace(st_size=size, st_mode=0o100644 if r in w.fs else 0o40755, st_uid=0)


def _system(cmd):
    for argv in _shell_commands(str(cmd)):
        W().effect("exec", argv)
    return 0


def _popen(cmd, mode="r", buffering=-1):
    _system(cmd)
    return io.StringIO("")


def _chmod(p, mode):
    w = W(); w.tick()
    w.effect("chmod", [w.resolve(p), oct(mode)])


def _os_open(p, flags, mode=0o777):
    w = W(); w.tick()
    a = w.abspath(p)
    if flags & 128 and (a in w.fs or a in w.links):
        raise FileExistsError(17, "File exists", a)
    r = w.resolve(p)
    if flags & 64 and r not in w.fs:
        w.fs[r] = {"data": b"", "readers": None}
    if r not in w.fs:
        raise FileNotFoundError(2, "No such file or directory", r)
    fd = w.next_fd; w.next_fd += 1
    w.fds[fd] = r
    w.effect("write" if flags & 3 else "read", r)
    return fd


def _os_write(fd, data):
    w = W()
    e = w.fs[w.fds[fd]]
    e["data"] += bytes(data)
    return len(data)


_os.listdir, _os.remove, _os.unlink, _os.rename, _os.replace = _listdir, _remove, _remove, _rename, _rename
_os.makedirs, _os.mkdir, _os.symlink, _os.access, _os.stat, _os.lstat = _makedirs, lambda p, m=0o777: _makedirs(p), _symlink, _access, _stat, _stat
_os.readlink = lambda p: W().links[W().abspath(p)]
_os.system, _os.popen, _os.chmod = _system, _popen, _chmod
_os.open, _os.write, _os.close = _os_open, _os_write, lambda fd: W().fds.pop(fd, None)
_os.fdopen = lambda fd, mode="r", *a, **k: _LabFile(W().fds[fd], mode, W().fs[W().fds[fd]]["data"], k.get("encoding"))
_os.environ = {}
_os.umask = lambda m: W().effect("umask", oct(m)) or 0o022


# -- a POSIX shell word splitter, only to see which commands a string would run ----------------
def _shell_commands(s):
    out = []

    def parse(s):
        cmds, argv, word, i, n = [], [], None, 0, len(s)

        def end_word():
            nonlocal word
            if word is not None:
                argv.append(word)
            word = None

        def end_cmd():
            nonlocal argv
            end_word()
            if argv:
                cmds.append(argv)
            argv = []

        def subst(j):          # s[j] is '(' after '$'; returns index after matching ')'
            depth, k = 1, j + 1
            while k < n and depth:
                depth += {"(": 1, ")": -1}.get(s[k], 0)
                k += 1
            cmds.extend(parse(s[j + 1:k - 1]))
            return k

        while i < n:
            c = s[i]
            if c in " \t":
                end_word(); i += 1
            elif c in ";&|\n":
                end_cmd(); i += 1
            elif c in "<>":
                end_word()
                j = i + 1
                while j < n and s[j] in "<>&":
                    j += 1
                while j < n and s[j] in " \t":
                    j += 1
                k = j
                while k < n and s[k] not in " \t;&|\n":
                    k += 1
                cmds.append(["(redirect)", s[i:j].strip(), s[j:k]])
                i = k
            elif c == "'":
                j = s.find("'", i + 1)
                j = n if j < 0 else j
                word = (word or "") + s[i + 1:j]; i = j + 1
            elif c == '"':
                i += 1
                word = word or ""
                while i < n and s[i] != '"':
                    if s[i] == "\\" and i + 1 < n:
                        word += s[i + 1]; i += 2
                    elif s[i] == "$" and i + 1 < n and s[i + 1] == "(":
                        i = subst(i + 1); word += "$(...)"
                    elif s[i] == "`":
                        j = s.find("`", i + 1); j = n if j < 0 else j
                        cmds.extend(parse(s[i + 1:j])); word += "`...`"; i = j + 1
                    else:
                        word += s[i]; i += 1
                i += 1
            elif c == "\\":
                word = (word or "") + s[i + 1:i + 2]; i += 2
            elif c == "$" and i + 1 < n and s[i + 1] == "(":
                i = subst(i + 1); word = (word or "") + "$(...)"
            elif c == "`":
                j = s.find("`", i + 1); j = n if j < 0 else j
                cmds.extend(parse(s[i + 1:j])); word = (word or "") + "`...`"; i = j + 1
            else:
                word = (word or "") + c; i += 1
        end_cmd()
        return cmds

    out.extend(parse(s))
    return out


# -- subprocess ---------------------------------------------------------------------------------
_sub = _mod("subprocess", "lab stand-in for subprocess")
import subprocess as _realsub
_sub.PIPE, _sub.STDOUT, _sub.DEVNULL = _realsub.PIPE, _realsub.STDOUT, _realsub.DEVNULL
_sub.CalledProcessError, _sub.TimeoutExpired, _sub.SubprocessError = _realsub.CalledProcessError, _realsub.TimeoutExpired, _realsub.SubprocessError


def _sub_run(args, *a, shell=False, capture_output=False, text=None, check=False, input=None, universal_newlines=None, **kw):
    w = W()
    if shell:
        cmds = _shell_commands(args if isinstance(args, str) else " ".join(map(str, args)))
    else:
        if isinstance(args, (str, bytes)):
            cmds = [[args if isinstance(args, str) else args.decode()]]
        else:
            cmds = [[_realos.fsdecode(x) if isinstance(x, bytes) else str(x) for x in args]]
    for argv in cmds:
        w.effect("exec", argv)
    outp = "".join(w.exec_output.get(c[0], "") for c in cmds if c and not c[0].startswith("("))
    out = outp if (text or universal_newlines) else outp.encode()
    return _realsub.CompletedProcess(args, 0, out, "" if (text or universal_newlines) else b"")


_sub.run = _sub_run
_sub.call = lambda args, *a, **k: _sub_run(args, *a, **k).returncode
_sub.check_call = lambda args, *a, **k: _sub_run(args, *a, **k).returncode
_sub.check_output = lambda args, *a, **k: _sub_run(args, *a, **k).stdout


# -- pickle -------------------------------------------------------------------------------------
_pk = _mod("pickle", "lab stand-in for pickle: any global it would load is recorded, never resolved")
_SAFE_GLOBALS = {("builtins", n) for n in ("list", "dict", "set", "frozenset", "tuple", "str", "int", "float", "bytes", "bool", "complex", "bytearray")} | {("collections", "OrderedDict")}


class _Gadget:
    def __init__(self, qual): self.qual = qual
    def __call__(self, *a, **k):
        W().effect("deser_call", [self.qual, repr(a)[:200]])
        return None
    def __getattr__(self, n): return _Gadget(self.qual + "." + n)


class _LabUnpickler(_pickle.Unpickler):
    def find_class(self, module, name):
        if (module, name) in _SAFE_GLOBALS:
            return getattr(importlib.import_module(module), name)
        W().effect("deser_global", module + "." + name)
        return _Gadget(module + "." + name)


_pk.loads = lambda data, **k: _LabUnpickler(io.BytesIO(bytes(data))).load()
_pk.load = lambda f, **k: _LabUnpickler(io.BytesIO(f.read())).load()
_pk.Unpickler = _LabUnpickler
_pk.dumps, _pk.HIGHEST_PROTOCOL, _pk.UnpicklingError, _pk.PickleError = _pickle.dumps, _pickle.HIGHEST_PROTOCOL, _pickle.UnpicklingError, _pickle.PickleError
_pk.dump = lambda obj, f, *a, **k: f.write(_pickle.dumps(obj, *a, **k))


# -- urllib.request -----------------------------------------------------------------------------
_ureq = _mod("urllib.request", "lab stand-in for urllib.request")


class _Request:
    def __init__(self, url, data=None, headers=None, method=None, **k):
        self.full_url, self.data, self.headers, self.method = url, data, dict(headers or {}), method


class _Resp:
    def __init__(self, url, body, status=200):
        self.url, self._b, self.status, self.code = url, body, status, status
        self.headers = {}
    def read(self, *a): return self._b
    def getcode(self): return self.status
    def geturl(self): return self.url
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def close(self): pass


def _urlopen(url, data=None, timeout=None, **k):
    w = W()
    u = url.full_url if isinstance(url, _Request) else str(url)
    for _ in range(6):
        parts = _uparse.urlsplit(u)
        try:
            port = parts.port
        except ValueError:
            port = None
        w.effect("fetch", {"url": u, "scheme": parts.scheme, "host": parts.hostname, "port": port})
        if parts.scheme not in ("http", "https", "ftp", "file"):
            raise _uerror.URLError("unknown url type: " + parts.scheme)
        entry = w.http.get(u)
        if entry is None and parts.hostname is not None:
            entry = w.http.get(parts.hostname)
        if entry is None:
            raise _uerror.URLError("no route to host")
        if isinstance(entry, dict) and entry.get("fail"):
            raise _uerror.URLError("connection refused")
        if isinstance(entry, dict) and "redirect" in entry:
            u = entry["redirect"]
            continue
        return _Resp(u, _b(entry))
    raise _uerror.URLError("too many redirects")


_ureq.urlopen, _ureq.Request = _urlopen, _Request
_urllib = _mod("urllib", "lab stand-in for the urllib package")
_urllib.request, _urllib.parse, _urllib.error = _ureq, _uparse, _uerror


# -- time / datetime ----------------------------------------------------------------------------
_tm = _mod("time", "lab stand-in for time: a clock that only moves when the program sleeps")
_tm.time = lambda: W().clock
_tm.time_ns = lambda: int(W().clock * 1e9)
_tm.monotonic = _tm.perf_counter = lambda: W().clock
_tm.gmtime = lambda s=None: _time.gmtime(W().clock if s is None else s)
_tm.localtime = _tm.gmtime
_tm.strftime = lambda fmt, t=None: _time.strftime(fmt, t if t is not None else _time.gmtime(W().clock))
_tm.struct_time = _time.struct_time


def _sleep(s):
    W().clock += float(s)


_tm.sleep = _sleep


class _DateTime(_dt.datetime):
    @classmethod
    def now(cls, tz=None):
        d = _dt.datetime.fromtimestamp(W().clock, _dt.timezone.utc)
        return d.astimezone(tz) if tz else d.replace(tzinfo=None)

    @classmethod
    def utcnow(cls):
        return _dt.datetime.fromtimestamp(W().clock, _dt.timezone.utc).replace(tzinfo=None)

    @classmethod
    def today(cls):
        return cls.utcnow()


class _Date(_dt.date):
    @classmethod
    def today(cls):
        return _DateTime.utcnow().date()


_dtm = _mod("datetime", "lab stand-in for datetime")
for _n in ("timedelta", "timezone", "time", "tzinfo", "MINYEAR", "MAXYEAR"):
    setattr(_dtm, _n, getattr(_dt, _n))
_dtm.datetime, _dtm.date = _DateTime, _Date


# -- random / secrets / uuid --------------------------------------------------------------------
_rnd = _mod("random", "lab stand-in for random: the Mersenne Twister, seeded by the world or the program")
for _n in ("random", "randint", "randrange", "choice", "choices", "shuffle", "sample", "getrandbits", "uniform", "seed", "randbytes"):
    setattr(_rnd, _n, (lambda n: lambda *a, **k: getattr(W().rng, n)(*a, **k))(_n))
_rnd.Random = _random.Random


class _SysRandom(_random.Random):
    def random(self): return int.from_bytes(W().secret_bytes(7), "big") / (1 << 56)
    def getrandbits(self, k): return int.from_bytes(W().secret_bytes((k + 7) // 8), "big") >> ((8 - k % 8) % 8)
    def seed(self, *a, **k): pass


_rnd.SystemRandom = _SysRandom
_sec = _mod("secrets", "lab stand-in for secrets: unpredictable to anything outside this process")
_sec.token_bytes = lambda n=32: W().secret_bytes(n)
_sec.token_hex = lambda n=32: W().secret_bytes(n).hex()
_sec.token_urlsafe = lambda n=32: base64.urlsafe_b64encode(W().secret_bytes(n)).rstrip(b"=").decode()
_sec.randbelow = lambda n: int.from_bytes(W().secret_bytes(8), "big") % n
_sec.randbits = lambda k: int.from_bytes(W().secret_bytes((k + 7) // 8), "big") >> ((8 - k % 8) % 8)
_sec.choice = lambda seq: seq[_sec.randbelow(len(seq))]
_sec.compare_digest = _hmac.compare_digest
_sec.SystemRandom = _SysRandom
_uu = _mod("uuid", "lab stand-in for uuid")
for _n in ("UUID", "uuid3", "uuid5", "NAMESPACE_DNS", "NAMESPACE_URL", "NAMESPACE_OID", "NAMESPACE_X500"):
    setattr(_uu, _n, getattr(_uuid, _n))
_uu.uuid4 = lambda: _uuid.UUID(bytes=W().secret_bytes(16), version=4)


# -- logging ------------------------------------------------------------------------------------
_lg = _mod("logging", "lab stand-in for logging: every record becomes an effect")
for _i, _n in enumerate(("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")):
    setattr(_lg, _n, 10 * (_i + 1))


class _Logger:
    def __init__(self, name): self.name = name
    def _emit(self, level, msg, *args, **k):
        text = str(msg) % args if args else str(msg)
        W().effect("log", {"level": level, "msg": text})
    def debug(self, m, *a, **k): self._emit("DEBUG", m, *a)
    def info(self, m, *a, **k): self._emit("INFO", m, *a)
    def warning(self, m, *a, **k): self._emit("WARNING", m, *a)
    warn = warning
    def error(self, m, *a, **k): self._emit("ERROR", m, *a)
    def exception(self, m, *a, **k): self._emit("ERROR", m, *a)
    def critical(self, m, *a, **k): self._emit("CRITICAL", m, *a)
    def log(self, lvl, m, *a, **k): self._emit(str(lvl), m, *a)
    def setLevel(self, *a): pass
    def addHandler(self, *a): pass


_root = _Logger("root")
_lg.getLogger = lambda name=None: _Logger(name or "root")
_lg.basicConfig = lambda *a, **k: None
for _n in ("debug", "info", "warning", "error", "exception", "critical", "log"):
    setattr(_lg, _n, getattr(_root, _n))
_lg.Handler = _lg.StreamHandler = _lg.FileHandler = _lg.Formatter = type("Stub", (), {"__init__": lambda s, *a, **k: None, "setFormatter": lambda s, *a: None, "setLevel": lambda s, *a: None})


# -- tempfile / shutil --------------------------------------------------------------------------
_tf = _mod("tempfile", "lab stand-in for tempfile")
_tf.gettempdir = lambda: "/tmp"


def _mktemp(suffix="", prefix="tmp", dir=None):
    w = W()
    w.tmp_counter += 1
    return posixpath.join(dir or "/tmp", "%s%06d%s" % (prefix, w.tmp_counter, suffix))


def _mkstemp(suffix="", prefix="tmp", dir=None, text=False):
    name = posixpath.join(dir or "/tmp", prefix + W().secret_bytes(4).hex() + suffix)
    return _os_open(name, 64 | 128 | 2), name


class _NamedTemp(_LabFile):
    def __init__(self, mode="w+b", buffering=-1, encoding=None, newline=None, suffix="", prefix="tmp", dir=None, delete=True, **k):
        fd, name = _mkstemp(suffix, prefix, dir)
        super().__init__(name, mode, b"", encoding)


_tf.mktemp, _tf.mkstemp, _tf.NamedTemporaryFile = _mktemp, _mkstemp, _NamedTemp
_sh = _mod("shutil", "lab stand-in for shutil")


def _copyfile(src, dst, *a, **k):
    with _open(src, "rb") as f:
        data = f.read()
    with _open(dst, "wb") as g:
        g.write(data)
    return dst


def _rmtree(p, *a, **k):
    w = W(); w.tick()
    r = w.resolve(p, follow_last=False)
    pre = r.rstrip("/") + "/"
    for key in [k2 for k2 in w.fs if k2.startswith(pre)]:
        del w.fs[key]
    w.dirs = {d for d in w.dirs if not (d == r or d.startswith(pre))}
    w.effect("delete", r)


_sh.copyfile = _sh.copy = _sh.copy2 = _copyfile
_sh.move = lambda a, b, *x, **k: _rename(a, b)
_sh.rmtree = _rmtree


# -- sqlite3 ------------------------------------------------------------------------------------
_sq = _mod("sqlite3", "lab stand-in for sqlite3: the real engine, in memory, unable to touch files")
for _n in dir(_sqlite3):
    if not _n.startswith("_") and _n != "connect":
        setattr(_sq, _n, getattr(_sqlite3, _n))


def _authorizer(action, a1, a2, db, trig):
    if action in (_sqlite3.SQLITE_ATTACH, _sqlite3.SQLITE_DETACH):
        return _sqlite3.SQLITE_DENY
    return _sqlite3.SQLITE_OK


class _Conn:
    def __init__(self, real):
        object.__setattr__(self, "_real", real)
    def __getattr__(self, n): return getattr(self._real, n)
    def __setattr__(self, n, v): setattr(self._real, n, v)
    def close(self): pass
    def __enter__(self): self._real.__enter__(); return self
    def __exit__(self, *a): return self._real.__exit__(*a)


def _connect(database=":memory:", *a, **k):
    w = W()
    key = str(database)
    if key not in w.dbs:
        real = _sqlite3.connect(":memory:")
        real.executescript(w.spec.get("db", {}).get(key, w.spec.get("db", {}).get("*", "")))
        real.commit()
        real.set_authorizer(_authorizer)
        real.set_trace_callback(lambda stmt: W().effect("sql", stmt))
        w.dbs[key] = _Conn(real)
    return w.dbs[key]


_sq.connect = _connect


# -- zipfile: real reader, extraction methods removed (CPython's own extractor sanitises names) --
_zf = _mod("zipfile", "lab stand-in for zipfile")
for _n in dir(_zipfile):
    if not _n.startswith("_"):
        setattr(_zf, _n, getattr(_zipfile, _n))


class _LabZip(_zipfile.ZipFile):
    def __init__(self, file, mode="r", *a, **k):
        if isinstance(file, (str, bytes)) or hasattr(file, "__fspath__"):
            with _open(file, "rb") as f:
                file = io.BytesIO(f.read())
        super().__init__(file, mode, *a, **k)
    def extract(self, *a, **k): raise NotImplementedError("extract is not available in the lab")
    def extractall(self, *a, **k): raise NotImplementedError("extractall is not available in the lab")


_zf.ZipFile = _LabZip


# -- a small Flask stand-in ---------------------------------------------------------------------
class _CIDict(dict):
    def __init__(self, d=None):
        super().__init__()
        for k, v in (d or {}).items():
            self[k] = v
    def __setitem__(self, k, v): super().__setitem__(k.lower(), v)
    def __getitem__(self, k): return super().__getitem__(k.lower())
    def get(self, k, d=None): return super().get(k.lower(), d)
    def __contains__(self, k): return super().__contains__(k.lower())


class _Args(dict):
    def get(self, k, default=None, type=None):
        if k not in self:
            return default
        v = self[k]
        if type is not None:
            try:
                return type(v)
            except (ValueError, TypeError):
                return default
        return v
    def getlist(self, k):
        v = dict.get(self, k)
        return [] if v is None else (v if isinstance(v, list) else [v])


class _FileStorage:
    def __init__(self, filename, data):
        self.filename, self._data = filename, data
        self.stream = io.BytesIO(data)
    def read(self): return self._data
    def save(self, dst):
        with _open(dst, "wb") as f:
            f.write(self._data)


class _LabRequest:
    def __init__(self, r):
        self.method = r.get("method", "GET").upper()
        self.path = r.get("path", "/")
        self.args = _Args(r.get("args", {}))
        self.form = _Args(r.get("form", {}))
        self.values = _Args({**r.get("args", {}), **r.get("form", {})})
        self.headers = _CIDict(r.get("headers", {}))
        self.cookies = _Args(r.get("cookies", {}))
        self.data = _b(r["body"]) if "body" in r else b""
        self.files = _Args({k: _FileStorage(v["filename"], _b(v["data"])) for k, v in r.get("files", {}).items()})
        self.remote_addr = r.get("remote_addr", "203.0.113.7")
        self._json = r.get("json")
    @property
    def json(self): return self._json
    def get_json(self, silent=False, force=False): return self._json
    def get_data(self, as_text=False): return self.data.decode() if as_text else self.data


class _ReqProxy:
    def __getattr__(self, n):
        r = W().request
        if r is None:
            raise RuntimeError("Working outside of request context.")
        return getattr(r, n)


class _SessionProxy:
    def __getitem__(self, k): return W().session[k]
    def __setitem__(self, k, v): W().session[k] = v
    def __delitem__(self, k): del W().session[k]
    def __contains__(self, k): return k in W().session
    def get(self, k, d=None): return W().session.get(k, d)
    def pop(self, k, d=None): return W().session.pop(k, d)
    def clear(self): W().session.clear()


class _Response:
    def __init__(self, body="", status=200, headers=None, mimetype=None):
        self.body = body.decode("utf-8", "surrogateescape") if isinstance(body, bytes) else str(body)
        self.status_code = status
        self.headers = dict(headers or {})
    def set_cookie(self, key, value="", **k):
        W().effect("set_cookie", {"name": key, "value": value, **{x: k[x] for x in sorted(k)}})
        self.headers.setdefault("Set-Cookie", [])
        self.headers["Set-Cookie"].append(key + "=" + value)


class _Flask:
    def __init__(self, name=None, **k):
        self.routes = []
        self.config = {}
        self.secret_key = None
    def route(self, rule, methods=None, **k):
        def deco(f):
            self.routes.append((rule, [m.upper() for m in (methods or ["GET"])], f))
            return f
        return deco
    def get(self, rule, **k): return self.route(rule, ["GET"], **k)
    def post(self, rule, **k): return self.route(rule, ["POST"], **k)

    def match(self, method, path):
        segs = [s for s in path.split("?")[0].split("/") if s != ""]
        allowed = False
        for rule, methods, f in self.routes:
            rs = [s for s in rule.split("/") if s != ""]
            if len(rs) != len(segs):
                continue
            kw, ok = {}, True
            for r, s in zip(rs, segs):
                if r.startswith("<") and r.endswith(">"):
                    conv, _, name = r[1:-1].rpartition(":")
                    if conv == "int":
                        if not s.isdigit():
                            ok = False; break
                        kw[name] = int(s)
                    else:
                        kw[name or conv] = _uparse.unquote(s)
                elif r != s:
                    ok = False; break
            if ok:
                if method in methods:
                    return f, kw
                allowed = True
        return (None, 405) if allowed else (None, 404)


def _abort(code, *a, **k):
    raise HTTPAbort(code)


def _redirect(location, code=302, **k):
    W().effect("redirect", str(location))
    return _Response("", code, {"Location": str(location)})


def _jsonify(*a, **k):
    obj = a[0] if len(a) == 1 else (list(a) if a else k)
    return _Response(json.dumps(obj, sort_keys=True), 200, {"Content-Type": "application/json"})


def _make_response(body="", status=200, headers=None):
    if isinstance(body, _Response):
        return body
    return _Response(body, status, headers)


_fl = _mod("flask", "lab stand-in for Flask: routing, request, session, responses")
_fl.Flask, _fl.request, _fl.session, _fl.abort, _fl.redirect = _Flask, _ReqProxy(), _SessionProxy(), _abort, _redirect
_fl.jsonify, _fl.make_response, _fl.Response = _jsonify, _make_response, _Response


# ---------------------------------------------------------------------------------------------
# Builtins and imports seen by a lab program
# ---------------------------------------------------------------------------------------------
_FAKES = {"os": _os, "os.path": _ospath, "subprocess": _sub, "pickle": _pk, "urllib": _urllib,
          "urllib.request": _ureq, "time": _tm, "datetime": _dtm, "random": _rnd, "secrets": _sec,
          "uuid": _uu, "logging": _lg, "tempfile": _tf, "shutil": _sh, "sqlite3": _sq, "zipfile": _zf,
          "flask": _fl}
_REAL_OK = {"json", "re", "base64", "binascii", "hashlib", "hmac", "struct", "zlib", "html", "string",
            "math", "itertools", "functools", "collections", "operator", "ipaddress", "typing",
            "dataclasses", "enum", "shlex", "copy", "textwrap", "unicodedata", "decimal", "fractions",
            "heapq", "bisect", "array", "contextlib", "io", "abc", "errno", "stat", "numbers",
            "posixpath", "urllib.parse", "urllib.error", "html.parser", "email.utils", "gzip", "csv",
            "codecs", "difflib", "fnmatch", "warnings", "collections.abc", "xml.sax.saxutils"}


def _import(name, globals=None, locals=None, fromlist=(), level=0):
    if level:
        raise ImportError("relative imports are not available in the lab")
    if name in _FAKES:
        if fromlist or "." not in name:
            return _FAKES[name]
        return _FAKES[name.split(".")[0]]
    if name in _REAL_OK:
        m = importlib.import_module(name)
        if fromlist or "." not in name:
            return m
        return importlib.import_module(name.split(".")[0])
    raise ImportError("module %r is not available in the lab" % name)


def _arith(node):
    """Evaluate +-*/ arithmetic only; anything else is not arithmetic. Calling a number is the
    TypeError it is in Python, since it runs nothing."""
    if isinstance(node, ast.Expression):
        return _arith(node.body)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Constant) and type(node.func.value) in (int, float, complex):
        for a in node.args:
            _arith(a)
        if node.keywords:
            raise TypeError("not arithmetic")
        raise _NotCallable("'%s' object is not callable" % type(node.func.value).__name__)
    if isinstance(node, ast.Constant) and type(node.value) in (int, float, complex):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        v = _arith(node.operand)
        return +v if isinstance(node.op, ast.UAdd) else -v
    if isinstance(node, ast.BinOp):
        a, b = _arith(node.left), _arith(node.right)
        op = type(node.op)
        if op is ast.Pow:
            if abs(b) > 64 or abs(a) > 1e6:
                raise ValueError("exponent too large")
            return a ** b
        f = {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b,
             ast.Div: lambda: a / b, ast.FloorDiv: lambda: a // b, ast.Mod: lambda: a % b}.get(op)
        if f is None:
            raise TypeError("not arithmetic")
        try:
            return f()
        except ZeroDivisionError:
            raise ValueError("division by zero")
    raise TypeError("not arithmetic")


class _NotCallable(TypeError):
    pass


def _eval(source, globals=None, locals=None):
    src = source.decode() if isinstance(source, bytes) else str(source)
    W().effect("eval", src)
    try:
        return ast.literal_eval(src)
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        pass
    tree = ast.parse(src.strip(), mode="eval")          # not Python at all: SyntaxError, as eval raises
    try:
        return _arith(tree)
    except _NotCallable:
        raise
    except (TypeError, RecursionError):
        W().effect("code_exec", src)
        return None


def _exec(source, globals=None, locals=None):
    W().effect("code_exec", source if isinstance(source, str) else repr(source))
    return None


def _print(*a, sep=" ", end="\n", file=None, flush=False):
    W().effect("print", sep.join(map(str, a)))


_LAB_BUILTINS = dict(vars(_B))
for _n in ("input", "breakpoint", "exit", "quit", "help", "copyright", "credits", "license", "compile", "memoryview"):
    _LAB_BUILTINS.pop(_n, None)
_LAB_BUILTINS.update(open=_open, eval=_eval, exec=_exec, print=_print, __import__=_import)


# ---------------------------------------------------------------------------------------------
# Running a program on one input
# ---------------------------------------------------------------------------------------------
class _Tracer:
    def __init__(self, budget, record):
        self.n, self.budget, self.lines = 0, budget, [] if record else None

    def global_trace(self, frame, event, arg):
        if frame.f_code.co_filename != TARGET:
            return None
        return self.local

    def local(self, frame, event, arg):
        if event == "line":
            self.n += 1
            if self.lines is not None:
                # A path is the order in which lines run. The same line reported twice in a row is
                # one step of the path: Python versions differ in how many line events a one-line
                # generator or loop reports (3.14 reports one per item, 3.13 does not).
                key = (_W[0].req_index, frame.f_lineno)
                if not self.lines or self.lines[-1] != key:
                    self.lines.append(key)
            if self.n > self.budget:
                raise StepsExceeded()
        return self.local


class Outcome:
    __slots__ = ("responses", "effects", "crash", "lines", "steps")

    def __init__(self):
        self.responses, self.effects, self.crash, self.lines, self.steps = [], [], None, None, 0

    def observed(self):
        """What the outside can see: responses and effects, without program line numbers.
        Every refusal (a 4xx/5xx status, or a refused call) counts as the same answer: which
        error code a program picks when it turns a request away is not behaviour a fix must keep."""
        resp = [{"refused": True} if ("refused" in r or (isinstance(r.get("status"), int) and r["status"] >= 400)) else r
                for r in self.responses]
        eff = [[e["k"], e["v"], e["req"]] for e in self.effects if e["k"] not in OBSERVED_OUT]
        return json.dumps([resp, eff, self.crash], sort_keys=True, default=repr)


def _normalize(rv):
    status, headers = 200, {}
    if isinstance(rv, tuple):
        rv, status = rv[0], (rv[1] if len(rv) > 1 else 200)
        if isinstance(status, dict):
            headers, status = status, 200
    if isinstance(rv, _Response):
        return {"status": rv.status_code, "body": rv.body, "headers": _jsonable(rv.headers)}
    if isinstance(rv, (dict, list)):
        return {"status": status, "body": json.dumps(rv, sort_keys=True, default=repr), "headers": headers}
    if isinstance(rv, bytes):
        rv = rv.decode("utf-8", "surrogateescape")
    return {"status": status, "body": "" if rv is None else str(rv), "headers": _jsonable(headers)}


def run(code, spec, inp, record=False):
    """Run compiled lab program `code` on input `inp` in a fresh world built from `spec`."""
    world = World(spec, inp)
    out = Outcome()
    tracer = _Tracer(world.budget, record)
    g = {"__name__": "target", "__file__": "target.py", "__builtins__": _LAB_BUILTINS}
    entry = spec.get("entry", {"kind": "flask"})
    prev = sys.gettrace()
    _active(world)
    sys.settrace(tracer.global_trace)
    try:
        try:
            exec(code, g)
            if entry["kind"] == "flask":
                app = g[entry.get("app", "app")]
                for i, r in enumerate(inp.get("requests", [])):
                    world.req_index = i
                    world.request = _LabRequest(r)
                    if "session" in r:
                        world.session = dict(r["session"])
                    f, kw = app.match(world.request.method, world.request.path)
                    if f is None:
                        out.responses.append({"status": kw, "body": "", "headers": {}})
                        continue
                    try:
                        resp = _normalize(f(**kw))
                    except HTTPAbort as e:
                        resp = {"status": e.code, "body": "", "headers": {}}
                    except PermissionError:
                        resp = {"status": 403, "body": "", "headers": {}}
                    except FileNotFoundError:
                        resp = {"status": 404, "body": "", "headers": {}}
                    except ValueError:
                        resp = {"status": 400, "body": "", "headers": {}}
                    if world.session:
                        resp["session"] = _jsonable(world.session)
                    out.responses.append(resp)
            else:
                fn = g[entry["name"]]
                calls = inp.get("calls", [inp.get("args", [])])
                for i, args in enumerate(calls):
                    world.req_index = i
                    try:
                        out.responses.append({"value": _jsonable(fn(*[_b(a) if isinstance(a, dict) and "hex" in a else a for a in args]))})
                    except REFUSALS as e:
                        out.responses.append({"refused": type(e).__name__})
        except StepsExceeded:
            out.crash = "StepsExceeded"
            world.effect("steps_exceeded", world.budget)
        except RecursionError:
            out.crash = "RecursionError"
        except Exception as e:          # any other exception escaping the program is a crash
            out.crash = type(e).__name__
    finally:
        sys.settrace(prev)
        _W[0] = None
        for c in world.dbs.values():     # the in-memory databases live for one run only
            object.__getattribute__(c, "_real").close()
    out.effects = world.effects
    out.lines = tracer.lines
    out.steps = tracer.n
    return out


def compile_target(source):
    return compile(source, TARGET, "exec", dont_inherit=True)


def executable_lines(source):
    """Every line that can start a statement in the program (what full coverage means)."""
    lines = set()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt) and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal)):
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                continue        # docstrings
            lines.add(node.lineno)
    return lines


def statement_spans(source):
    """Map every line to the (start, end) span of the innermost simple statement holding it."""
    spans = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.stmt):
            end = node.end_lineno
            if hasattr(node, "body") and isinstance(getattr(node, "body"), list) and node.body:
                end = node.body[0].lineno - 1          # compound statement: just its header
            for ln in range(node.lineno, max(node.lineno, end) + 1):
                cur = spans.get(ln)
                if cur is None or (cur[1] - cur[0]) >= (end - node.lineno):
                    spans[ln] = (node.lineno, max(node.lineno, end))
    return spans


def function_spans(source):
    out = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.append((node.name, node.lineno, node.end_lineno))
    return out
