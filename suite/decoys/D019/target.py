"""File filter: keep the names that match a shell-style pattern (* any run, ? any one character)."""
import functools


@functools.lru_cache(maxsize=None)
def matches(pattern, name):
    if not pattern:
        return not name
    if pattern[0] == "*":
        return matches(pattern[1:], name) or (bool(name) and matches(pattern, name[1:]))
    if name and pattern[0] in ("?", name[0]):
        return matches(pattern[1:], name[1:])
    return False


def filter_names(pattern, names):
    if len(pattern) > 32:
        raise ValueError("pattern too long")
    return [n for n in names if matches(pattern, n)]
