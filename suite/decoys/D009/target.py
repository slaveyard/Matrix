"""Print helper. It runs as root and prints a file for the user who asked, if that user may read it."""
import os


def show(path):
    try:
        return read_for_user(path)
    except IsADirectoryError:
        raise PermissionError(path)


def read_for_user(path):
    if not os.access(path, os.R_OK):
        raise PermissionError(path)
    os.seteuid(os.getuid())
    try:
        with open(path) as f:
            return f.read()
    finally:
        os.seteuid(0)
