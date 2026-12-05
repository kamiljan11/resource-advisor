"""Structural guarantee: the package contains no code path that deletes data.

Allowed exception: desktop.uninstall() removes the program's own three .desktop files and icon, by exact name.
"""

from __future__ import annotations

import ast
import pathlib
import re

PKG = pathlib.Path(__file__).resolve().parent.parent / "resource_advisor"
ANY_RECEIVER = {"unlink", "rmdir", "rmtree", "removedirs", "truncate"}  # Path.unlink(), shutil.rmtree(), ...
MODULE_ONLY = {"remove", "move", "rename", "replace"}  # only as os.X / shutil.X (str.replace is fine)
DOCKER_ALLOWED = {"ps", "stats", "inspect", "system", "stop"}
# command fragments that delete or mass-kill (prose such as "volumes" in a docstring is fine)
FORBIDDEN = re.compile(r"\bprune\b|\brmi\b|volume rm|\brm -|[\"']rm[\"']|--volumes|\bpkill\b|\bkillall\b|kill -9")


def delete_like_calls(tree):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if isinstance(f, ast.Name) and f.id in ANY_RECEIVER | MODULE_ONLY:
            yield node, f.id
        elif isinstance(f, ast.Attribute):
            receiver = f.value.id if isinstance(f.value, ast.Name) else ""
            if f.attr in ANY_RECEIVER or (f.attr in MODULE_ONLY and receiver in ("os", "shutil")):
                yield node, f.attr


def enclosing_function(tree, target):
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef) and any(n is target for n in ast.walk(fn)):
            return fn.name
    return ""


def test_no_delete_calls_outside_uninstall():
    for py in PKG.glob("*.py"):
        tree = ast.parse(py.read_text())
        for node, name in delete_like_calls(tree):
            where = (py.name, enclosing_function(tree, node))
            assert where == ("desktop.py", "uninstall"), f"delete-like call {name} in {where}"


def test_docker_is_only_called_with_read_or_stop():
    for py in PKG.glob("*.py"):
        tree = ast.parse(py.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.List) and node.elts and isinstance(node.elts[0], ast.Constant) \
                    and node.elts[0].value == "docker":
                sub = node.elts[1]
                assert isinstance(sub, ast.Constant) and sub.value in DOCKER_ALLOWED, f"{py.name}: docker {sub}"


def test_no_forbidden_words_in_code():
    for py in [*PKG.glob("*.py"), PKG / "ui.html"]:
        m = FORBIDDEN.search(py.read_text())
        assert m is None, f"{m.group(0)!r} found in {py.name}"


def test_signals_only_in_actions():
    for py in PKG.glob("*.py"):
        text = py.read_text()
        if py.name != "actions.py":
            assert "SIGKILL" not in text and "SIGTERM" not in text and "os.kill" not in text, py.name


def test_no_shell_true():
    for py in PKG.glob("*.py"):
        assert "shell=True" not in py.read_text(), py.name
