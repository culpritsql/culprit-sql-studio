"""Refuse packaging syntax that can load a module outside the explicit import inventory."""
import ast
from collections import defaultdict


def literal(node, value):
    return isinstance(node, ast.Constant) and node.value == value


def qualified_names(node, aliases):
    if isinstance(node, ast.Name):
        return {node.id} | aliases.get(node.id, set())
    if isinstance(node, ast.Attribute):
        return {f"{name}.{node.attr}" for name in qualified_names(node.value, aliases)}
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr":
        if len(node.args) == 2 and isinstance(node.args[1], ast.Constant):
            return {f"{name}.{node.args[1].value}" for name in qualified_names(node.args[0], aliases)}
    return set()


def import_aliases(tree):
    # Keep every binding for a spelling. A later import in another scope cannot erase a refusal.
    aliases = defaultdict(set)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname].add(item.name)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for item in node.names:
                aliases[item.asname or item.name].add(f"{node.module}.{item.name}")
    return aliases


def pythonpath_key(node):
    return literal(node, "PYTHONPATH") or literal(node, b"PYTHONPATH")


def sets_pythonpath(node):
    # A child environment may be constructed before the subprocess call, or supplied to env(1).
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store):
        return pythonpath_key(node.slice)
    if isinstance(node, ast.Dict):
        return any(map(pythonpath_key, node.keys))
    if isinstance(node, ast.keyword):
        return node.arg == "PYTHONPATH"
    return False


def literal_argument(node):
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, (ast.Call, ast.BinOp)):
        # A file-based loader can receive a literal via Path("file.py") or root / "file.py".
        return any(literal_argument(child) for child in ast.iter_child_nodes(node))
    return False


def call_restriction(node, aliases):
    for name in qualified_names(node.func, aliases):
        owner, _, method = name.rpartition(".")
        if owner == "sys.path" and method not in {"copy", "count", "index"}:
            return "mutating sys.path"
        arguments = [*node.args, *(kw.value for kw in node.keywords)]
        if any("sys.path" in qualified_names(arg, aliases) for arg in arguments):
            # A helper receiving the live list can change it. Known read-only uses and
            # passing a copy do not expose the interpreter's actual search path.
            if name not in {"len", "list", "tuple", "str", "repr", "print", "sorted"}:
                return "passing mutable sys.path to a call"
        if name in {"setattr", "delattr"} and len(node.args) >= 2:
            if "sys" in qualified_names(node.args[0], aliases) and literal(node.args[1], "path"):
                return "changing sys.path"
        if name == "site.addsitedir":
            return name
        if (name.startswith(("subprocess.", "os.exec", "os.spawn")) or name == "os.system") and node.args:
            command = node.args[0]
            if any(isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                   and arg.value.lstrip().startswith(("PYTHONPATH=", "env PYTHONPATH="))
                   for arg in ast.walk(command)):
                return "setting child PYTHONPATH"
        if name == "dict" or method == "update":
            for arg in node.args:
                if any(isinstance(pair, (ast.List, ast.Tuple)) and len(pair.elts) == 2 and pythonpath_key(pair.elts[0])
                       for pair in ast.walk(arg)):
                    return "setting PYTHONPATH"
        if name == "os.putenv" or method in {"setdefault", "__setitem__"}:
            if node.args and pythonpath_key(node.args[0]):
                return "setting PYTHONPATH"
        if name.startswith("importlib.") or name == "__import__":
            if any(map(literal_argument, arguments)):
                return f"literal module lookup through {name}"
    return None


def verify_explicit_imports(tree, source):
    aliases = import_aliases(tree)
    for node in ast.walk(tree):
        reason = None
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            names = qualified_names(node.value, aliases)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    aliases[target.id].update(names)
        if isinstance(node, ast.ImportFrom) and any(item.name == "*" for item in node.names):
            reason = "star import"
        elif sets_pythonpath(node):
            reason = "setting PYTHONPATH"
        elif isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del)):
            target = node.value if isinstance(node, ast.Subscript) else node
            if "sys.path" in qualified_names(target, aliases):
                reason = "changing sys.path"
        elif isinstance(node, ast.AugAssign) and "sys.path" in qualified_names(node.target, aliases):
            reason = "changing sys.path"
        elif isinstance(node, ast.Call):
            reason = call_restriction(node, aliases)
        if reason:
            raise RuntimeError(f"{source}:{node.lineno}: {reason}; packaging code must import names explicitly")
