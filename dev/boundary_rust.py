"""Rust source and module selection shared by the architecture checks (no Cargo invocation)."""
from functools import cache, cached_property
from os import sep
from typing import NamedTuple
import re
import tomllib

# Each alternative begins with a letter or sign of its own. The search then skips all others, which takes a third of the time.
RUST_TOKENS = re.compile(r'''//[^\n]*|/\*|r(\#*)".*?"\1|br(\#*)".*?"\2|"[^"\\]*(?:\\.[^"\\]*)*"|b"[^"\\]*(?:\\.[^"\\]*)*"
                         |'(?:\\.|[^'\\\n])'|b'(?:\\.|[^'\\\n])' ''', re.S | re.X)
BRACES = re.compile(r"[{}]")
BRACKETS = re.compile(r"[\[\]]")
PARENTHESES = re.compile(r"[()]")
BLOCK_DELIMITERS = re.compile(r"/\*|\*/")


def blank(text):
    return "\n".join([" " * len(line) for line in text.split("\n")])


def after_balanced(text, start, delimiters, opener):
    depth = 1
    for token in delimiters.finditer(text, start):
        depth += 1 if token[0] == opener else -1
        if not depth:
            return token.end()
    raise RuntimeError(f"unclosed {opener} at source offset {start - 1}")


@cache  # Many rules ask for the same file.
def mask_tokens(text, *, literals=False):
    pieces = []
    pos = 0
    while match := RUST_TOKENS.search(text, pos):
        end = match.end()
        if match[0] == "/*":
            end = after_balanced(text, end, BLOCK_DELIMITERS, "/*")
        pieces.append(text[pos:match.start()])
        value = text[match.start():end]
        pieces.append(blank(value) if literals or value.startswith(("//", "/*")) else value)
        pos = end
    return "".join(pieces) + text[pos:]


def rust_ascii_string(literal):
    if literal.startswith("r"):
        return literal.split('"', 1)[1].rsplit('"', 1)[0]

    # Decode Rust escapes that can spell ASCII key names and skip escaped line endings.
    def decode(match):
        if digits := match[1] or match[2]:
            return chr(int(digits.replace("_", ""), 16))
        return "" if match[0][1:].startswith(("\n", "\r\n")) else match[0]

    return re.sub(r"\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F_]+)\}|\r?\n[ \t\r\n]*|.)",
                  decode, literal[1:-1])


def rust_string_literals(code):
    """Keep strings and Rust literal concatenations with their source locations."""
    if "concat" in code:
        syntax = mask_tokens(code, literals=True)
        ranges = []
        for call in re.finditer(r"\bconcat\s*!\s*\(", syntax):
            if ranges and call.start() < ranges[-1][1]:
                continue
            end = after_balanced(syntax, call.end(), PARENTHESES, "(")
            pieces = RUST_TOKENS.finditer(code, call.end(), end)
            yield call.start(), "".join(rust_ascii_string(piece[0].removeprefix("b")) for piece in pieces)
            ranges.append((call.start(), end))
        code = blank_ranges(code, ranges)
    for token in RUST_TOKENS.finditer(code):
        spelling = token[0].removeprefix("b")
        if spelling.startswith(('"', 'r')):
            yield token.start(), rust_ascii_string(spelling)


def comma_separated(body):
    start = depth = 0
    for token in re.finditer(r"->|[,(){}<>\[\]]", body):
        if token[0] == "," and not depth:
            yield start, body[start:token.start()]
            start = token.end()
        elif token[0] in "([{<":
            depth += 1
        elif token[0] in ")]}>" and depth:
            depth -= 1
    yield start, body[start:]


FOR_TESTS = re.compile(r'test|feature\s*=\s*"(?:native-)?test-support"')
FOR_UNIT_TESTS = re.compile("test")  # Another package's tests can use what the features above switch on.


def cfg_without_tests(expr, *, resolve=None, off=FOR_TESTS):
    """Keep unknown predicates possible. A build may supply known feature or target facts."""
    expr = expr.strip()
    if off.fullmatch(expr):
        return False
    group = re.fullmatch(r"(any|all|not)\s*\((.*)\)", expr, re.S)
    if not group:
        return resolve(expr) if resolve is not None else None
    values = [cfg_without_tests(arg, resolve=resolve, off=off) for _, arg in comma_separated(group[2]) if arg.strip()]
    if group[1] == "not":
        return not values[0] if len(values) == 1 and values[0] is not None else None
    decisive = group[1] == "any"
    if decisive in values:
        return decisive
    return None if None in values else not decisive


ATTR = re.compile(r"#\s*(!?)\s*\[")
FOLLOWING_ATTRIBUTE = re.compile(r"\s*#\s*\[")
TEST_ATTR = re.compile(r"(?:\w+\s*::\s*)*test(?:\s*\(.*\))?$", re.S)


def item_end(syntax, start):
    # Attributes may guard a struct field, variant or expression as well as an item.
    # Comparison operators in macro arguments (for example assert!(a <= b)) do not open type parameters.
    # Skip a complete token tree before looking for the delimiter terminating the guarded item.
    depth = 0
    skip = start
    for token in re.finditer(r"!\s*[({\[]|[()\[\]{}<>,;]", syntax[start:]):
        ch = token[0]
        offset = start + token.start()
        if offset < skip:
            continue
        if ch.startswith("!"):
            opening = ch[-1]
            skip = after_balanced(syntax, start + token.end(), {"(": PARENTHESES, "[": BRACKETS, "{": BRACES}[opening], opening)
            if opening == "{" and not depth:
                return skip
            continue
        if not depth:
            if ch == "{":
                return after_balanced(syntax, offset + 1, BRACES, "{")
            if ch in ",;":
                return offset + 1
            if ch in "})]":
                return offset
        if ch in "([<{":
            depth += 1
        elif ch in ")]>}" and depth and syntax[offset-1:offset+1] != "->":
            depth -= 1
    raise RuntimeError("unterminated test-only Rust item")


def test_only_ranges(body, off=FOR_TESTS):
    # Test code is a test target, a #[test] item, or an item impossible with test/test-support off,
    # including its external modules. Other cfg predicates are possible; cfg_attr and generated modules are not expanded.
    if "test" not in body or "#" not in body:
        return []
    syntax = mask_tokens(body, literals=True)
    excluded = []
    skip_to = 0
    for attr in ATTR.finditer(syntax):
        if attr.start() < skip_to:
            continue
        end = after_balanced(syntax, attr.end(), BRACKETS, "[")
        contents = body[attr.end():end - 1].strip()
        cfg = re.fullmatch(r"cfg\s*\((.*)\)", contents, re.S)
        if not TEST_ATTR.fullmatch(contents) and not (cfg and cfg_without_tests(cfg[1], off=off) is False):
            continue
        if attr[1]:
            start, end = containing_block(syntax, attr.start())
            if start:
                end -= 1
        else:
            start = attr.start()
            while other := FOLLOWING_ATTRIBUTE.match(syntax, end):
                end = after_balanced(syntax, other.end(), BRACKETS, "[")
            end = item_end(syntax, end)
        excluded.append((start, end))
        skip_to = end
    return excluded


def blank_ranges(text, ranges):
    for start, end in reversed(ranges):
        text = text[:start] + blank(text[start:end]) + text[end:]
    return text


DOC_ATTRIBUTE = re.compile(r"#\s*!?\s*\[\s*doc\s*=")


def without_doc_attributes(code):
    if "doc" not in code or not DOC_ATTRIBUTE.search(code):
        return code
    syntax = mask_tokens(code, literals=True)
    return blank_ranges(code, [(m.start(), after_balanced(syntax, m.end(), BRACKETS, "["))
                              for m in DOC_ATTRIBUTE.finditer(syntax)])


class RustText(NamedTuple):
    raw: str
    code: str


def production_views(text):
    code = mask_tokens(text)
    excluded = test_only_ranges(code)
    return RustText(blank_ranges(text, excluded), blank_ranges(code, excluded))


def production_source(text):
    return production_views(text).code


def module_surface(syntax):
    """Mask brace interiors. Item headers and opening delimiters retain their source offsets."""
    pieces = []
    pos = 0
    while (start := syntax.find("{", pos)) >= 0:
        end = after_balanced(syntax, start + 1, BRACES, "{")
        pieces.extend((syntax[pos:start + 1], blank(syntax[start + 1:end - 1]), "}"))
        pos = end
    return "".join(pieces) + syntax[pos:]


def module_item_surface(surface):
    """Mask parenthesized and bracketed groups on an already brace-masked module surface."""
    ranges = []
    end = 0
    for token in re.finditer(r"[\[(]", surface):
        if token.start() < end:
            continue
        delimiters = PARENTHESES if token[0] == "(" else BRACKETS
        end = after_balanced(surface, token.end(), delimiters, token[0])
        ranges.append((token.start(), end))
    return blank_ranges(surface, ranges)


class Module:
    def __init__(self, path, name, body, syntax, offset=0):
        self.path, self.name = path, name
        self.body, self.syntax, self.offset = body, syntax, offset

    @cached_property
    def surface(self):
        return module_surface(self.syntax)


MOD = re.compile(r"\bmod\s+(\w+)\s*([;{])")
PATH_ATTR = re.compile(r'#\s*\[\s*path\s*=\s*"([^"]+)"\s*\](?:\s*#\[[^]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?$')


def modules_in_file(path, name, body, syntax, offset=0):
    """A parent module's text excludes inline children; children retain original file offsets."""
    children = []
    pieces = []
    pos = 0
    for decl in MOD.finditer(syntax):
        if decl.start() < pos or decl[2] == ";":
            continue
        end = after_balanced(syntax, decl.end(), BRACES, "{")
        children.extend(modules_in_file(path, (*name, decl[1]), body[decl.end():end-1],
                                        syntax[decl.end():end-1], offset + decl.end()))
        pieces.extend((syntax[pos:decl.end()], blank(syntax[decl.end():end-1]), "}"))
        pos = end
    return [Module(path, name, body, "".join(pieces) + syntax[pos:], offset), *children]


def manifest_site(manifest, *spellings):
    """tomllib has no source spans. Point at the declaration spelling on a manifest error."""
    lines = manifest.read_text().splitlines()
    for spelling in filter(None, spellings):
        for line, text in enumerate(lines, 1):
            if spelling in text and not text.lstrip().startswith("#"):
                return f"{manifest}:{line}"
    return f"{manifest}:1"


def explicit_target(crate, kind, entry, base, package):
    manifest = crate / "Cargo.toml"
    name = entry.get("name", "")
    if "path" in entry:
        candidates = [crate / entry["path"]]
    elif name:
        candidates = [base / f"{name}.rs", base / name / "main.rs"]
        if kind == "bin" and package.get("name") == name:
            candidates.append(crate / "src/main.rs")
    else:
        candidates = []
    found = [path for path in candidates if path.is_file()]
    if len(found) != 1:
        site = manifest_site(manifest, entry.get("path"), name, f"[[{kind}]]")
        raise RuntimeError(f"{site}: expected one source for {kind} target {name!r}, found {len(found)}")
    return found[0]


class RustSources:
    """New ceilings follow Cargo targets and production mod declarations, including literal #[path].
    Their module walk does not expand include!. Reading a file for a legacy rule never registers a module.
    """
    def __init__(self, root, *, strict=None, include_tests=False):
        if strict is None:
            manifest = root / "Cargo.toml"
            workspace = tomllib.loads(manifest.read_text()).get("workspace", {}) if manifest.is_file() else {}
            strict = "members" in workspace
        self.strict = strict
        self.include_tests = include_tests
        self.root = root
        self._saved = {}
        self._files = []
        self._text = {}
        self.modules = {}
        self.target_modules = {}
        self._file_modules = {}
        self._loaded = set()

    def saved(self, path):
        """The whole text of a file. A dozen rules read the same ones."""
        if path not in self._saved:
            self._saved[path] = path.read_text(encoding="utf-8")
        return self._saved[path]

    def files(self):
        """Every Rust file with its path from the root. Test and build targets count too, and what no package compiles."""
        for base in () if self._files else (self.root / directory for directory in ("crates", "tests", "app/src-tauri")):
            self._files += [(path, path.relative_to(self.root)) for path in sorted(base.rglob("*.rs"))
                            if "target" not in path.relative_to(base).parts]
        return self._files

    def read(self, path):
        if path not in self._text:
            text = self.saved(path)
            self._text[path] = RustText(text, mask_tokens(text)) if self.include_tests else production_views(text)
        return self._text[path]

    def _load_file(self, path, module_name, module_dir, visited, target):
        key = (path, module_name)
        if key in visited:
            return
        visited.add(key)
        if key not in self._file_modules:
            body = self.read(path).code
            group = list(modules_in_file(path, module_name, body, mask_tokens(body, literals=True)))
            self._file_modules[key] = group
            self.modules.setdefault(path, []).extend(group)
        target.extend(self._file_modules[key])
        for module in self._file_modules[key]:
            inline = module.name[len(module_name):]
            base = module_dir.joinpath(*inline)
            for decl in MOD.finditer(module.surface):
                if decl[2] != ";":
                    continue
                # Only the contiguous attributes of this declaration can redirect it.
                prefix = module.body[:decl.start()].rsplit(";", 1)[-1].rsplit("}", 1)[-1]
                override = PATH_ATTR.search(prefix)
                if override:
                    child = ((base if inline else path.parent) / override[1]).resolve()
                    child_dir = child.parent if child.name == "mod.rs" else child.with_suffix("")
                else:
                    child_dir = base / decl[1]
                    candidates = [p for p in (child_dir.with_suffix(".rs"), child_dir / "mod.rs") if p.is_file()]
                    if len(candidates) != 1:
                        raise RuntimeError(f"{path}: expected one source for mod {decl[1]}, found {candidates}")
                    child, = candidates
                self._load_file(child, (*module.name, decl[1]), child_dir, visited, target)

    def _targets(self, crate):
        manifest = crate / "Cargo.toml"
        spec = tomllib.loads(manifest.read_text()) if manifest.is_file() else {}
        package = spec.get("package", {})
        src = crate / "src"
        targets = set()
        lib = spec.get("lib")
        if lib is not None or (package.get("autolib", True) and (src / "lib.rs").is_file()):
            targets.add(crate / (lib or {}).get("path", "src/lib.rs"))
        build = package.get("build", (crate / "build.rs").is_file())
        if build:
            targets.add(crate / ("build.rs" if build is True else build))
        tests = [("test", crate / "tests")] if self.include_tests else []
        for kind, base in [("bin", src / "bin"), ("example", crate / "examples"), *tests]:
            if package.get(f"auto{kind}s", True):
                if kind == "bin" and (src / "main.rs").is_file():
                    targets.add(src / "main.rs")
                targets.update(base.glob("*.rs"))
                targets.update(base.glob("*/main.rs"))
            for entry in spec.get(kind, []):
                targets.add(explicit_target(crate, kind, entry, base, package))
        return targets

    def load_crate(self, crate):
        if crate in self._loaded:
            return
        self._loaded.add(crate)
        src = crate / "src"
        targets = self._targets(crate)
        if targets:
            for path in sorted(targets):
                self._load_file(path, (), path.parent, set(), self.target_modules.setdefault((crate, path), []))
        elif self.strict:
            raise RuntimeError(f"no production Cargo target in {crate}")
        else:
            # Partial source fixtures supplied by unit callers have no Cargo targets.
            for path in sorted(src.rglob("*.rs")):
                body = self.read(path).code
                parts = path.relative_to(src).with_suffix("").parts
                name = parts[:-1] if parts[-1] == "mod" else parts
                self.modules[path] = modules_in_file(path, name, body, mask_tokens(body, literals=True))

    def library_sources(self, crate):
        """Follow the declared library, including modules outside its source directory."""
        if not crate.is_dir():
            return
        manifest = crate / "Cargo.toml"
        spec = tomllib.loads(manifest.read_text()) if manifest.is_file() else {}
        library = crate / spec.get("lib", {}).get("path", "src/lib.rs")
        self.load_crate(crate)
        modules = self.target_modules.get((crate, library), ())
        if self.strict and not modules:
            raise RuntimeError(f"no library target in {crate}")
        for path in sorted({module.path for module in modules}):
            yield path, self.read(path).code

    def under(self, directory):
        crates = self.root / "crates"
        if directory == crates:
            for manifest in crates.rglob("Cargo.toml"):
                self.load_crate(manifest.parent)
            if not self.strict:
                for pattern in ("*/src", "*/*/src", "engines/*/provider/src"):
                    for src in crates.glob(pattern):
                        self.load_crate(src.parent)
        else:
            parts = directory.relative_to(crates).parts
            groups = {"authentication", "telemetry", "recovery", "notify"}
            if parts[0] == "engines":
                crate = crates.joinpath(*parts[:3])
            else:
                crate = crates.joinpath(*parts[:2 if parts[0] in groups else 1])
            self.load_crate(crate)
        # Comparing the parts of every path took a third of the whole check.
        inside = f"{directory}{sep}"
        return ((path, self.read(path).code) for path in sorted(path for path in self.modules if str(path).startswith(inside)))


def import_paths(tree, prefix=""):
    """Expand use trees into (path, local binding), including grouped self and globs."""
    for _, branch in comma_separated(tree):
        branch = branch.strip()
        if not branch:
            # Only an explicit self imports the prefix of a group.
            continue
        group, brace, nested = branch.partition("{")
        if brace:
            yield from import_paths(nested.rsplit("}", 1)[0], prefix + group)
        else:
            value, *alias = re.split(r"\s+as\s+", (prefix + group).strip())
            parts = tuple(re.split(r"\s*::\s*", value.strip(": ")))
            if parts[-1:] == ("self",):
                parts = parts[:-1]
            if parts and parts[-1]:
                yield parts, alias[0] if alias else parts[-1]


USE = re.compile(r"\b(pub(?:\s*\([^)]*\))?\s+)?use\s+")
# An item keyword cannot be part of a lifetime token such as 'static.
DECL = re.compile(r"(?<!')\b(pub(?:\s*\([^)]*\))?\s+)?(?:async\s+|unsafe\s+|const\s+(?=fn\b))*"
                  r"(mod|fn|struct|enum|type|trait|union|const|static)\s+(\w+)")
PATH = re.compile(r"\b(?:r#)?\w+(?:\s*::\s*(?:r#)?\w+)*")


def path_parts(text):
    return tuple(word.removeprefix("r#") for word in re.split(r"\s*::\s*", text))


def model_macros(modules):
    """Read the core model's positional struct and single-enum row catalogs from their declarations."""
    records, catalogs = {}, {}
    for module in modules:
        for decl in re.finditer(r"\bmacro_rules!\s*(\w+)\s*\{", module.surface):
            end = after_balanced(module.syntax, decl.end(), BRACES, "{")
            definition = module.syntax[decl.end():end-1]
            record = re.search(r"\bpub\s+struct\s+\$(\w+)\s*\{", definition)
            signature = definition.split("=>", 1)[0].split("$(", 1)[0]
            params = re.findall(r"\$(\w+)\s*:\s*\w+", signature)
            if record:
                close = after_balanced(definition, record.end(), BRACES, "{")
                records[decl[1]] = params, record[1], definition[record.end():close-1]
            enums = re.findall(r"\bpub\s+enum\s+(\$?\w+)\s*\{\s*\$\(\s*\$(\w+)", definition)
            if len(enums) == 1:
                name, variant = enums[0]
                row = re.search(rf"\$\(\s*\${variant}:ident\s*(?:\([^()]*\))?\s*=>", definition)
                if row:
                    # A leading named list of identifiers is metadata for the dispatcher.
                    # Only the rows following it introduce enum variants.
                    prefix = re.search(r"\b(\w+)\s*=\s*\[\s*$", signature)
                    catalogs[decl[1]] = params, name, prefix[1] if prefix else None
    return records, catalogs


def catalog_enums(module, catalogs):
    for call in re.finditer(r"\b(\w+)\s*!\s*([({])", module.surface):
        if call[1] not in catalogs:
            continue
        delim = PARENTHESES if call[2] == "(" else BRACES
        end = after_balanced(module.syntax, call.end(), delim, call[2]) - 1
        rows = iter(comma_separated(module.syntax[call.end():end]))
        params, name, prefix = catalogs[call[1]]
        values = {param: next(rows)[1].strip() for param in params}
        if prefix:
            _, metadata = next(rows, (None, ""))
            if not re.fullmatch(rf"\s*{prefix}\s*=\s*\[\s*(?:\w+(?:\s*,\s*\w+)*)?\s*\]\s*", metadata):
                raise RuntimeError(f"{module.path}: unsupported {call[1]} metadata {metadata.strip()}")
        if name.startswith("$"):
            name = values[name[1:]]
        members = []
        for offset, row in rows:
            if row.strip():
                variant = re.fullmatch(r"\s*(\w+)\s*(?:\(([^()]+)\))?\s*=>.+", row, re.S)
                if not variant:
                    raise RuntimeError(f"{module.path}: unsupported {call[1]} row {row.strip()}")
                members.append((variant[1], module, call.end() + offset + variant.start(1), variant[2] or ""))
        if not members:
            raise RuntimeError(f"{module.path}: empty {call[1]} catalog")
        yield name, members


def generated_records(module, macros):
    for call in re.finditer(r"\b(\w+)\s*!\s*\(", module.surface):
        if call[1] not in macros:
            continue
        params, name, fields = macros[call[1]]
        end = after_balanced(module.syntax, call.end(), PARENTHESES, "(")
        args = [arg.strip() for _, arg in comma_separated(module.syntax[call.end():end-1]) if arg.strip()]
        values = dict(zip(params, args, strict=True))
        yield values[name], re.sub(r"\$(\w+)", lambda m: values[m[1]], fields)


class RustNames:
    """Resolve ordinary module items and use trees to declaring paths across production feature branches.

    Only literal model catalogs are read from macros. Associated items and type inference need the compiler.
    """
    def __init__(self, modules, manifest, *, external_glob=None, extra_externals=()):
        package = tomllib.loads(manifest.read_text()) if manifest.is_file() else {}
        self.externals = {"std", "core", "alloc", *extra_externals} | {d.replace("-", "_") for d in package.get("dependencies", {})}
        self.catalogs = {}
        self.record_fields = {}
        records, catalogs = model_macros(modules)
        self.items = {}
        self.visible = {}
        self.exports = {}
        imports = []
        for mod in modules:
            local = self.visible.setdefault(mod.name, {})
            exports = self.exports.setdefault(mod.name, {})
            for decl in DECL.finditer(mod.surface):
                public, kind, name = decl.groups()
                identity = (*mod.name, name)
                self.items[identity] = kind
                local[name] = identity
                if public:
                    exports[name] = identity
            for name, members in catalog_enums(mod, catalogs):
                identity = (*mod.name, name)
                self.catalogs[identity] = members
                self.items[identity] = "enum"
                exports[name] = local[name] = identity
            for name, fields in generated_records(mod, records):
                identity = (*mod.name, name)
                self.record_fields[identity] = fields
                self.items[identity] = "struct"
                exports[name] = local[name] = identity
            for use in USE.finditer(mod.surface):
                end = mod.syntax.index(";", use.end())
                for path, name in import_paths(mod.syntax[use.end():end]):
                    imports.append((mod.name, bool(use[1]), path, name))
        # Declarations and explicit imports take precedence over glob imports, independent of order.
        local_items = {mod: values.copy() for mod, values in self.visible.items()}
        public_items = {mod: values.copy() for mod, values in self.exports.items()}
        imports.sort(key=lambda binding: binding[3] != "*")
        for _ in range(len(self.visible) + 2):
            visible = {mod: {} for mod in local_items}
            exports = {mod: {} for mod in local_items}
            for mod, public, path, name in imports:
                if name == "*":
                    target = self.resolve(mod, path[:-1])
                    table = self.visible if target is not None and mod[:len(target)] == target else self.exports
                    names = (external_glob(target[1:]) if external_glob and target and target[0] == "<external>"
                             else table.get(target, {}))
                else:
                    target = ("<external>", *path) if path[0] in self.externals else self.resolve(mod, path)
                    names = {name: target} if target is not None else {}
                visible[mod].update(names)
                if public:
                    exports[mod].update(names)
            for mod in visible:
                visible[mod].update(local_items[mod])
                exports[mod].update(public_items[mod])
            if visible == self.visible and exports == self.exports:
                break
            self.visible, self.exports = visible, exports
        else:
            raise RuntimeError("Rust module imports did not converge")

    def resolve(self, module, parts, local=None):
        if not parts:
            return module
        first, *rest = parts
        if first == "crate":
            target = ()
        elif first == "self":
            target = module
        elif first == "super":
            target = module[:-1]
        else:
            target = (local or {}).get(first, self.visible.get(module, {}).get(first))
        if target is None and first in self.externals:
            return ("<external>", *parts)
        for name in rest:
            if target is None:
                break
            if target[:1] == ("<external>",):
                target += (name,)
            elif name == "super":
                target = target[:-1]
            else:
                target = self.visible.get(target, {}).get(name)
        return target


def containing_block(syntax, offset):
    """Innermost lexical brace range for a local import or constant."""
    stack = []
    for token in BRACES.finditer(syntax, 0, offset):
        if token[0] == "{":
            stack.append(token.end())
        elif stack:
            stack.pop()
    if not stack:
        return 0, len(syntax)
    start = stack[-1]
    return start, after_balanced(syntax, start, BRACES, "{")


def location(path, body, offset, description):
    line = body.count("\n", 0, offset) + 1
    return f"{path.as_posix()}:{line} {description}"

LIFETIME_PARAMETERS = r"<\s*'\w+(?:\s*,\s*'\w+)*\s*,?\s*>"
INHERENT_IMPL = re.compile(
    rf"\bimpl(?:\s*{LIFETIME_PARAMETERS}\s*|\s+)({PATH.pattern})(?:\s*{LIFETIME_PARAMETERS})?\s*\{{"
)

RETURN_ARROW = re.compile(r"\s*->\s*")
RUST_FUNCTION = re.compile(r"\bfn\s+(?:r#)?(\w+)\s*(?=[<(])")
TYPE_ALIAS = re.compile(r"\btype\s+(?:r#)?(\w+)\b")
TYPE_DELIMITERS = re.compile(r"->|(?<!#)\bwhere\b|[()\[\]{}<>=;]")
TYPE_GROUPS = {"(": PARENTHESES, "[": BRACKETS, "{": BRACES}


def type_boundary(syntax, start, stops):
    """Find an outer type delimiter in already masked Rust syntax."""
    angles = 0
    skip = start
    for token in TYPE_DELIMITERS.finditer(syntax, start):
        if token.start() < skip:
            continue
        spelling = token[0]
        if not angles and spelling in stops:
            if spelling == "{" and re.search(r"\w\s*!\s*$", syntax[start:token.start()]):
                break  # The brace belongs to a type macro, not a function body.
            return token
        if spelling in TYPE_GROUPS:
            skip = after_balanced(syntax, token.end(), TYPE_GROUPS[spelling], spelling)
        elif spelling == "<":
            angles += 1
        elif spelling == ">" and angles:
            angles -= 1
        elif spelling in {")", "]", "}", ">", ";"}:
            break
    raise RuntimeError(f"cannot scan Rust type reliably at source offset {start}")


def return_type(syntax, params_end):
    arrow = RETURN_ARROW.match(syntax, params_end)
    if not arrow:
        return "", params_end
    start = arrow.end()
    boundary = type_boundary(syntax, start, {"where", "{", ";"})
    return syntax[start:boundary.start()], boundary.start()


def alias_type(syntax, alias_end):
    assignment = type_boundary(syntax, alias_end, {"=", ";"})
    if assignment[0] == ";":
        return ""
    end = type_boundary(syntax, assignment.end(), {"where", ";"})
    return syntax[assignment.end():end.start()]


def function_params_end(syntax, start):
    if syntax[start:start + 1] == "<":
        start = type_boundary(syntax, start + 1, {">"}).end()
    params = re.compile(r"\s*\(").match(syntax, start)
    if not params:
        raise RuntimeError(f"cannot scan Rust function parameters reliably at source offset {start}")
    return after_balanced(syntax, params.end(), PARENTHESES, "(")
