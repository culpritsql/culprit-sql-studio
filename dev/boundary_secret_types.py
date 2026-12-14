"""Resolve storage through instantiated Rust field types. Declaration identities include the Cargo target."""
from collections import defaultdict, deque
from dataclasses import dataclass, field
from functools import cached_property
import re

from boundary_rust import PATH, after_balanced, comma_separated, path_parts

ANGLES = re.compile(r"[<>]")
PRELUDE = set("bool char str f32 f64 i8 i16 i32 i64 i128 isize u8 u16 u32 u64 u128 usize String Vec Box Option "
              "Result Send Sync Sized Copy Clone Unpin Default Ord PartialOrd Eq PartialEq Iterator IntoIterator AsRef Into From Drop Fn FnMut FnOnce".split())
GROUP = ("<sequence>",)
BORROW = ("<borrow>",)
CALLABLE = ("<callable>",)
OPTION = ("<external>", "Option")
SYMBOL = "<parameter>"
# Bound recursive defaults and expanding higher-order storage graphs with a named diagnostic.
MAX_TYPE_DEPTH = 64


@dataclass(frozen=True)
class Type:
    name: tuple
    args: tuple = ()

    @cached_property
    def depth(self):
        return 1 + max((arg.depth for arg in self.args), default=0)

    def substitute(self, bindings):
        if self.name[0] == SYMBOL:
            return bindings.get(self.name, self)
        return Type(self.name, tuple(arg.substitute(bindings) for arg in self.args)) if self.args else self


@dataclass
class Definition:
    path: object
    parameters: tuple
    defaults: tuple
    fields: list = field(default_factory=list)
    alias: bool = False


def arguments(text):
    return [value.strip() for _, value in comma_separated(text.replace("->", "→ ")) if value.strip()]


def generic_header(text):
    text = text.lstrip()
    if not text.startswith("<"):
        return "", text
    end = after_balanced(text.replace("->", "  "), 1, ANGLES, "<")
    return text[1:end-1], text[end:].lstrip()


def split_top_level(text, delimiter):
    depth, start = 0, 0
    for token in re.finditer(r"->|[<>(){}\[\]=+]", text):
        ch = token[0]
        if ch in {"<", "(", "[", "{"}:
            depth += 1
        elif ch in {">", ")", "]", "}"}:
            depth -= 1
        elif ch == delimiter and not depth:
            yield text[start:token.start()].strip()
            start = token.end()
    yield text[start:].strip()


@dataclass(frozen=True)
class Parameter:
    name: str
    default: str
    bounds: tuple


def parameters(header):
    """Lifetimes and const values cannot carry credentials."""
    for entry in arguments(header):
        if entry.startswith(("'", "const ")):
            continue
        declaration, *default = split_top_level(entry, "=")
        name, _, bounds = declaration.partition(":")
        yield Parameter(name.strip(), default[0] if default else "", tuple(split_top_level(bounds, "+")) if bounds else ())


class TypeScope:
    def __init__(self, path, resolve, params=(), owner=None, projections=None):
        self.path, self.resolve = path, resolve
        self.params = tuple(params)
        self.owner = owner
        self.projections = projections or {}

    def type(self, text):
        text = text.strip().replace("→ ", "->")
        if not text:
            return Type(GROUP)
        if text.startswith("&"):
            return Type(BORROW, (self.type(re.sub(r"^&\s*(?:'\w+\s*)?(?:mut\s+)?", "", text)),))
        if text.startswith(("*mut ", "*const ")):
            return Type(BORROW, (self.type(text.split(None, 1)[1]),))
        if text.startswith("(") and text.endswith(")"):
            return Type(GROUP, tuple(self.type(x) for x in arguments(text[1:-1])))
        if text.startswith("[") and text.endswith("]"):
            return Type(GROUP, (self.type(text[1:-1].split(";")[0]),))
        if text.startswith(("dyn ", "impl ")):
            return self.type(text.split(None, 1)[1])
        if text.startswith("for<"):
            _, rest = generic_header(text[3:])
            return self.type(rest)
        if text.startswith("<"):
            receiver, suffix = generic_header(text)
            target, separator, interface = receiver.rpartition(" as ")
            name = re.fullmatch(r"::\s*(\w+)", suffix)
            trait = self.resolve(path_parts(interface)) if separator and re.fullmatch(rf"(?:::)?{PATH.pattern}", interface) else None
            if name and trait:
                return Type(("<associated>", trait, name[1]), (self.type(target),))
            raise RuntimeError(f"{self.path}: unresolved qualified associated type {text!r}")
        match = PATH.match(text.lstrip(":"))
        if not match:
            raise RuntimeError(f"{self.path}: unresolved Rust type {text!r}")
        parts = path_parts(match[0])
        tail = text.lstrip(":")[match.end():].strip()
        if parts[-1] in {"fn", "Fn", "FnOnce", "FnMut"} and tail.startswith("("):
            end = after_balanced(tail, 1, re.compile(r"[()]"), "(")
            for arg in arguments(tail[1:end-1]):
                # Bare function pointers allow named parameters. A path's :: is part of the type.
                if parts == ("fn",):
                    arg = re.sub(r"^(?:r#)?\w+\s*:(?!:)\s*", "", arg)
                self.type(arg)
            tail = tail[end:].strip()
            if tail.startswith("->"):
                self.type(tail[2:])
            elif tail:
                self.bounds(tail)
            return Type(CALLABLE)
        if parts[0] in self.params:
            identity = (SYMBOL, parts[0])
            if len(parts) > 1:
                if tail or not self.projections.get(parts):
                    raise RuntimeError(f"{self.path}: unresolved associated type {'::'.join(parts)}")
                return Type(self.projections[parts], (variable(parts[0]),))
        elif parts == ("Self",) and self.owner:
            if not tail:
                return Type(self.owner, tuple(variable(p) for p in self.params))
            identity = self.owner
        else:
            identity = self.resolve(parts)
            if identity is None:
                raise RuntimeError(f"{self.path}: unresolved Rust type {'::'.join(parts)}")
        header, tail = generic_header(tail)
        args = []
        for arg in arguments(header):
            if arg.startswith("'") or arg.isdigit():
                continue
            # Associated bindings and constraints describe the trait signature.
            # Only positional arguments can fill a stored type parameter.
            if binding := re.match(r"^\w+\s*=", arg):
                self.type(arg[binding.end():])
            elif constraint := re.match(r"^\w+\s*:(?!:)", arg):
                self.check_bounds(arg[constraint.end():])
            else:
                args.append(self.type(arg))
        if tail:
            self.bounds(tail)
        return Type(identity, tuple(args))

    def bounds(self, text):
        if not text.startswith("+"):
            raise RuntimeError(f"{self.path}: unresolved Rust type suffix {text!r}")
        self.check_bounds(text[1:])

    def check_bounds(self, text):
        for bound in split_top_level(text, "+"):
            if not bound.startswith("'"):
                self.type(bound.removeprefix("?"))


def variable(name):
    return Type((SYMBOL, name))


def matches(pattern, value, bindings=None):
    if bindings is None:
        bindings = {}
    if pattern.name[0] == SYMBOL:
        return bindings.setdefault(pattern.name, value) == value
    return (pattern.name == value.name and len(pattern.args) == len(value.args)
            and all(matches(a, b, bindings) for a, b in zip(pattern.args, value.args)))


class InferredWrappers:
    """Fold repeated unary constructors only when no indexed Rust matcher distinguishes them.

    The concrete storage graph stays intact. Only the next speculative substitution for a
    bounded parameter is redundant. Matching every subpattern matters for a specialization
    such as Outer<Reader<Reader<T>>> before the outer owner has been inferred.
    """
    def __init__(self, storage, patterns, holders):
        self.observed = {storage.canonical(value) for value in holders}
        self.by_owner = defaultdict(set)
        for pattern in patterns:
            self._index(storage.canonical(pattern))
        # Associated outputs can unwrap their receiver and expose a different field type.
        # Keep the ordinary depth refusal for such cycles and for branching type arguments.
        self.projected = {storage.canonical(pattern).name for implementations in storage.projections.values()
                          for pattern, _ in implementations}

    def _index(self, pattern):
        if pattern.name[0] == SYMBOL or pattern in self.by_owner[pattern.name]:
            return
        self.by_owner[pattern.name].add(pattern)
        for argument in pattern.args:
            self._index(argument)

    def _match(self, pattern, value):
        bindings = {}
        if not matches(pattern, value, bindings):
            return None
        # A parameter may recur in a sibling argument, as in Pair<Reader<T>, T>.
        # Preserve its exact binding whenever the sibling could name it in the source.
        return {key: bound for key, bound in bindings.items() if bound in self.observed}

    def repeats(self, value, holders):
        if value in self.observed:
            return False
        nested = value
        while len(nested.args) == 1 and nested.name not in self.projected:
            nested, = nested.args
            if nested not in holders:
                return False
            if nested.name == value.name:
                patterns = self.by_owner[value.name]
                if all(self._match(p, nested) == self._match(p, value) for p in patterns):
                    return True
        return False


class Storage:
    """An edge is between actual instantiations. A safe specialization cannot inherit another's trait violation."""
    def __init__(self, definitions, projections, local_items, associated):
        self.definitions = definitions
        self.projections = projections
        self.associated = associated
        self.local_items = local_items
        self.edges = defaultdict(set)
        self.instances = set()
        self.pending = deque()
        self.canonical_types = {}
        self.completed = {}

    def complete(self, value, trail=()):
        if max(len(trail), value.depth) >= MAX_TYPE_DEPTH:
            owner = next((name for name in reversed((*trail, value.name)) if name in self.definitions), None)
            if owner:
                raise RuntimeError(f"{self.definitions[owner].path}: cannot resolve nested type arguments of {owner[-1]}")
        if value in self.completed:
            return self.completed[value]
        args = [self.complete(arg, trail + (value.name,)) for arg in value.args]
        definition = self.definitions.get(value.name)
        if not definition:
            if value.name in self.local_items:
                kind, path = self.local_items[value.name]
                if kind in {"struct", "enum", "union", "type"}:
                    raise RuntimeError(f"{path}: unresolved {kind} declaration {'::'.join(value.name[1:])}")
            result = Type(value.name, tuple(args)) if args else value
            self.completed[value] = result
            return result
        for i in range(len(args), len(definition.parameters)):
            bindings = dict(zip(definition.parameters, args))
            default = definition.defaults[i].substitute(bindings)
            if definition.defaults[i].name == definition.parameters[i]:
                raise RuntimeError(f"{definition.path}: unresolved type argument {definition.parameters[i][1]} for {value.name[-1]}")
            args.append(self.complete(default, trail + (value.name,)))
        if len(args) != len(definition.parameters):
            raise RuntimeError(f"{definition.path}: unexpected type arguments for {value.name[-1]}")
        result = Type(value.name, tuple(args))
        self.completed[value] = result
        return result

    def register(self, value):
        value = self.complete(value)
        if value not in self.instances:
            self.instances.add(value)
            self.pending.append(value)
            for arg in value.args:
                self.register(arg)
        return value

    def expand(self):
        while self.pending:
            value = self.pending.popleft()
            definition = self.definitions.get(value.name)
            if definition:
                bindings = dict(zip(definition.parameters, value.args, strict=True))
                children = (child.substitute(bindings) for child in definition.fields)
            elif value.name[0] == "<associated>":
                children = self.associated_values(value)
            elif value.name[-1] == "PhantomData" and value.name[:2] in {("<external>", "std"), ("<external>", "core")}:
                children = ()
            else:
                children = value.args
            for child in children:
                self.edges[self.register(child)].add(value)

    def canonical(self, value, seen=frozenset()):
        """Rust aliases name the same type when matching trait implementations."""
        value = self.complete(value)
        if value in self.canonical_types:
            return self.canonical_types[value]
        definition = self.definitions.get(value.name)
        if definition and definition.alias:
            if value in seen:
                raise RuntimeError(f"{definition.path}: cyclic type alias {value.name[-1]}")
            bindings = dict(zip(definition.parameters, value.args, strict=True))
            alternatives = {self.canonical(child.substitute(bindings), seen | {value}) for child in definition.fields}
            if len(alternatives) != 1:
                raise RuntimeError(f"{definition.path}: cannot resolve type alias {value.name[-1]} uniquely")
            result, = alternatives
        else:
            result = Type(value.name, tuple(self.canonical(arg, seen) for arg in value.args))
        self.canonical_types[value] = result
        return result

    def matches(self, pattern, instance, bindings=None):
        return matches(self.canonical(pattern), self.canonical(instance), bindings)

    def associated_values(self, value, trail=frozenset()):
        _, interface, member = value.name
        if value in trail or len(trail) >= MAX_TYPE_DEPTH:
            raise RuntimeError(f"{interface[0]}: cannot resolve nested associated type {interface[-1]}::{member}")
        receiver, = value.args
        receivers = self.projection_receivers(receiver, trail | {value})
        found = []
        for actual in receivers:
            for pattern, output in self.projections[interface, member]:
                bindings = {}
                if actual.name[0] == SYMBOL or self.matches(pattern, actual, bindings):
                    found.append(output.substitute(bindings))
        if not found:
            # A declaration with no concrete implementor has no storage. A concrete
            # application of the alias still must resolve against an indexed impl.
            if receiver.name[0] == SYMBOL and member in self.associated.get(interface, ()):
                return ()
            path = self.definitions[receiver.name].path if receiver.name in self.definitions else interface[0]
            raise RuntimeError(f"{path}: unresolved associated type {receiver.name[-1]}::{member}")
        return found

    def projection_receivers(self, receiver, trail):
        """Resolve the inner association before matching an outer trait implementation."""
        receiver = self.canonical(receiver)
        if receiver.name[0] != "<associated>":
            yield receiver
            return
        for projected in self.associated_values(receiver, trail):
            yield from self.projection_receivers(projected, trail | {receiver})

    def reaching(self, names, stop=()):
        reached = {node for node in self.instances if node.name in names}
        todo = deque(reached)
        while todo:
            for parent in self.edges[todo.popleft()] - reached:
                if parent.name not in stop:
                    reached.add(parent)
                    todo.append(parent)
        return reached

    def secret_slot(self, value, secret, seen=frozenset()):
        value = self.complete(value)
        if value.name == secret:
            return True
        if value.name in {BORROW, OPTION, ("<external>", "std", "option", "Option"), ("<external>", "core", "option", "Option")}:
            return len(value.args) == 1 and self.secret_slot(value.args[0], secret, seen)
        definition = self.definitions.get(value.name)
        if definition and definition.alias and value not in seen:
            bindings = dict(zip(definition.parameters, value.args, strict=True))
            return all(self.secret_slot(field.substitute(bindings), secret, seen | {value}) for field in definition.fields)
        return False
