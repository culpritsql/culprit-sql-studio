"""A stored sentence says what its values are, so each reader gets its own language and a masked copy keeps the names."""
from pathlib import Path
import re

from boundary_rust import (
    BRACES, PARENTHESES, RUST_FUNCTION, after_balanced, comma_separated, containing_block, mask_tokens,
    module_item_surface, module_surface, production_source, type_boundary,
)


FORMATS = Path("crates/culprit-model/src/format.rs")
TEXT_FORMAT = re.compile(r"^pub fn (\w+)\([^)]*\) -> String\b", re.M)
# A condition is a part of a statement. Its argument's role takes the values out.
CONDITIONS = {"predicate"}
SENTENCE = re.compile(r"\bmessage!\s*\(")
ARGUMENT = re.compile(r"\s*(\w+)\s*=(?!=)\s*(.*)", re.S)
FORMATTED = re.compile(r"\s*&?\s*(?:\w+\s*::\s*)*format\s*::\s*(\w+)\s*\(")
SINGLE_COLON = re.compile(r"(?<!:):(?!:)")
TEST_DIRECTORY = re.compile(r"(?:^|_)(?:tests|test_support|fixtures?|benches)$")


def verify_stored_sentences(root, sources):
    owner = root / FORMATS
    if not owner.is_file():
        return
    formats = set(TEXT_FORMAT.findall(owner.read_text())) - CONDITIONS
    if not formats:
        raise RuntimeError(f"{FORMATS}: no function that returns a formatted text was found")
    for path in sources:
        rel = path.relative_to(root)
        if any(TEST_DIRECTORY.search(part) for part in (*rel.parts[:-1], path.stem)):
            continue
        source = path.read_text()
        if "message!" not in source:
            continue
        code = mask_tokens(production_source(source), literals=True)
        for sentence in SENTENCE.finditer(code):
            for name, function in formatted_arguments(code, sentence, formats):
                line = code.count("\n", 0, sentence.start()) + 1
                raise RuntimeError(
                    f"{rel}:{line}: {{{name}}} stores the text of format::{function}. Store a MessageValue: a count, bytes, "
                    "a time, or names for what something is called"
                )


def formatted_arguments(code, sentence, formats):
    end = after_balanced(code, sentence.end(), PARENTHESES, "(") - 1
    for offset, argument in comma_separated(code[sentence.end():end]):
        if (said := ARGUMENT.match(argument)) and (fn := formatted_value(code, sentence.end() + offset + said.start(2), said[2])) in formats:
            yield said[1], fn


def unwrap_block(at, expr):
    while (block := re.match(r"\s*&?\s*\{", expr)) and not expr[(close := after_balanced(expr, block.end(), BRACES, "{")):].strip():
        inner = expr[block.end():close - 1]
        flat = module_item_surface(module_surface(inner))
        if flat.rstrip().endswith(";"):
            return at, ""
        tail = flat.rfind(";") + 1
        at, expr = at + block.end() + tail, inner[tail:]
    return at, expr


def formatted_value(code, at, expr):
    at, expr = unwrap_block(at, expr)
    if direct := FORMATTED.match(expr):
        return direct[1]
    return bound_to(code, at, expr)


def lookup_pattern(code, name, pat, rhs_at, rhs):
    pat = pat.strip()
    if ident := re.fullmatch(r"(?:ref\s+)?(?:mut\s+)?(\w+)", pat):
        return (True, formatted_value(code, rhs_at, rhs)) if ident[1] == name else (False, None)
    if pat.startswith("(") and after_balanced(pat, 1, PARENTHESES, "(") == len(pat):
        pats = [item for _, item in comma_separated(pat[1:-1])]
        rhs_at, unwrapped = unwrap_block(rhs_at, rhs)
        lead = len(unwrapped) - len(stripped := unwrapped.lstrip())
        if stripped.startswith("(") and after_balanced(stripped, 1, PARENTHESES, "(") == len(stripped.rstrip()):
            items = list(comma_separated(stripped[1:len(stripped.rstrip()) - 1]))
            if len(items) == len(pats):
                for sub_pat, (offset, sub_rhs) in zip(pats, items):
                    if (hit := lookup_pattern(code, name, sub_pat, rhs_at + lead + 1 + offset, sub_rhs))[0]:
                        return hit
                return False, None
        return any(lookup_pattern(code, name, sub_pat, rhs_at, "")[0] for sub_pat in pats), None
    return bool(re.search(rf"(?<!:)\b{name}\b(?!\s*[:({{])", pat)), None


def is_fn_body(code, block_start):
    brace = block_start - 1
    parent_start, parent_end = containing_block(code, brace)
    surface = module_surface(code[parent_start:parent_end - 1] if parent_start else code)
    flat, rel = module_item_surface(surface), brace - parent_start
    header = max(flat.rfind(";", 0, rel), flat.rfind("}", 0, rel)) + 1
    return flat[rel] == "{" and bool(RUST_FUNCTION.search(surface, header, rel))


def bound_to(code, before, value):
    """The formatted text of the last `let` in scope with this name in the enclosing function."""
    if not (target := re.fullmatch(r"\s*&?\s*(\w+)\s*", value)):
        return None
    name, cursor = target[1], before
    while True:
        start, end = containing_block(code, cursor)
        surface = module_surface(code[start:end - 1] if start else code)
        flat, limit, found = module_item_surface(surface), cursor - start, (False, None)
        for let in re.finditer(r"\blet\b", flat[:limit]):
            if re.search(r"(?:\bif|\bwhile|&&)\s*$", flat[:let.start()]):
                continue
            boundary = type_boundary(surface, let.end(), {"=", ";"})
            if boundary[0] != "=" or not (0 <= (semi := flat.find(";", boundary.end())) <= limit):
                continue
            colon = SINGLE_COLON.search(flat, let.end(), boundary.start())
            pat_end = colon.start() if colon else boundary.start()
            hit = lookup_pattern(code, name, code[start + let.end():start + pat_end],
                                 start + boundary.end(), code[start + boundary.end():start + semi])
            if hit[0]:
                found = hit
        if found[0] or not start or is_fn_body(code, start):
            return found[1]
        cursor = start - 1
