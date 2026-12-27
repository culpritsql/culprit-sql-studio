"""A stored sentence says what its values are, so each reader gets its own language and a masked copy keeps the names."""
from pathlib import Path
import re

from boundary_rust import after_balanced, comma_separated, mask_tokens, production_source


FORMATS = Path("crates/culprit-model/src/format.rs")
TEXT_FORMAT = re.compile(r"^pub fn (\w+)\([^)]*\) -> String\b", re.M)
# A condition is a part of a statement. Its argument's role takes the values out.
CONDITIONS = {"predicate"}
SENTENCE = re.compile(r"\bmessage!\s*\(")
ARGUMENT = re.compile(r"\s*(\w+)\s*=(?!=)\s*(.*)", re.S)
FORMATTED = r"&?\s*(?:\w+\s*::\s*)*format\s*::\s*(\w+)\s*\("
PARENTHESES = re.compile(r"[()]")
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
    for _, argument in comma_separated(code[sentence.end():end]):
        if not (said := ARGUMENT.match(argument)):
            continue
        value = re.match(FORMATTED, said[2]) or bound_to(code, sentence.start(), said[2])
        if value and value[1] in formats:
            yield said[1], value[1]


def bound_to(code, before, value):
    """The formatted text of the last `let` with this name in the same function."""
    if not (name := re.fullmatch(r"\s*&?(\w+)\s*", value)):
        return None
    start = max(code.rfind("fn ", 0, before), 0)
    bindings = list(re.finditer(rf"\blet {name[1]}\b(?:\s*:\s*[^=;]+)?\s*=(?!=)\s*", code[start:before]))
    return re.match(FORMATTED, code[start + bindings[-1].end():before]) if bindings else None
