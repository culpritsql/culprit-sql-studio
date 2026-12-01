"""Remove actual TypeScript comments while preserving every literal and its source offsets.

Only an explicit expression-start context admits a regex. A name after ., ?. or # is always a member.
Other slashes are operators. After a bare word or an ambiguous delimiter the tokenizer cannot
distinguish every grammar context. It leaves the entire suffix visible, even a trailing comment.

A declaration ending in ] without a semicolon can be followed by a regex statement. The scanner
reads the first slash as division and the /* inside the character class as a block comment opener.
The base checker (f7dd917d) also missed the comparison because it cut the line at the URL's //.

    export function probe(engine: string) {
      type Range = [number, number]
      /[/*]/.test("https://example.test"); return engine === 'postgres';
    }

In a multiline template, division after scale() can make the scanner skip the interpolation's
closing }. It then reads the URL's // on the next line as a comment, hiding the comparison.
The base checker (f7dd917d) also missed this comparison because it cut the URL line at //.

    export function probe(engine: string) {
      const scale = () => 4;
      const label = `weight: ${scale() / 2}
    https://example.test`; return engine === 'postgres';
    }
"""
import re

STRING = {q: re.compile(q + r"(?:\\.|[^" + q + r"\\\n])*" + q, re.S) for q in "\"'"}
REGEX = re.compile(r"/(?:\\.|\[(?:\\.|[^\\\]\n])*\]|[^/\\[\n])+/[a-z]*")
TOKEN = re.compile(r"//[^\n]*|/\*.*?(?:\*/|\Z)|</(?=[\w.$:-]*\s*>)|\?\.|[A-Za-z_$][\w$]*|\d+|=>|\+\+|--|[^\s]", re.S)
REGEX_AFTER = set("([{:;,=?&|+-*%^~/") | {
    "=>", "<prefix>", "await", "case", "default", "delete", "do", "else", "in", "instanceof", "new", "return",
    "throw", "typeof", "void", "yield",
}
MEMBER_ACCESS = {".", "?.", "#"}
CONTROL = {"if", "while", "for", "with"}
DIVISION_AFTER = {"<literal>", "<member>", "]"}


class TypeScriptSource:
    def __init__(self, text):
        self.text = text
        self.comments = []
        self._code(0)
        pieces = []
        pos = 0
        for start, end in self.comments:
            pieces.extend((text[pos:start], re.sub(r"[^\n]+", lambda m: " " * len(m[0]), text[start:end])))
            pos = end
        self.without_comments = "".join(pieces) + text[pos:]

    def _template(self, pos):
        while pos < len(self.text):
            if self.text[pos] == "\\":
                pos += 2
            elif self.text[pos] == "`":
                return pos + 1
            elif self.text.startswith("${", pos):
                pos = self._code(pos + 2, interpolation=True)
            else:
                pos += 1
        return pos

    def _code(self, pos, interpolation=False):
        depth = 0
        previous = "="
        control_parentheses = []
        while token := TOKEN.search(self.text, pos):
            start, pos = token.span()
            value = token[0]
            if value.startswith(("//", "/*")):
                self.comments.append((start, pos))
                continue
            if value in STRING and (literal := STRING[value].match(self.text, start)):
                pos = literal.end()
                value = "<literal>"
            elif value == "`":
                pos = self._template(pos)
                value = "<literal>"
            elif previous in MEMBER_ACCESS and value.isidentifier():
                value = "<member>"
            elif value == "!" and previous in REGEX_AFTER:
                value = "<prefix>"
            elif value == "/":
                if previous in REGEX_AFTER and (literal := REGEX.match(self.text, start)):
                    pos = literal.end()
                    value = "<literal>"
                elif previous not in DIVISION_AFTER and not previous.isdecimal():
                    newline = self.text.find("\n", pos)
                    pos = len(self.text) if newline < 0 else newline + 1
                    value = "<unknown>"
            elif value == "(":
                control_parentheses.append(previous in CONTROL)
            elif value == ")" and control_parentheses and control_parentheses.pop():
                value = ";"
            elif value == "{":
                depth += 1
            elif value == "}":
                if interpolation and depth == 0:
                    return pos
                depth -= 1
            previous = value
        return len(self.text)
