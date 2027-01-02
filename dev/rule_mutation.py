#!/usr/bin/env python3
"""Flip one rule at a time in a copy and run its owner's tests.

    python3 -B dev/rule_mutation.py --since origin/main       # changed rules since a commit
    python3 -B dev/rule_mutation.py --state changed-rules.json # resume unfinished rules
    python3 -B dev/rule_mutation.py --package culprit-checks   # report a random sample
    python3 -B dev/rule_mutation.py --answers                  # Core must notice every silenced engine answer

Changed rules need a failing test or a reason in rule_mutation.toml, starting when that file was added.
--state advances the starting commit only once the queue is empty. An explicit --since keeps it fixed.
--answers can join the changed rules. Both then use one build of the packages below Core.
"""
import argparse
from collections import Counter, namedtuple
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, suppress
import json
import os
import queue
import random
import re
import shlex
import shutil
import subprocess
import sys
import time
import tomllib
import traceback
from pathlib import Path
from typing import NamedTuple

from boundary_rust import mask_tokens, production_views
from budgets import compiled
from shared_check_trial import BUILT, workplace
from signature_probes import run_child

ROOT = Path(__file__).resolve().parent.parent
SURVIVORS = "dev/rule_mutation.toml"
# They decide what Culprit says about a database, what it hides, which reads go on after a failure, or what starts an incident.
OWNERS = ("crates/culprit-checks", "crates/culprit-check-kit", "crates/culprit-plans", "crates/engines/*/knowledge",
          "crates/engines/*/portable", "crates/culprit-model", "crates/culprit-protocol", "crates/culprit-evidence",
          "crates/culprit-synthesis", "crates/culprit-core", "crates/culprit-pgwire-host", "crates/culprit-collector",
          "crates/culprit-native-collector")
# One change in Core takes a minute or two, because it joins every engine, and the native collector is built on it. So guards.yml
# asks for their rules on another machine, with `--package` and a list of their own. A run that names no package leaves them to it.
ON_THEIR_OWN = ("culprit-core", "culprit-native-collector")
# Every other package, by the reason why its rules aren't tried. A new package has to be in one of the two lists.
LEFT_OUT = {
    "It is built on Core, so one change takes even longer there. Only its own tests cover what it hides.": (
        "crates/culprit-workspace",),
    "It describes or decodes data, and decides nothing about it.": (
        "crates/culprit-portable-roster", "crates/culprit-querylog", "crates/culprit-model/engine-owners-derive",
        "crates/culprit-typescript", "crates/culprit-typescript/macros", "crates/culprit-workspace/contracts"),
    "It decides how to talk to a server or a file, not what the answer means.": (
        "crates/engines/*/provider", "crates/engines/*/host", "crates/culprit-provider-contract", "crates/culprit-provider-roster",
        "crates/authentication/*", "crates/culprit-admission", "crates/culprit-cloud", "crates/culprit-driver-stream",
        "crates/culprit-http", "crates/culprit-pgwire", "crates/culprit-process", "crates/culprit-read", "crates/culprit-warehouse",
        "crates/culprit-workspace/store-registry", "crates/notify/*", "crates/recovery/*", "crates/telemetry/*"),
    "It decides when to collect and what to run, not what a finding says.": ("crates/culprit-workspace/collector-host",),
    "It is generated and only joins what the engines say. `--answers` silences each of these answers.": (
        "crates/culprit-knowledge-roster",),
    "It shows what the others decided.": (
        "crates/culprit-archive-web", "crates/culprit-cli", "crates/culprit-mcp", "crates/culprit-wasm"),
}
FLIPS = ((" >= ", " < "), (" <= ", " > "), (" > ", " <= "), (" < ", " >= "), (" == ", " != "), (" != ", " == "),
         (" && ", " || "), (" || ", " && "), (".is_some()", ".is_none()"), (".is_none()", ".is_some()"))
# Without an operand before it, `||` begins a closure.
NO_OPERAND = re.compile(r"(?:[(\[{,:;=|]|=>|\b(?:move|return))\s*$")
CONSTANT = re.compile(r"\s*(?:pub(?:\([a-z]+\))? )?const \w+: (?:f64|u32|u64|i64|usize) = ([\d_]+(?:\.[\d_]+)?)")
NOT_A_RULE = ("//", "#", "use ", "where", "impl", "assert", "debug_assert")

AT_ONCE = 4  # CI has so many cores.
COPIES = [f"copy-{number}/tree" for number in range(AT_ONCE)]
CORE = "culprit-core"
# Says which engines each group of questions is asked of.
ROSTER = "crates/culprit-knowledge-roster/src/lib.rs"
ENGINE_FACT = re.compile(r"^impl(?:<.*?>)? (?:[^{\n]* for )?(?:crate::facts::)?EngineFact \{\n(.*?)^\}\n", re.M | re.S)
METHOD = re.compile(r"^    (?:pub(?:\([a-z]+\))? )?fn (\w+)([^{]*?\bself\b[^{]*?) \{\n(.*?)^    \}\n", re.M | re.S)
ENGINE = re.compile(r"\b(?:Self|EngineFact)::([A-Z]\w+)\((?!_\))")
# Core asks a fact through `ask!`, and the roster names the engines of each group. `RequiredAnswers` is asked of every one.
ASKED = re.compile(r"\bask!\(\s*(\w+),\s*self,\s*\|(?:fact|own)\|\s*(?:RequiredAnswers::(?:<\w+>::)?(\w+))?")
GROUP = re.compile(r"^    \((\w+), \[\$\(\$union:tt\)\+\], [^{]*\) => \{\n(.*?)^    \};\n", re.M | re.S)
GROUPED = re.compile(r"\$\(\$union\)\+::(\w+)\(\$fact\) => \$answer")
TRAIT = re.compile(r"^impl(?:<[^{]*?>)? (\w+)(?:<[^{]*?>)?\s+for ([A-Z][a-z]+)Fact\b[^{]*\{\n(.*?)^\}\n", re.M | re.S)
SAYS_NOTHING = ("", "None", "false", "Ok(())", "Ok(None)", "Ok(vec![])", "FactShareDisposition::Keep")
# Every answer whose nothing isn't clear from its type alone.
NOTHING = {
    "Extent": "Extent::default()",
    "FactShareDisposition": "FactShareDisposition::Keep",
    "TelemetryCollection": "TelemetryCollection::Snapshot(snapshot.dataset)",
}
# Added to the copy of Core. The first run notes once which test asks which engine what. Later runs silence one answer.
SWITCH = """
pub(crate) fn silenced(engine: culprit_model::EngineId, question: &str) -> bool {
    static NOTED: std::sync::Mutex<std::collections::BTreeSet<String>> = std::sync::Mutex::new(std::collections::BTreeSet::new());
    let answer = format!("{engine}.{question}");
    if let Some(notes) = std::env::var_os("CULPRIT_ANSWER_NOTES") {
        let note = format!("{answer} {}\\n", std::thread::current().name().unwrap_or("?"));
        if NOTED.lock().unwrap().insert(note.clone()) {
            let mut file = std::fs::OpenOptions::new().create(true).append(true).open(notes).unwrap();
            std::io::Write::write_all(&mut file, note.as_bytes()).unwrap();
        }
    }
    std::env::var("CULPRIT_SILENCED").is_ok_and(|silenced| silenced == answer)
}
"""


class Change(NamedTuple):
    path: str
    line: int
    column: int
    old: str
    new: str
    text: str

    def __str__(self):
        return f"{self.path}:{self.line} {self.flip}"

    @property
    def flip(self):
        return f"`{self.old.strip()}` to `{self.new.strip()}` in `{self.text}`"

    @property
    def rule(self):
        """Its name in the list of survivors. It has no line number, because lines move."""
        return f"{self.path} {self.flip}"


def changes(path, source, lines=None):
    """Every rule change to try in a file, or only those on the given line numbers. What only tests compile has none."""
    source = production_views(source).raw
    uncommented = mask_tokens(source).split("\n")
    for number, (text, code) in enumerate(zip(source.split("\n"), mask_tokens(source, literals=True).split("\n")), 1):
        if (lines is not None and number not in lines) or not code.strip() or code.strip().startswith(NOT_A_RULE):
            continue
        if constant := CONSTANT.match(code):
            value = constant.group(1)
            larger = str(float(value.replace("_", "")) * 3 + 1) if "." in value else str(int(value) * 3 + 1)
            yield Change(path, number, constant.start(1), value, larger, text.strip())
            continue
        for old, new in FLIPS:
            start = code.find(old)
            while start >= 0:
                if old != " || " or not NO_OPERAND.search("\n".join([*uncommented[:number - 1], uncommented[number - 1][:start]])):
                    yield Change(path, number, start, old, new, text.strip())
                start = code.find(old, start + 1)


def name_each(rules):
    """Each change's name in the state file. Those that read the same have their line in it, which only holds for the same file."""
    names = [f"{change.rule} at {change.column}" for change in rules]
    counts = Counter(names)
    return {change: name if counts[name] == 1 else f"{name} in line {change.line}" for change, name in zip(rules, names)}


def is_test(path):
    """Whether only tests compile a file. The `mod` lines that lead to it say so, not its name."""
    return path not in compiled(ROOT)


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, encoding="utf-8").stdout


def changed_lines(diff):
    """New line numbers per file in a `git diff -U0`."""
    found, path = {}, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("@@ ") and path:
            start, _, count = line.split("+", 1)[1].split(" ", 1)[0].partition(",")
            found.setdefault(path, set()).update(range(int(start), int(start) + int(count or 1)))
    return found


def package_of(path):
    """The rule owner a file belongs to, as (folder, package name)."""
    for pattern in OWNERS:
        for folder in ROOT.glob(pattern):
            relative = folder.relative_to(ROOT).as_posix()
            if path.startswith(f"{relative}/src/"):
                return tomllib.loads((folder / "Cargo.toml").read_text(encoding="utf-8"))["package"]["name"]
    return None


def candidates(since, packages):
    """Rule changes to try, by package."""
    if since:
        # A moved rule counts as changed: its tests have to move with it.
        selected = changed_lines(git("diff", "-U0", "--no-renames", since, "--", "crates"))
    else:
        selected = dict.fromkeys(git("ls-files", "crates").splitlines())
    found = {}
    for path, lines in sorted(selected.items()):
        package = path.endswith(".rs") and not is_test(path) and package_of(path)
        if package and (not packages or package in packages) and (ROOT / path).is_file():
            found.setdefault(package, []).extend(changes(path, (ROOT / path).read_text(encoding="utf-8"), lines))
    return {package: rules for package, rules in found.items() if rules}


# The finished tests of one package, and the compiler call that made them. A changed rule repeats only that call.
Program = namedtuple("Program", "tree path compiler environment")


def features_of_core(tree, package):
    """What Core asks of the packages that this one uses. With the same features, all owners share one build of them."""
    def used(by, *options):
        shown = subprocess.run(["cargo", "tree", "--locked", "-p", by, "--all-features", "--edges", "normal,build,dev", "--prefix",
                                "none", "--format", "{p} |{f}|", *options], cwd=tree, capture_output=True, encoding="utf-8").stdout
        return {line.split(" ", 1)[0]: line.split("|")[1].split(",") for line in shown.splitlines()}
    core = used(CORE)
    return ",".join(f"{name}/{feature}" for name in used(package, "--depth", "1") if name.startswith("culprit-") and name != package
                    for feature in core.get(name, ()) if feature)


def build(tree, package, seconds, again=True):
    """The tests of a package. If they are built again with a change, the compiler keeps what it can use then."""
    # A rule behind a feature that is off isn't compiled, so no test could notice it.
    command = ["cargo", "rustc", "--locked", "-vv", "-p", package, "--lib", "--profile", "test", "--all-features",
               "--features", features_of_core(tree, package), "--"]
    if again:
        # It only takes over what another folder left if both give their files the same names.
        command += ["-C", f"incremental={tree.parent}/kept"]
        command += [f"--remap-path-prefix={tree.parent / folder}=/culprit" for folder in ("tree", *COPIES)]
    environment = os.environ | {"CARGO_TARGET_DIR": str(ROOT / BUILT), "CARGO_TERM_COLOR": "never",
                                "CARGO_INCREMENTAL": "0", "CARGO_PROFILE_DEV_DEBUG": "0"}
    done = run_child(command, cwd=tree, env=environment, timeout=seconds)
    if done.returncode:
        # The compiler says what is wrong before its own call, which can fill a screen.
        said = done.stderr[re.search(r"^error|\Z", done.stderr, re.M).start():][:4000] or done.stderr[-4000:]
        sys.exit(f"{said}\n{package}: its own tests must compile before they can judge a change.")
    # Cargo shows the call as a shell would take it: first the variables that it sets, then the compiler.
    call, = re.findall(r"^ +Running `(.* --test .*)`$", done.stderr, re.M)
    words = shlex.split(call)
    start = next(index for index, word in enumerate(words) if not re.match(r"\w+=", word))
    folder, name = (words[words.index(option) + 1] for option in ("--out-dir", "--crate-name"))
    ending = next(word.partition("=")[2] for word in words if word.startswith("extra-filename="))
    return Program(tree, Path(folder, name + ending), words[start:], dict(word.split("=", 1) for word in words[:start]))


def run_tests(program, seconds, only=(), variables=None):
    """What a package's tests say: passed or noticed. One that fails is enough, so it ends the run."""
    # The switch isn't stable yet, but the toolchain is pinned, and no test starts a compiler. A flipped loop can collect forever.
    limit = ["prlimit", f"--data={4 << 30}"] * (sys.platform == "linux")
    command = [*limit, program.path, "-Z", "unstable-options", "--fail-fast", *only]
    environment = os.environ | program.environment | {"RUSTC_BOOTSTRAP": "1"} | (variables or {})
    try:
        done = run_child(command, cwd=program.environment["CARGO_MANIFEST_DIR"], env=environment, timeout=seconds)
    except TimeoutError:
        return "noticed", "the tests never finished"  # A flipped loop condition.
    return ("noticed" if done.returncode else "passed"), done.stderr + done.stdout


def prepare(tree, package, end, variables=None):
    """A package's tests, and how long they may take after a change."""
    program = build(tree, package, end - time.monotonic(), again=variables is None)
    started = time.monotonic()
    outcome, output = run_tests(program, end - started, variables=variables)
    if outcome != "passed" and time.monotonic() < end:
        sys.exit(f"{output[-4000:]}\n{package}: its own tests must pass before they can judge a change.")
    return program, max(120, 20 * (time.monotonic() - started))


def judge(program, copy, change, seconds, end):
    """What the tests say about one change, which only this copy of the tree gets. Most of its last build can be kept."""
    original, path, output = program.tree / change.path, copy / change.path, copy.parent / "out"
    kept, own = program.tree.parent / "kept", output / "kept"
    with suppress(FileNotFoundError, FileExistsError):
        shutil.copytree(kept, own, copy_function=os.link)  # The compiler never writes into a file that it kept.
    lines = original.read_text(encoding="utf-8").split("\n")
    text = lines[change.line - 1]
    assert text.startswith(change.old, change.column), f"{change} moved"
    lines[change.line - 1] = text[:change.column] + change.new + text[change.column + len(change.old):]
    path.unlink()  # It is a link to the original.
    path.write_text("\n".join(lines), encoding="utf-8")
    changed = program._replace(path=output / program.path.name, environment={
        name: value.replace(str(program.tree), str(copy)) for name, value in program.environment.items()})
    compiler = [word.replace(str(program.path.parent), str(output)).replace(str(kept), str(own)) for word in program.compiler]
    try:
        built = run_child(compiler, cwd=copy, env=os.environ | changed.environment, timeout=end - time.monotonic())
        if built.returncode not in (0, 1):  # Killed or crashed, for example without memory. That says nothing about the rule.
            sys.exit(f"{built.stderr[-4000:]}\nThe compiler ended with {built.returncode} at {change}")
        if built.returncode:
            return "didn't compile"
        # Most changes are noticed by the tests of their own module, which take a moment. Only then come all of them.
        module = re.sub(r"(/mod)?\.rs$", "::", change.path.partition("/src/")[2]).replace("/", "::")
        tries = (run_tests(changed, min(seconds, end - time.monotonic()), only)[0] for only in ([module], ()))
        return "noticed" if "noticed" in tries else "passed"
    finally:
        path.unlink()
        os.link(original, path)


def try_change(ready, free, change, end):
    """The change, its outcome and how long that took. There is no outcome if the time is up first."""
    copy, started, outcome = free.get(), time.monotonic(), None
    with ExitStack() as after, suppress(TimeoutError):
        after.callback(free.put, copy)
        if ready and started < end:
            outcome = judge(ready[0], copy, change, ready[1], end)
    return change, outcome if time.monotonic() < end else None, time.monotonic() - started


def nothing(answer):
    """What an answer of this type looks like when the engine has none, or None if its absence is an error."""
    if fallible := re.fullmatch(r"(?:culprit_model::(?:error::)?)?Result<(.*)>", answer, re.S):
        plain = fallible.group(1) == "()" or fallible.group(1).startswith(("Option<", "Vec<"))
        return f"Ok({nothing(fallible.group(1))})" if plain else None
    if answer.startswith(("Option<", "Vec<")):
        return "None" if answer.startswith("O") else "Vec::new()"
    return {"()": "()", "bool": "false", "culprit_model::EngineId": None, **NOTHING}[answer]


def says_nothing(body):
    """Whether an answer does nothing, even if it lists every kind of fact so that a new kind doesn't compile."""
    body = re.sub(r"//.*", "", body)
    body = re.sub(r"\blet [\w:]+\(_\) = self;", "", body)
    body = re.sub(r"\bmatch self \{(?:[^=]*=> \{\},?)+\s*\}", "", body)
    return body.strip() in SAYS_NOTHING


def answered_by(sources):
    """The engines in each group, those that answer a question of a trait, and those with nothing to say to it."""
    named = {}
    for source in sources:
        named.update((group, GROUPED.findall(arms)) for group, arms in GROUP.findall(source))
        for trait, engine, answers in TRAIT.findall(source):
            for question, _, body in METHOD.findall(answers):
                kind = "nothing" if says_nothing(body) else trait
                named.setdefault(f"{kind} {question}", []).append(engine)
    return named


def owners_sources(tree):
    """Where the engines answer what Core passes on, and the roster."""
    return [path.read_text(encoding="utf-8") for path in [*tree.glob("crates/engines/*/knowledge/src/**/*.rs"), tree / ROSTER]
            if not is_test(path.relative_to(tree).as_posix())]


def silence(source, named):
    """The source with a switch at the start of every answer, and the (engine, question) pairs it can silence."""
    pairs, edited = [], source
    for block in ENGINE_FACT.findall(source):
        asked = block
        for question, signature, body in METHOD.findall(block):
            engines = set(ENGINE.findall(body))
            for group, required in ASKED.findall(body):
                asked_of = named[f"RequiredAnswers {required}" if required else group]
                engines.update(set(asked_of) - set(named.get(f"nothing {question}", ())))
            answer = "()" if signature.endswith(")") else signature.rsplit(") -> ", 1)[1]
            if engines and (empty := nothing(answer)):
                pairs += [(engine.lower(), question) for engine in sorted(engines)]
                switch = f'        if crate::silenced(self.engine(), "{question}") {{\n            return {empty};\n        }}\n'
                start = f"fn {question}{signature} {{\n"
                assert asked.count(start) == 1, f"two methods named {question}"
                asked = asked.replace(start, start + switch)
        edited = edited.replace(block, asked)
    return edited, pairs


def unexplained(verdicts, listed):
    """What is wrong with the answers, each with whether a test noticed its silence. The list says why nobody can."""
    gone = f"a test notices it now, or Core doesn't ask for it any more. Take it out of {SURVIVORS}."
    return [*(f"{answer}: no test in {CORE} notices when this engine stops answering."
              for answer, noticed in verdicts.items() if not noticed and answer not in listed),
            *(f"{answer}: {gone}" for answer in listed if verdicts.get(answer, True))]


def check_answers(tree):
    """Whether an engine could stop answering one of Core's questions without a test of Core that notices."""
    pairs = []
    core = {path: path.read_text(encoding="utf-8") for path in sorted(tree.glob(f"crates/{CORE}/src/**/*.rs"))
            if not is_test(path.relative_to(tree).as_posix())}
    named = answered_by([*core.values(), *owners_sources(tree)])
    for path, source in core.items():
        edited, found = silence(source, named)
        path.write_text(edited, encoding="utf-8")
        pairs += found
    with (tree / f"crates/{CORE}/src/lib.rs").open("a", encoding="utf-8") as library:
        library.write(SWITCH)
    notes = tree.parent / "notes"
    program, seconds = prepare(tree, CORE, time.monotonic() + 3600, {"CULPRIT_ANSWER_NOTES": str(notes)})
    asked = {}
    for answer, test in (note.split(" ", 1) for note in notes.read_text(encoding="utf-8").splitlines()):
        asked.setdefault(answer, set()).add(test)
    answers = [f"{engine}.{question}" for engine, question in sorted(pairs)]

    def notices(answer):
        # With many threads the quick tests don't wait for the slow ones, and one of them usually fails at once.
        tests = ["--test-threads=16", "--exact", *sorted(asked.get(answer, ()))]
        return answer in asked and run_tests(program, seconds, tests, {"CULPRIT_SILENCED": answer})[0] == "noticed"

    with ThreadPoolExecutor(AT_ONCE) as pool:
        verdicts = dict(zip(answers, pool.map(notices, answers)))
    for answer, noticed in verdicts.items():
        print(f"{'noticed' if noticed else 'silent':8} {answer} (asked by {len(asked.get(answer, ()))} tests)", file=sys.stderr)
    listed = [entry["answer"] for entry in tomllib.loads((ROOT / SURVIVORS).read_text(encoding="utf-8")).get("silent", ())]
    wrong = unexplained(verdicts, listed)
    print("\n".join(wrong) or f"Core's tests notice when any of {len(pairs)} engine answers goes silent, "
                              f"except {len(listed)} with a reason.")
    return bool(wrong)


def fit_at_once(sources):
    """How many changes of a package to try at a time. For Core's 8 MB of source the compiler took 7 GB, and CI has 16."""
    return max(1, min(AT_ONCE, 11_000_000 // sum(file.stat().st_size for file in sources.rglob("*.rs"))))


def measure(tree, found, minutes, after_each=lambda *_: None):
    """Try the changes until the time is up: each package with its (change, outcome) pairs and the changes left over."""
    end = time.monotonic() + minutes * 60
    late = end + 3600  # For the first change, so that every run gets somewhere.
    with ThreadPoolExecutor(AT_ONCE) as pool, ExitStack() as stop:
        stop.callback(pool.shutdown, cancel_futures=True)
        first, copies = next(iter(found), None), [tree.parent / copy for copy in (COPIES if found else ())]
        for copy in copies:
            shutil.copytree(tree, copy, symlinks=True, copy_function=os.link)
        for package, rules in found.items():
            ready, free, tried = None, queue.SimpleQueue(), {}
            for copy in copies[:fit_at_once(tree / rules[0].path.partition("/src/")[0] / "src")]:
                free.put(copy)
            with suppress(TimeoutError):
                ready = prepare(tree, package, late if package == first else end)
            tries = [pool.submit(try_change, ready, free, change, late if (package, number) == (first, 0) else end)
                     for number, change in enumerate(rules)]
            for change, outcome, seconds in (each.result() for each in tries):
                if outcome:
                    tried[change] = outcome
                    after_each(change, outcome)
                    print(f"{outcome:15} {seconds:4.0f} s  {change}", file=sys.stderr, flush=True)
            for kept in (tree.parent / "kept", *(copy.parent / "out" for copy in copies)):
                shutil.rmtree(kept, ignore_errors=True)
            yield package, list(tried.items()), [change for change in rules if change not in tried]


def headline(package, tried, changed=(), left=0):
    """What this run found. The rules that are left don't fail, so with the changed ones it says how far all runs are with them."""
    how_far = f"{package}: {len(changed) - left} of {len(changed)} changed rules tried, {left} left"
    if left and os.environ.get("GITHUB_ACTIONS"):  # The page of the pull request shows it beside the green check.
        print(f"::warning title=Not every changed rule is tried::{how_far}. The next run goes on.")
    outcomes = Counter(outcome for _, outcome in tried)
    counted = f"### {package}: its tests noticed {outcomes['noticed']} of {outcomes['noticed'] + outcomes['passed']} rule changes"
    return "\n".join([f"## {how_far}"] * bool(changed) + [counted] * bool(tried))


def bullets(title, changes):
    return [f"\n{title}\n", *(f"- {change}" for change in changes)] if changes else []


def publish(lines, pending=()):
    """Keep the full queue in the job log without crowding test failures out of the step summary."""
    print("\n".join([*lines, *bullets("Not tried yet, the next run does it:", pending)]))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as file:
            file.write("\n".join(lines) + "\n")
            if pending:
                file.write(f"Remaining rule changes for the next run: {len(pending)}. See the job log for the list.\n\n")


def report_sample(tree, packages, most, seed, minutes):
    """How many of each package's rules its tests hold in place, from a random sample."""
    found = candidates(None, packages)
    if unknown := set(packages) - found.keys():
        sys.exit(f"{', '.join(unknown)}: no rules found. Check the package name.")
    sample = {package: random.Random(seed).sample(rules, min(most, len(rules))) for package, rules in found.items()}
    for package, tried, _ in measure(tree, sample, minutes):
        missed = sorted(change for change, outcome in tried if outcome == "passed")
        publish([headline(package, tried), f"\nTried {len(tried)} of {len(found[package])}, picked at random.",
                 *bullets("No test noticed:", missed), ""])


def starting_point(since, packages=None):
    """The commit to compare with. Rules that changed before the list of survivors was added aren't asked for. The first list of a
    package on a machine of its own begins where it got that."""
    alone = since is None and packages == [*ON_THEIR_OWN]
    begins = ("-SON_THEIR_OWN = ", "--", "dev/rule_mutation.py") if alone else ("--diff-filter=A", "--", SURVIVORS)
    added = git("log", "--format=%H", *begins).split()
    first = added[-1] if added else git("rev-parse", "HEAD").strip()
    if since is None:
        return first
    before = subprocess.run(["git", "-C", str(ROOT), "merge-base", "--is-ancestor", since, first], capture_output=True)
    return first if before.returncode == 0 else git("rev-parse", "--verify", f"{since}^{{commit}}").strip()


def tried_elsewhere(lists, here):
    """The rules of these that another run has settled while their file was the same, each with the Git hash of its file. Its list
    is only data: what isn't one of these rules doesn't count. `.github/scripts/tried_rules.py` decides whose lists are here."""
    taken = {}
    for path in sorted(lists.rglob("*.json")) if lists else ():
        try:
            tried = json.loads(path.read_text(encoding="utf-8"))["done"].items()
        except (AttributeError, KeyError, TypeError, ValueError):
            tried = ()
        fits = {rule: file for rule, file in tried if rule in here and here[rule] == file}
        print(f"The list of run {path.parent.name}: {len(fits)} of its {len(tried)} rules count here.")
        taken |= fits
    return taken


def check_changed(tree, since, packages, state, minutes, lists=None):
    """Whether a changed rule has no test and no reason. The state file keeps what is left for the next run. In it a rule stays
    settled if its file changes elsewhere, and also if somebody deletes the test that noticed it."""
    earlier = json.loads(state.read_text(encoding="utf-8")) if state and state.is_file() else {}
    # Each settled rule with the Git hash of its file at that time. Older lists only have the rules.
    done, stays = earlier.get("done", {}), since is not None
    done = done if isinstance(done, dict) else dict.fromkeys(done)
    since = starting_point(since or earlier.get("since"), packages)
    listed = {entry["rule"]: entry["reason"]
              for entry in tomllib.loads((ROOT / SURVIVORS).read_text(encoding="utf-8")).get("survivor", ())}
    found, changed = {}, candidates(since, packages)
    elsewhere = [package for package in ON_THEIR_OWN if not packages and changed.pop(package, ())]
    names = {change: name for rules in changed.values() for change, name in name_each(rules).items()}
    files = {line.split("\t")[1]: line.split()[1] for line in git("ls-files", "--stage", "crates").splitlines()}
    here = {name: files[change.path] for change, name in names.items()}
    done = {rule: file for rule, file in done.items() if here.get(rule) == file or not re.search(r" in line \d+$", rule)}
    done |= tried_elsewhere(lists, here)
    for package, rules in changed.items():
        if left := [change for change in rules if names[change] not in done]:
            found[package] = left
        else:
            publish([headline(package, (), rules)])

    def keep(**now):
        if state:
            text = json.dumps({"since": since, "done": done} | now, indent=1, sort_keys=True)
            state.write_text(f"{text}\n", encoding="utf-8")

    def after_each(change, outcome):
        if outcome == "didn't compile" or (outcome == "passed") == (change.rule in listed):
            done[names[change]] = files[change.path]
            keep()

    keep()
    missed, needless, waiting = [], [], 0
    # The packages with the fewest changes come first, so a run that is cut short has asked most.
    fewest_first = dict(sorted(found.items(), key=lambda item: len(item[1])))
    for package, tried, left in measure(tree, fewest_first, minutes, after_each):
        survived = [change for change, outcome in tried if outcome == "passed"]
        unlisted = [change for change in survived if change.rule not in listed]
        publish([headline(package, tried, changed[package], len(left)), *bullets("No test noticed:", unlisted),
                 *bullets("No test noticed, and the list says why:",
                          [f"{change}: {listed[change.rule]}" for change in survived if change.rule in listed]),
                 ""], pending=left)
        missed += unlisted
        needless += [change for change, outcome in tried if outcome == "noticed" and change.rule in listed]
        waiting += len(left)
    if missed:
        rules = dict.fromkeys(change.rule for change in missed)
        publish(["Write a test in the rule's own package. If no test can notice the change, or none should, add it to "
                 f"{SURVIVORS} with the reason:\n", "```toml",
                 *(f"[[survivor]]\nrule = '''{rule}'''\nreason = \"\"" for rule in rules), "```"])
    if needless:
        publish(bullets(f"A test notices these now. Take them out of {SURVIVORS}:", needless))
    if not missed and not needless and not waiting:
        if not stays:
            keep(since=git("rev-parse", "HEAD").strip(), done={})
        publish([f"Every rule in this list that changed since {since[:10]} has a test that notices, or a reason."])
    if elsewhere:
        publish([f"The rules of {', '.join(elsewhere)} aren't in this result. They have a machine of their own."])
    return bool(missed or needless)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--since", metavar="COMMIT", help="check the rules on lines changed since this commit")
    parser.add_argument("--state", type=Path, metavar="FILE", help="check what this file says is left, and update it")
    parser.add_argument("--lists", type=Path, metavar="FOLDER", help="lists of other runs, for rules in files that are still the same")
    parser.add_argument("--package", action="append", help="only this package (repeatable)")
    parser.add_argument("--answers", action="store_true", help="silence each engine's answers in Core, one at a time")
    parser.add_argument("--most", type=int, default=40, help="changes to try in a random sample (default 40)")
    parser.add_argument("--minutes", type=float, default=60, help="stop trying after this long (default 60)")
    parser.add_argument("--seed", default="culprit", help="picks the random sample")
    options = parser.parse_args()
    if not (options.since or options.state or options.package or options.answers):
        parser.error("give --since, --state, --package or --answers")
    failed = False
    with workplace(ROOT) as tree:
        try:
            if options.since or options.state:
                failed = check_changed(tree, options.since, options.package, options.state, options.minutes, options.lists)
            elif options.package:
                report_sample(tree, options.package, options.most, options.seed, options.minutes)
        except (Exception, SystemExit) as problem:  # The answers have nothing to do with it, so they are still asked.
            failed = traceback.print_exception(problem) is None
        if options.answers:  # Last, because this changes Core in the copy.
            failed |= check_answers(tree)
    return failed


if __name__ == "__main__":
    sys.exit(main())
