"""branch_job.py <base> [without-live] [whole-roster] [ui] [group-<server>]...: a whole branch on one machine. Compiler warnings first, then the packages it changes, every test that it adds or changes by
name, its live tests on four releases (and with group-<server> the whole live group of that server in its normal order), the generated bindings (the difference comes back in out/bindings.patch) and the repository checks."""
import os, pathlib, re, subprocess, sys, time
base = sys.argv[1]; out = pathlib.Path("out"); out.mkdir(exist_ok=True); red = []
FEATURES = ",".join("culprit-workspace/" + name for name in ("adapter-conformance", "notify-all", "store-adx", "store-clickhouse", "recovery-azure", "recovery-s3",
                    "mssql-native-tests", "mysql-native-tests", "postgres-native-tests", "yugabyte-native-tests", "connection-tls-tests"))
SERVERS = ["mssql-2017", "mssql-2019", "mssql", "mssql-2025"]; ON_A_COPY = ("on_a_copy::", "readable_member::")
LARGE = {"culprit-core", "culprit-provider-roster", "culprit-workspace", "culprit-mcp", "culprit-cli", "culprit-collector-host", "culprit-native-collector"}
git = lambda *words: subprocess.run(["git", *words], check=True, text=True, stdout=subprocess.PIPE).stdout
def part(name, *command, enough=None):
    began = time.time(); log = out / f"{name}.log"
    with open(log, "w", encoding="utf-8") as said: code = subprocess.run(command, stdout=said, stderr=subprocess.STDOUT).returncode
    text = re.sub(r"\x1b\[[0-9;]*m", "", log.read_text(encoding="utf-8", errors="replace")); good = code == 0 and (enough is None or enough(text))
    lines = [line for line in text.splitlines() if re.search(r"^test result: .* [1-9]\d* passed|^test result: FAILED|^test \S+ .*FAILED|panicked at|^error|^ +--> |^=====|left:|right:", line)]
    print(f"##### {name}: {'ok' if good else 'RED'}, exit {code}, {time.time() - began:.0f} s\n" + "\n".join(lines)[-9000:], flush=True)
    if not good: red.append(name); print("\n".join(text.splitlines()[-40:])[-4000:], flush=True)
    return text
changed = git("diff", "--name-only", "--diff-filter=d", base, "HEAD", "--", "*.rs").split(); tests = {}
def package(path):
    for folder in pathlib.Path(path).parents:
        toml = folder / "Cargo.toml"
        if toml.exists() and (name := re.search(r'(?m)^\[package\][^\[]*?^name = "([^"]+)"', toml.read_text())): return name[1]
for path in changed:
    lines = pathlib.Path(path).read_text().splitlines(); touched = set()
    for m in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", git("diff", "-U0", base, "HEAD", "--", path), re.M):
        touched |= set(range(int(m[1]), int(m[1]) + max(int(m[2] or 1), 1)))
    for i, line in enumerate(lines):
        if not re.match(r"\s*#\[(tokio::)?test", line): continue
        j = next(k for k in range(i, len(lines)) if re.search(r"\bfn (\w+)", lines[k])); indent = re.match(r"\s*", lines[j])[0]
        end = next((k for k in range(j, len(lines)) if lines[k].startswith(indent + "}")), len(lines) - 1)
        if touched & set(range(i + 1, end + 2)): tests[re.search(r"\bfn (\w+)", lines[j])[1]] = (path, any("ignore" in lines[k] for k in range(i, j)))
packages = sorted({name for name in map(package, changed) if name}); small = [name for name in packages if name not in LARGE]
live = {name: path for name, (path, on_a_server) in tests.items() if on_a_server}; plain = [name for name in tests if name not in live]
if "without-live" in sys.argv: print("not run, as wished:", *live); live = {}
print(len(tests), "tests added or changed,", len(live), "of them live:", *live, "\npackages:", *packages, flush=True)
test = ["cargo", "test", "--locked", "--no-fail-fast", "--config", ".cargo/simulated-days.toml"]; of = lambda names: [word for name in names for word in ("-p", name)]
workflows = pathlib.Path(".github/workflows")
(workflows / "one-job.yml").unlink(); [path.rename(workflows / path.name) for path in pathlib.Path(".github/workflows-kept").iterdir()]; pathlib.Path(".github/workflows-kept").rmdir()
subprocess.run(["git", "rm", "-q", "--cached", ".github/one_job.py"]); pathlib.Path(".github/one_job.py").unlink(); subprocess.run(["git", "add", "-A", ".github"])
part("fmt", "cargo", "fmt", "--all", "--check")
part("core-alone", "cargo", "check", "--locked", "-p", "culprit-core")
whole = ["--locked", "--keep-going", "--workspace", "--exclude", "culprit-app", "--all-targets", "--features",
         ",".join("culprit-workspace/" + name for name in ("mssql-native-tests", "mysql-native-tests", "postgres-native-tests", "yugabyte-native-tests"))]
part("clippy", "cargo", "clippy", *whole, "--", "-D", "warnings")
# A lint hides what is wrong in the packages behind it. The tests can run with one.
if "clippy" in red: part("check", "cargo", "check", *whole)
if "check" in red or "core-alone" in red: print("red:", red, "so nothing else is tried"); sys.exit(1)
subprocess.run(["rm", "-rf", "target"])
said = part("small", *test, *of(small), "--lib")
if "whole-roster" in sys.argv: said += part("roster", *test, "-p", "culprit-provider-roster", "--lib")
elif "culprit-provider-roster" in packages: said += part("roster", *test, "-p", "culprit-provider-roster", "--lib", "--", "bindings::mssql::", *plain)
rest = [name for name in packages if name in LARGE and name != "culprit-provider-roster"]
if rest: said += part("named", *test, *of(rest), *(["--features", FEATURES] if "culprit-workspace" in rest else []), "--", *plain)
ran = {m[1].split("::")[-1] for m in re.finditer(r"(?m)^test (\S+)(?: - should panic)? \.\.\. ok", said)}
print("without a green run:", *(f"{tests[name][0]}:{name}" for name in plain if name not in ran), sep="\n  ", flush=True)
for name, path in live.items():
    owner = package(path); log = part(f"list-{name[:60]}", "cargo", "test", "--locked", "-p", owner, "--lib", "--", "--list", "--ignored")
    full = re.search(rf"(?m)^(\S+::{name}): test", log)
    if not full: print("no test binary has", name, flush=True); red.append(name); continue
    full = full[1].removeprefix("bindings::mssql::") if owner == "culprit-provider-roster" else full[1]
    if any(place in full for place in ON_A_COPY):
        part(f"live-{name[:60]}", sys.executable, "-B", "dev/smoke-providers.py", "mssql-replication", enough=lambda text: re.search(rf"(?m){name}.* \.\.\. ok", text)); continue
    part(f"live-{name[:60]}", sys.executable, "-B", "dev/smoke-providers.py", "--parallel", "4", "--test", owner, full, *SERVERS,
         enough=lambda text: len(re.findall(rf"(?m)^.*{name}.* \.\.\. ok", text)) == len(SERVERS))
receipts = pathlib.Path(os.environ["RUNNER_TEMP"], "receipts"); receipts.mkdir(mode=0o700, exist_ok=True)
for server in (word.removeprefix("group-") for word in sys.argv[2:] if word.startswith("group-")):
    os.environ["CULPRIT_NATIVE_COST_RECEIPT_DIR"] = str(receipts); part(f"group-{server}", sys.executable, "-B", "dev/smoke-providers.py", server, enough=lambda text: re.search(r"(?m)^test result: ok\. [1-9]", text))
os.environ.pop("CULPRIT_NATIVE_COST_RECEIPT_DIR", None)
part("bindings", sys.executable, "-B", "dev/generated_bindings.py", "--write")
subprocess.run(["git", "add", "-A", "app/src/gen"]); (out / "bindings.patch").write_text(git("diff", "--cached", "--binary", "--", "app/src/gen")); print(git("diff", "--cached", "--stat", "--", "app/src/gen"), flush=True)
if "ui" in sys.argv: part("ui", "bash", "-c", "cd app && bun install --frozen-lockfile && bun run check")
part("repository", sys.executable, "-B", "dev/repository_checks.py", "budgets", "test_catalog", "code format", "tables of reads", "every test runs", "warehouse reads", "fresh translations",
     "catalog ownership", "package boundaries", "test_signature_probes", "forgotten steps", "test_measure_investigations", "test_declared_reads", "test_budgets")
print("red:", red or "nothing"); sys.exit(bool(red))
