"""live_job.py <base>: the repair of Live, the owners that it touches, and its proof on a SQL Server 2022.
The proof runs alone first. Then it has to fail with the product code of <base>, and at the end its whole group runs in its normal order."""
import os, pathlib, re, subprocess, sys, time
base = sys.argv[1]; OUT = pathlib.Path("/tmp/out"); OUT.mkdir(exist_ok=True); red = []
LIVE = "crates/culprit-checks/src/case/live.rs"
PACKAGES = ["culprit-protocol", "culprit-checks", "culprit-yugabyte-knowledge", "culprit-mssql-provider", "culprit-provider-roster"]
receipts = pathlib.Path(os.environ.get("RUNNER_TEMP", "/tmp"), "receipts"); receipts.mkdir(mode=0o700, exist_ok=True)
os.environ["CULPRIT_NATIVE_COST_RECEIPT_DIR"] = str(receipts)
def run(name, *command, fails=False):
    began = time.monotonic(); print("$", *command, flush=True)
    with open(OUT / f"{name}.txt", "w", encoding="utf-8") as file:
        done = subprocess.run(command, stdout=file, stderr=subprocess.STDOUT)
    text = (OUT / f"{name}.txt").read_text(encoding="utf-8", errors="replace")
    say = f"{name}: exit {done.returncode}{' as it should' if fails and done.returncode else ''} after {time.monotonic() - began:.0f} s"
    say += "".join("; " + line for line in re.findall(r"^test result: .*$", text, re.M))
    print(text[-5000:], say, sep="\n", flush=True)
    with open(OUT / "summary.txt", "a", encoding="utf-8") as file: print(say, file=file)
    if bool(done.returncode) != fails: red.append(name)
of = lambda packages: [word for package in packages for word in ("-p", package)]
git = lambda *words: subprocess.run(["git", *words], check=True, capture_output=True, encoding="utf-8").stdout.strip()
run("fmt", "cargo", "fmt", "--all", "--check")
run("clippy", "cargo", "clippy", "--locked", *of(PACKAGES), "--all-targets", "--all-features", "--", "-D", "warnings")
run("tests", "cargo", "test", "--locked", *of(PACKAGES[:3]), "--lib", "--no-fail-fast")
run("tests-roster-mssql", "cargo", "test", "--locked", "-p", "culprit-provider-roster", "--lib", "bindings::mssql::", "--", "--test-threads=4")
smoke = (sys.executable, "-B", "dev/smoke-providers.py")
proof = ("mssql", "--test", "culprit-provider-roster", "native_captures::hidden_code::")
run("proof", *smoke, *proof)
git("checkout", base, "--", LIVE)
run("proof-with-the-fault", *smoke, *proof, fails=True)
git("checkout", "-f", "HEAD", "--", LIVE)
assert not git("status", "--porcelain", "--untracked-files=no")
run("repository-checks", sys.executable, "-B", "dev/repository_checks.py")
run("whole-group", *smoke, "--parallel", "3", "mssql")
print("red:", red or "nothing", flush=True); sys.exit(bool(red))
