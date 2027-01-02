"""branches_job.py <base> <package> <tip> [<package> <tip> ...]: like package_job.py for the first branch, without the changed rules.
Of every other branch only its last commit is compiled, checked and tested. All of them are in the history of the checked out commit."""
import pathlib, re, subprocess, sys, time
base, *pairs = sys.argv[1:]; OUT = pathlib.Path("/tmp/out"); OUT.mkdir(exist_ok=True); red = []
branches = list(zip(pairs[::2], pairs[1::2], strict=True))
def run(name, *command):
    began = time.monotonic(); print("$", *command, flush=True)
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8")
    (OUT / f"{name}.txt").write_text(done.stdout, encoding="utf-8")
    say = f"{name}: exit {done.returncode} after {time.monotonic() - began:.0f} s"
    say += "".join("; " + line for line in re.findall(r"^test result: .*$", done.stdout, re.M))
    print(done.stdout[-6000:], say, sep="\n", flush=True)
    with open(OUT / "summary.txt", "a", encoding="utf-8") as file: print(say, file=file)
    if done.returncode: red.append(name)
git = lambda *words: subprocess.run(["git", *words], check=True, capture_output=True, encoding="utf-8").stdout.strip()
for at, (package, tip) in enumerate(branches):
    git("checkout", "-q", "-f", "--detach", tip)
    run(f"clippy-{package}", "cargo", "clippy", "--locked", "-p", package, "--all-targets", "--all-features", "--", "-D", "warnings")
    for commit in git("rev-list", "--reverse", f"{base}..{tip}").split() if at == 0 else [tip]:
        git("checkout", "-q", "-f", "--detach", commit)
        run(f"tests-{package}-{commit[:10]}", "cargo", "test", "--locked", "-p", package, "--lib", "--all-features", "--no-fail-fast")
        run(f"fmt-{package}-{commit[:10]}", "cargo", "fmt", "--all", "--check")
last = branches[0][1]
git("checkout", "-q", "-f", "--detach", last)
assert git("rev-parse", "HEAD") == last and not git("status", "--porcelain", "--untracked-files=no")
run("repository-checks", sys.executable, "-B", "dev/repository_checks.py")
print("commit", last, "red:", red or "nothing", flush=True); sys.exit(bool(red))
