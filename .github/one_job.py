"""package_job.py <package> <base>: the last checks of a branch on one of GitHub's machines. The checked out commit only adds this
job, so each commit of the branch is tested by itself, and then the last one gets everything else. Writes into /tmp/out."""
import os, pathlib, re, subprocess, sys, time
package, base = sys.argv[1:]; OUT = pathlib.Path("/tmp/out"); OUT.mkdir(exist_ok=True); red = []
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
last = git("rev-parse", "HEAD^"); commits = git("rev-list", "--reverse", f"{base}..{last}").split()
git("checkout", "-q", "-f", "--detach", last)
run("clippy", "cargo", "clippy", "--locked", "-p", package, "--all-targets", "--all-features", "--", "-D", "warnings")
for commit in commits:
    git("checkout", "-q", "-f", "--detach", commit)
    run(f"tests-{commit[:10]}", "cargo", "test", "--locked", "-p", package, "--lib", "--all-features")
    run(f"fmt-{commit[:10]}", "cargo", "fmt", "--all", "--check")
assert git("rev-parse", "HEAD") == last and not git("status", "--porcelain", "--untracked-files=no")
run("changed-rules", sys.executable, "-B", "dev/rule_mutation.py", "--since", base, "--minutes", "20")
run("repository-checks", sys.executable, "-B", "dev/repository_checks.py")
print("commit", last, "red:", red or "nothing", flush=True); sys.exit(bool(red))
