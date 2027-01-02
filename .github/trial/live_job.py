"""Every live test of SQL Server that the job "Live databases" of ci.yml runs, without the other engines. The programs are compiled with CI's own command: without its profile for our packages one read of 500 plans took 118 seconds instead of 15. What the tests said is in out/live.txt."""
import os, pathlib, re, shlex, subprocess, sys
out = pathlib.Path("out"); out.mkdir(exist_ok=True)
temp = pathlib.Path(os.environ.get("RUNNER_TEMP", "/tmp")); receipts = temp / "receipts"; receipts.mkdir(mode=0o700)
# The branch for this job has no ci.yml of its own, but its parent has.
ci = subprocess.run(["git", "show", "HEAD~1:.github/workflows/ci.yml"], check=True, capture_output=True, encoding="utf-8").stdout
command, = re.findall(r'dev/shared_tests\.py pack "\$RUNNER_TEMP/test-programs" (.+)', ci)
fixtures = [word for line in re.findall(r'(?m)^ +fixtures: "(.+)"$', ci) for word in line.split() if word.startswith("mssql")]
assert len(fixtures) == len(set(fixtures)) >= 14 and {"mssql", "mssql-2017", "mssql-2019", "mssql-2025"} <= set(fixtures), fixtures
print(*fixtures, flush=True)
with open(out / "build.txt", "w", encoding="utf-8") as said:
    if built := subprocess.run([sys.executable, "-B", "dev/shared_tests.py", "build", str(temp / "test-programs"), *shlex.split(command)], stdout=said, stderr=subprocess.STDOUT).returncode:
        print((out / "build.txt").read_text(encoding="utf-8", errors="replace")[-9000:]); sys.exit(built)
with open(out / "live.txt", "w", encoding="utf-8") as said:
    ended = subprocess.run([sys.executable, "-B", "dev/smoke-providers.py", "--parallel", "4", *fixtures], stdout=said, stderr=subprocess.STDOUT,
                           env={**os.environ, "CULPRIT_NATIVE_COST_RECEIPT_DIR": str(receipts), "CULPRIT_TEST_PROGRAMS": str(temp / "test-programs")}).returncode
text = (out / "live.txt").read_text(encoding="utf-8", errors="replace")
print("\n".join(line for line in text.splitlines() if re.search(r"^=====|FAILED|panicked| reads in | statements in ", line)), f"\nexit {ended}"); sys.exit(ended)
