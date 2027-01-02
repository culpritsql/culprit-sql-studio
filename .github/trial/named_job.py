"""named_job.py <test's path after bindings::mssql::> [<fixture>...]: one live test of the provider roster on the named servers (without names on 2017, 2019, 2022 and 2025).
What it said is in out/live.txt."""
import pathlib, re, subprocess, sys
out = pathlib.Path("out"); out.mkdir(exist_ok=True); case, *fixtures = sys.argv[1:]
sys.path.insert(0, str(pathlib.Path(__file__).parent)); from listed import require; require(("culprit-provider-roster", case))
with open(out / "live.txt", "w", encoding="utf-8") as said:
    ended = subprocess.run([sys.executable, "-B", "dev/smoke-providers.py", "--parallel", "4", "--test", "culprit-provider-roster", case, *(fixtures or ["mssql-2017", "mssql-2019", "mssql", "mssql-2025"])],
                           stdout=said, stderr=subprocess.STDOUT).returncode
text = (out / "live.txt").read_text(encoding="utf-8", errors="replace"); ok = len(re.findall(rf"(?m)^.*{re.escape(case)}.* \.\.\. ok", text)); ran = len(fixtures or "1234")
print("\n".join(line for line in text.splitlines() if re.search(r"^=====|panicked|FAILED|\.\.\. ok|^error|left:|right:", line))[-6000:], f"\nexit {ended}, {ok} of {ran} ok"); sys.exit(ended or ok != ran)
