"""clock_job.py: only the tests about the event files, in culprit-mssql. What goes wrong comes back whole in out/clock.log."""
import pathlib, re, subprocess, sys, time
out = pathlib.Path("out"); out.mkdir(exist_ok=True); began = time.time(); log = out / "clock.log"
with open(log, "w", encoding="utf-8") as said:
    code = subprocess.run(["cargo", "test", "--locked", "--no-fail-fast", "--config", ".cargo/simulated-days.toml", "-p", "culprit-mssql", "--lib", "--",
                           "event_files::", "native_failures::", "deadlock_history::", "memory_failures::"], stdout=said, stderr=subprocess.STDOUT).returncode
text = re.sub(r"\x1b\[[0-9;]*m", "", log.read_text(encoding="utf-8", errors="replace")); log.write_text(text, encoding="utf-8")
print(f"exit {code}, {time.time() - began:.0f} s\n" + "\n".join(line[:300] for line in text.splitlines() if re.search(r"^test result|FAILED|panicked at|^error|^ +--> |histories are wrong|^history ", line))[-15000:])
sys.exit(code)
