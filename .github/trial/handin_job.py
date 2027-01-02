"""handin_job.py <server>...: what has to be green before a later branch opens. Every SQL Server test of the roster, and the whole live group of each named server
in its normal order, on one machine. dev/smoke-providers.py runs the group of a server when it gets the server's name alone."""
import os, pathlib, re, subprocess, sys, time
servers = sys.argv[1:]; out = pathlib.Path("out"); out.mkdir(exist_ok=True); red = []
def part(name, *command):
    began = time.time(); log = out / f"{name}.log"
    with open(log, "w", encoding="utf-8") as said: code = subprocess.run(command, stdout=said, stderr=subprocess.STDOUT).returncode
    text = re.sub(r"\x1b\[[0-9;]*m", "", log.read_text(encoding="utf-8", errors="replace")); ran = sum(map(int, re.findall(r"(?m)^test result: \S+ (\d+) passed", text)))
    good = code == 0 and ran > 0
    shown = [line[:400] for line in text.splitlines() if re.search(r"^test result: .* [1-9]\d* passed|^test result: FAILED|^test \S+ .*FAILED|panicked at|^error|^ +(left|right):", line)]
    print(f"##### {name}: {'ok' if good else 'RED'}, exit {code}, {ran} tests passed, {time.time() - began:.0f} s\n" + "\n".join(shown)[-7000:], flush=True)
    if not good: red.append(name); print("\n".join(text.splitlines()[-40:])[-4000:], flush=True)
receipts = pathlib.Path(os.environ["RUNNER_TEMP"], "receipts"); receipts.mkdir(mode=0o700, exist_ok=True); os.environ["CULPRIT_NATIVE_COST_RECEIPT_DIR"] = str(receipts)
part("roster", "cargo", "test", "--locked", "--no-fail-fast", "--config", ".cargo/simulated-days.toml", "-p", "culprit-provider-roster", "--lib", "--", "bindings::mssql::")
for server in servers: part(f"live-{server}", sys.executable, "-B", "dev/smoke-providers.py", server)
print("red:", red or "nothing"); sys.exit(bool(red))
