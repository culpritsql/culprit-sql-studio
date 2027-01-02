"""The last look at a hand-in: every test without a server of the packages that it changes, compiled with CI's own features and profile, and Clippy as in the
job Lint with the code that the trials add, without the desktop app. Each step runs, also after a red one. What they said is in out/."""
import pathlib, re, subprocess, sys
out = pathlib.Path("out"); out.mkdir(exist_ok=True); red = []
few = ",".join("culprit-workspace/" + name for name in "adapter-conformance notify-all store-adx store-clickhouse recovery-azure recovery-s3 mssql-native-tests mysql-native-tests postgres-native-tests yugabyte-native-tests connection-tls-tests".split())
def step(name, command):
    print(f"## {name}: {' '.join(command)[:300]}", flush=True)
    with open(out / f"{name}.txt", "w", encoding="utf-8") as said: ended = subprocess.run(command, stdout=said, stderr=subprocess.STDOUT).returncode
    text = (out / f"{name}.txt").read_text(encoding="utf-8", errors="replace")
    told = [line for line in text.splitlines() if re.match(r"test result|test .* FAILED|(\x1b\[[0-9;]*m)*error|thread .* panicked", line)]
    print("\n".join(line[:400] for line in told[:150]), f"\nexit {ended}", flush=True)
    if ended: red.append(name); print(text[-6000:], flush=True)
test = ["cargo", "test", "--locked", "--no-fail-fast", "--config", ".cargo/simulated-days.toml"]
step("packages", [*test, "-p", "culprit-provider-roster", "-p", "culprit-mssql-provider", "-p", "culprit-mssql", "-p", "culprit-protocol", "-p", "culprit-core", "-p", "culprit-mysql-knowledge", "-p", "culprit-postgres-knowledge", "-p", "culprit-workspace",
                  "--lib", "--features", few, "--", "--skip", "source_host::tests::startup::"])
step("component", ["rustup", "component", "add", "clippy"])
step("trials", [sys.executable, "-B", "dev/shared_check_trial.py", "--write"])
step("clippy", ["cargo", "clippy", "--locked", "--workspace", "--exclude", "culprit-app", "--all-targets", "--", "-D", "warnings"])
(out / "red.txt").write_text("\n".join(red) + "\n"); print("red:", red or "nothing"); sys.exit(bool(red))
