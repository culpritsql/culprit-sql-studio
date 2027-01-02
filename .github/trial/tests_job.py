"""The tests that read SQL Server's recordings, versions and scripts, in one job: the roster, the provider, the workspace and the collector. The repository's own checks aren't here, because
this commit has no workflows. Each step runs, also after a red one. What they said is in out/."""
import pathlib, re, subprocess, sys
out = pathlib.Path("out"); out.mkdir(exist_ok=True); red = []
# As in the job "workspace and providers" of ci.yml.
few = ",".join("culprit-workspace/" + name for name in "adapter-conformance notify-all store-adx store-clickhouse recovery-azure recovery-s3 mssql-native-tests mysql-native-tests postgres-native-tests yugabyte-native-tests connection-tls-tests".split())
def step(name, command):
    print(f"## {name}: {' '.join(command)[:300]}", flush=True)
    with open(out / f"{name}.txt", "w", encoding="utf-8") as said: ended = subprocess.run(command, stdout=said, stderr=subprocess.STDOUT).returncode
    text = (out / f"{name}.txt").read_text(encoding="utf-8", errors="replace")
    told = [line for line in text.splitlines() if re.match(r"test result|test .* FAILED|error|thread .* panicked", line)]
    print("\n".join(line[:400] for line in told[:150]), f"\nexit {ended}", flush=True)
    if ended: red.append(name); print(text[-6000:], flush=True)
test = ["cargo", "test", "--locked", "--no-fail-fast", "--config", ".cargo/simulated-days.toml"]
step("workspace-and-roster", [*test, "-p", "culprit-workspace", "-p", "culprit-provider-roster", "-p", "culprit-mssql-provider", "--lib", "--test", "all", "--features", few, "--", "--skip", "source_host::tests::startup::"])
step("proofs-of-the-incidents", [*test, "-p", "culprit-workspace", "--lib", "--features", few, "--", "source_host::tests::startup::acceptance::every_trouble::", "--skip", "source_host::tests::startup::acceptance::every_trouble::at_the_wire::"])
step("collector", [*test, "-p", "culprit-native-collector", "-p", "culprit-collector-host", "--lib"])
step("mssql", [*test, "-p", "culprit-mssql", "--lib"])
step("bindings", [sys.executable, "-B", "dev/generated_bindings.py", "--check"])
(out / "red.txt").write_text("\n".join(red) + "\n"); print("red:", red or "nothing"); sys.exit(bool(red))
