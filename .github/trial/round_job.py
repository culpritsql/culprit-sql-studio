"""round_job.py <old hash>: what the round of pull request 89 found. The changed packages, all of SQL Server's tests of the roster, the tests about backups further
up, the two live tests in their normal order on the old commit (they have to fail as in the round) and the whole live group of SQL Server 2022 with Agent's."""
import os, pathlib, re, shutil, subprocess, sys, time
old = sys.argv[1]; out = pathlib.Path("out"); out.mkdir(exist_ok=True); red = []
FEATURES = ",".join("culprit-workspace/" + name for name in ("adapter-conformance", "notify-all", "store-adx", "store-clickhouse", "recovery-azure", "recovery-s3",
                    "mssql-native-tests", "mysql-native-tests", "postgres-native-tests", "yugabyte-native-tests", "connection-tls-tests"))
def part(name, *command, enough=None, expected=0, where=None, show=r"^test result: .* [1-9]\d* passed|^test result: FAILED|^test \S+ .*FAILED|panicked at|^error|^=====|left:|right:"):
    began = time.time(); log = out / f"{name}.log"
    with open(log, "w", encoding="utf-8") as said: code = subprocess.run(command, stdout=said, stderr=subprocess.STDOUT, cwd=where).returncode
    text = re.sub(r"\x1b\[[0-9;]*m", "", log.read_text(encoding="utf-8", errors="replace")); good = (code != 0) == bool(expected) and (enough is None or bool(enough(text)))
    print(f"##### {name}: {'ok' if good else 'RED'}, exit {code}, {time.time() - began:.0f} s\n" + "\n".join(line for line in text.splitlines() if re.search(show, line))[-7000:], flush=True)
    if not good: red.append(name); print("\n".join(text.splitlines()[-40:])[-4000:], flush=True)
    return text
test = ["cargo", "test", "--locked", "--no-fail-fast", "--config", ".cargo/simulated-days.toml"]; live = [sys.executable, "-B", "dev/smoke-providers.py"]
receipts = pathlib.Path(os.environ["RUNNER_TEMP"], "receipts"); receipts.mkdir(mode=0o700, exist_ok=True); os.environ["CULPRIT_NATIVE_COST_RECEIPT_DIR"] = str(receipts)
part("fmt", "cargo", "fmt", "--all", "--check")
part("clippy", "cargo", "clippy", "--locked", "-p", "culprit-mssql-portable", "-p", "culprit-mssql", "-p", "culprit-mssql-provider", "-p", "culprit-provider-roster", "--all-targets", "--", "-D", "warnings")
shutil.rmtree("target", ignore_errors=True)
part("small", *test, "-p", "culprit-mssql-portable", "-p", "culprit-mssql", "-p", "culprit-mssql-provider", "--lib")
part("roster", *test, "-p", "culprit-provider-roster", "--lib", "--", "bindings::mssql::",
     enough=lambda text: re.search(r"(?m)^test bindings::mssql::telemetry_routes::recorded::a_read_sends_what_it_declares\S* \.\.\. ok$", text))
pair = r"native_captures::backup_history::owned_{}\S* \.\.\. {}"
part("live-group", *live, "mssql", enough=lambda text: all(re.search(pair.format(name, "ok"), text) for name in ("copy_only", "history_still")))
part("live-agent", "timeout", "--signal=TERM", "900s", *live, "mssql-agent")
subprocess.run(["git", "worktree", "add", "-q", "--detach", "../before", old], check=True)
os.environ["CARGO_TARGET_DIR"] = str(pathlib.Path("target").resolve())
part("before-in-order", *live, "--test", "culprit-provider-roster", "native_captures::backup_history::", "mssql", where="../before", expected=1,
     enough=lambda text: re.search(pair.format("copy_only", "ok"), text) and re.search(pair.format("history_still", "FAILED"), text) and "(59," in text and "(58," in text)
del os.environ["CARGO_TARGET_DIR"]
part("workspace", *test, "-p", "culprit-workspace", "--features", FEATURES, "--", "backup")
print("red:", red or "nothing"); sys.exit(bool(red))
