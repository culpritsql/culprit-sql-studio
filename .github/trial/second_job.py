"""second_job.py: what the second branch needs before its hand-in, on one machine: the tests of its packages, those of the large packages by name, the
live test of the backup history on four releases, the bindings and Clippy. Every part runs, also after a red one. The logs are in out/."""
import pathlib, re, subprocess, sys, time
out = pathlib.Path("out"); out.mkdir(exist_ok=True); red = []
FEATURES = ",".join("culprit-workspace/" + name for name in ("adapter-conformance", "notify-all", "store-adx", "store-clickhouse", "recovery-azure", "recovery-s3",
                    "mssql-native-tests", "mysql-native-tests", "postgres-native-tests", "yugabyte-native-tests", "connection-tls-tests"))
FILTERS = "backup posture captured coverage catalog locale declared recipe own_reports operational_tests last_batch blocking held statistics registered_source".split()
LIVE = "native_captures::backup_history::owned_history_still_has_the_last_full_backup_after_more_log_backups_than_one_read_takes"
SERVERS = ["mssql-2017", "mssql-2019", "mssql", "mssql-2025"]
def part(name, *command, enough=None):
    began = time.time(); log = out / f"{name}.log"
    with open(log, "w", encoding="utf-8") as said: code = subprocess.run(command, stdout=said, stderr=subprocess.STDOUT).returncode
    text = log.read_text(encoding="utf-8", errors="replace"); good = code == 0 and (enough is None or enough(text))
    lines = [line for line in text.splitlines() if re.search(r"^test result: .* [1-9]\d* passed|^test result: FAILED|^test \S+ .*FAILED|panicked at|^error|^=====|left:|right:", line)]
    print(f"##### {name}: {'ok' if good else 'RED'}, exit {code}, {time.time() - began:.0f} s\n" + "\n".join(lines)[-5000:], flush=True)
    if not good: red.append(name); print("\n".join(text.splitlines()[-40:])[-4000:], flush=True)
test = ["cargo", "test", "--locked", "--no-fail-fast", "--config", ".cargo/simulated-days.toml"]
packages = lambda *names: [word for name in names for word in ("-p", name)]
part("fmt", "cargo", "fmt", "--all", "--check")
part("core-alone", "cargo", "check", "--locked", "-p", "culprit-core")
part("clippy", "cargo", "clippy", "--locked", "--workspace", "--exclude", "culprit-app", "--all-targets", "--features",
     ",".join("culprit-workspace/" + name for name in ("mssql-native-tests", "mysql-native-tests", "postgres-native-tests", "yugabyte-native-tests")), "--", "-D", "warnings")
if red: print("red:", red, "so nothing else is tried"); sys.exit(1)
subprocess.run(["df", "-h", "."]); subprocess.run(["rm", "-rf", "target"])  # The machine is thrown away afterwards; the tests need the room.
part("small", *test, *packages("culprit-model", "culprit-check-kit", "culprit-protocol", "culprit-evidence", "culprit-mssql-portable", "culprit-mssql", "culprit-mssql-provider"), "--lib")
part("large", *test, *packages("culprit-core", "culprit-provider-roster", "culprit-workspace"), "--lib", "--test", "all", "--features", FEATURES, "--", *FILTERS)
# The test binary says which names it has before a server starts (lead, 2 January). The smoke script puts bindings::mssql:: in front.
part("listed", "cargo", "test", "--locked", "-p", "culprit-provider-roster", "--lib", "--", "--list", "--ignored", enough=lambda text: text.count(f"bindings::mssql::{LIVE}: test") == 1)
if "listed" not in red: part("live", sys.executable, "-B", "dev/smoke-providers.py", "--parallel", "4", "--test", "culprit-provider-roster", LIVE, *SERVERS,
     enough=lambda text: len(re.findall(rf"(?m)^.*{LIVE}.* \.\.\. ok", text)) == len(SERVERS))
part("bindings", sys.executable, "-B", "dev/generated_bindings.py", "--check")
workflows = pathlib.Path(".github/workflows")
(workflows / "one-job.yml").unlink(); [path.rename(workflows / path.name) for path in pathlib.Path(".github/workflows-kept").iterdir()]; pathlib.Path(".github/workflows-kept").rmdir()
subprocess.run(["git", "rm", "-q", "--cached", ".github/one_job.py"]); pathlib.Path(".github/one_job.py").unlink(); subprocess.run(["git", "add", "-A", ".github"])
part("repository", sys.executable, "-B", "dev/repository_checks.py", "budgets", "test_catalog", "code format", "tables of reads", "every test runs", "warehouse reads", "fresh translations",
     "catalog ownership", "package boundaries", "test_signature_probes", "forgotten steps", "test_measure_investigations", "test_declared_reads", "test_budgets")
print("red:", red or "nothing"); sys.exit(bool(red))
