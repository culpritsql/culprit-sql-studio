"""first_job.py <folder>: see first.sh. Every part runs, also after a red one."""
import os, pathlib, re, subprocess, sys, time
out = pathlib.Path(sys.argv[1]); red = []; sys.path.insert(0, "dev")
def part(name, *command, enough=None, show=r"^test result: |^test \S+ .*FAILED|panicked at|^error|^=====|left:|right:"):
    began = time.time(); log = out / f"{name}.log"
    with open(log, "w", encoding="utf-8") as said: code = subprocess.run(command, stdout=said, stderr=subprocess.STDOUT).returncode
    text = log.read_text(encoding="utf-8", errors="replace"); good = code == 0 and (enough is None or enough(text))
    lines = [line for line in text.splitlines() if re.search(show, line) and " 0 passed; 0 failed" not in line]
    print(f"##### {name}: {'ok' if good else 'RED'}, exit {code}, {time.time() - began:.0f} s\n" + "\n".join(lines)[-6000:], flush=True)
    if not good: red.append(name); print("\n".join(text.splitlines()[-60:])[-5000:], flush=True)
part("clippy", "cargo", "clippy", "--locked", "-p", "culprit-mssql", "-p", "culprit-mssql-provider", "-p", "culprit-provider-roster", "--all-targets", "--", "-D", "warnings")
if red: sys.exit("nothing else is tried")
subprocess.run(["rm", "-rf", "target"])
part("unit", "cargo", "test", "--locked", "--no-fail-fast", "--config", ".cargo/simulated-days.toml", "-p", "culprit-mssql", "-p", "culprit-mssql-provider", "--lib")
part("roster", "cargo", "test", "--locked", "--no-fail-fast", "--config", ".cargo/simulated-days.toml", "-p", "culprit-provider-roster", "--lib", "--", "bindings::mssql::",
     enough=lambda text: re.search(r"(?m)^test bindings::mssql::.*opt_in.* ok$", text))
# The unit test names each fingerprint that changed; take_fingerprints.py writes them down.
sys.path.insert(0, str(pathlib.Path(__file__).parent)); from listed import require
require(("culprit-provider-roster", "native_captures::every_read::same_row::two_small_statements"), ("culprit-provider-roster", "native_captures::every_read::on_a_copy::two_small_statements"),
        ("culprit-mssql-provider", "database_ids::a_database_cannot_go_unseen_between_the_two_steps"))
SERVERS = ["mssql-2017", "mssql-2019", "mssql", "mssql-2025"]
for name, package, case in (("same", "culprit-provider-roster", "native_captures::every_read::same_row::two_small_statements_say_the_same_about_a_database_as_the_one_before"),
                            ("goes", "culprit-mssql-provider", "a_database_cannot_go_unseen_between_the_two_steps_of_the_question_about_it")):
    part(name, sys.executable, "-B", "dev/smoke-providers.py", "--parallel", "4", "--test", package, case, *SERVERS,
         enough=lambda text: len(re.findall(rf"(?m)^.*{case}.* \.\.\. ok", text)) == len(SERVERS), show=r"^=====|FAILED|panicked|\.\.\. ok|^error|, \w+: ")
receipts = pathlib.Path(os.environ.get("RUNNER_TEMP", "/tmp"), "receipts"); receipts.mkdir(mode=0o700, exist_ok=True); os.environ["CULPRIT_NATIVE_COST_RECEIPT_DIR"] = str(receipts)
part("copy", sys.executable, "-B", "dev/smoke-providers.py", "mssql-replication",
     enough=lambda text: re.search(r"(?m)a_copy_as_the_one_before.* \.\.\. ok", text), show=r"^=====|FAILED|panicked|\.\.\. ok|^error|, \w+: ")
print("red:", red or "nothing"); sys.exit(bool(red))
