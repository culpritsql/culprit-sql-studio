"""Runs on GitHub, for the small PR "the log's read starts by itself": writes the bindings and keeps them as out/bindings.patch,
then runs every test that its commits add or change, by name and with CI's features, the user interface's check and a real server."""
import pathlib, re, subprocess, sys, time
OUT = pathlib.Path("out"); OUT.mkdir(exist_ok=True)
red = []
def step(name, *command, cwd=None):
    began = time.time()
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=cwd)
    said = re.sub(r"\x1b\[[0-9;]*m", "", done.stdout)
    OUT.joinpath(f"{name}.log").write_text(said)
    if done.returncode: red.append(name)
    print(f"== {name}: exit {done.returncode}, {(time.time() - began) / 60:.0f} min", flush=True)
    wanted = re.findall(r"^test .*FAILED$|^test result: .*|^error.*|.*panicked at.*", said, re.M)
    print("\n".join(wanted[-60:] + (said.splitlines()[-60:] if done.returncode else said.splitlines()[-3:])), flush=True)
step("format", "cargo", "fmt", "--all", "--check")
step("bindings", sys.executable, "-B", "dev/generated_bindings.py", "--write")
subprocess.run(["git", "add", "-A", "--", "app/src/gen"], check=True)
OUT.joinpath("bindings.patch").write_bytes(subprocess.run(["git", "diff", "--cached", "--binary"], check=True, capture_output=True).stdout)
print(subprocess.run(["git", "--no-pager", "diff", "--cached", "--stat=140"], capture_output=True, text=True).stdout, flush=True)
plain = lambda name, *words: step(name, "cargo", "test", "--locked", "--no-fail-fast", *words)
plain("small", "-p", "culprit-model", "-p", "culprit-protocol", "-p", "culprit-postgres-family-knowledge", "-p", "culprit-postgres-knowledge",
      "-p", "culprit-postgres-provider", "-p", "culprit-collector", "-p", "culprit-collector-host", "--lib")
plain("native-collector", "-p", "culprit-native-collector")
plain("core", "-p", "culprit-core", "--lib", "--", "declared_reads", "statements", "approval", "numbers")
plain("roster-postgres", "-p", "culprit-provider-roster", "--lib", "--", "bindings::postgres::")
plain("roster", "-p", "culprit-provider-roster", "--lib")
SKIPPED = ["--skip", "source_host::tests::startup::"]
plain("workspace", "-p", "culprit-workspace", "--lib", "--", "source_host::tests", "registry::", "evidence::tests::incidents", *SKIPPED)
plain("every-trouble", "-p", "culprit-workspace", "--lib", "--", "every_trouble::at_the_wire::postgresql", "every_trouble::at_the_wire::each",
      "every_trouble::log_not_set_up", "every_trouble::a_kind", "startup::not_offered")
plain("cli", "-p", "culprit-cli", "--", "service_cmd", "gap")
step("clippy", "cargo", "clippy", "--locked", "--workspace", "--exclude", "culprit-app", "--all-targets", "--features",
     "culprit-workspace/mssql-native-tests,culprit-workspace/mysql-native-tests,culprit-workspace/postgres-native-tests,culprit-workspace/yugabyte-native-tests", "--", "-D", "warnings")
step("live", sys.executable, "-B", "dev/smoke-providers.py", "postgres-18", "--test", "culprit-postgres-provider", "server_log::native_tests::")
print("red:", red, flush=True)
sys.exit(bool(red))
