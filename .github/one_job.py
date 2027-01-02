"""For notes/new-read-events/one_job_on_github.py: how many pages and rows the statements' texts have in the live test of a capture,
on every server that runs it, in the order of its group and alone on a fresh server."""
import pathlib, re, subprocess, sys
TEST = pathlib.Path("crates/culprit-workspace/tests/live_providers.rs")
MARK = '            assert!(pages > 1, "one page'
LINE = '            println!("TEXTS {pages} pages, {} rows, {}", manifest.files.iter().map(|file| file.rows).sum::<u32>(), serde_json::to_string(&manifest.read_metrics).unwrap());\n'
text = TEST.read_text(); assert text.count(MARK) == 1
TEST.write_text(text.replace(MARK, LINE + MARK))
pathlib.Path("out").mkdir(exist_ok=True)
live = [f"live_providers::{name}" for name in ("live_registered_provider", "live_measured_plan_", "native_telemetry_")]
red = []
for fixture in ("postgres", "timescale", "yugabyte", "yugabyte-2025.2", "mysql", "mysql-8.0", "mariadb-10.6", "mariadb-10.11", "mariadb-11.8"):
    for what, chosen in (("in its group", live), ("alone", live[-1:])):
        words = [word for name in chosen for word in ("--test", "culprit-workspace", name)]
        done = subprocess.run(["python3", "-B", "dev/smoke-providers.py", fixture, *words], capture_output=True, text=True)
        said = done.stdout + done.stderr
        found = re.findall(r"TEXTS (\d+) pages, (\d+) rows, (.*)", said)
        slowest = [max([0.0, *map(float, re.findall(r'"last_row_ms":([\d.]+)', more))]) for _, _, more in found]
        print(f"{fixture}, {what}: exit {done.returncode}", *(f"{pages} pages, {rows} rows, slowest {ms:.0f} ms" for (pages, rows, _), ms in zip(found, slowest)), sep=", ", flush=True)
        if done.returncode:
            red.append(f"{fixture}, {what}")
            print("\n".join(line for line in said.splitlines() if re.search(r"FAILED|panicked|one page doesn|Error|error", line))[-2500:], flush=True)
print("red:", red)
