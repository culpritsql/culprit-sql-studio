"""What the read of the log costs on one release. For notes/new-read-events/one_job_on_github.py: log_cost.py <release> <sizes joined by ->."""
import pathlib, subprocess, sys
release, sizes = sys.argv[1], sys.argv[2].replace("-", ",")
images = {"15": "postgres:15", "16": "postgres:16", "17": "postgres:17", "18": "postgres:18.6"}
pathlib.Path("out").mkdir(exist_ok=True)
with open("out/measured.log", "w") as log:
    done = subprocess.run(["python3", "-B", "dev/postgres_read_cost.py", f"out/{release}.json", "--image", images[release], "--sizes", sizes,
                           "--reads", "postgres.native-failures", "--record"], stdout=log, stderr=subprocess.STDOUT)
print(pathlib.Path("out/measured.log").read_text()[-9000:])
subprocess.run(f"cp crates/engines/postgres/knowledge/src/reads/measured_cost/{release}.json out/record-{release}.json", shell=True)
sys.exit(done.returncode)
