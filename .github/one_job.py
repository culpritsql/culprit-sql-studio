"""New numbers for the reads that the lists' branch changes: the Timescale jobs on every release, two others on 18. One build for all of them.
For notes/new-read-events/one_job_on_github.py: records_cost.py <releases joined by -> [others: only those two on 18, timescale: only the jobs]. All of it takes more than the 150 minutes of a job."""
import pathlib, subprocess, sys
images = {"14": "2.19.3-pg14", "15": "2.28.3-pg15", "16": "2.32.3-pg16", "17": None, "18": "2.32.3-pg18"}
pathlib.Path("out").mkdir(exist_ok=True)
runs = [(release, ["--image", f"timescale/timescaledb:{images[release]}"] if images[release] else ["--timescale"], "postgres.timescale-jobs") for release in sys.argv[1].split("-")]
if "others" in sys.argv:
    runs = []
if "18" in sys.argv[1] and "timescale" not in sys.argv:
    runs.append(("18", ["--image", "postgres:18.6"], "postgres.transaction-metadata,postgres.subscription-writers"))
failed = 0
for release, image, reads in runs:
    name = f"{release}-{'timescale' if 'timescale' in reads else 'others'}"
    with open(f"out/{name}.log", "w") as log:
        failed |= subprocess.run(["python3", "-B", "dev/postgres_read_cost.py", f"out/{name}.json", *image, "--reads", reads, "--record"], stdout=log, stderr=subprocess.STDOUT).returncode
    print(f"== {name}\n" + pathlib.Path(f"out/{name}.log").read_text()[-4000:], flush=True)
    subprocess.run("docker system prune -af > /dev/null; rm -rf out/records; cp -r crates/engines/postgres/knowledge/src/reads/measured_cost out/records", shell=True)
sys.exit(failed)
