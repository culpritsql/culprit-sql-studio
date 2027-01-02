"""rules_job.py <base> <package>...: every rule on the lines changed since base in these packages, each flipped once, with the tests of its package."""
import pathlib, subprocess, sys
base, *packages = sys.argv[1:]; out = pathlib.Path("out"); out.mkdir(exist_ok=True)
command = [sys.executable, "-B", "dev/rule_mutation.py", "--since", base, "--minutes", "135", *(word for name in packages for word in ("--package", name))]
print(*command, flush=True)
with open(out / "rules.log", "w", encoding="utf-8") as kept:
    run = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in run.stdout: print(line, end="", flush=True); kept.write(line)
sys.exit(run.wait())
