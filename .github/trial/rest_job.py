"""The edge cases while nothing may be built on the Mac: packages in the order of their dependencies, and the app's bindings written anew. out/bindings.patch
is what changed there. Each step runs, also after a red one."""
import os, pathlib, re, subprocess, sys
os.environ["CARGO_TERM_COLOR"] = "never"
out = pathlib.Path("out"); out.mkdir(exist_ok=True); red = []
def step(name, command):
    print(f"## {name}: {' '.join(command)[:300]}", flush=True)
    with open(out / f"{name}.txt", "w", encoding="utf-8") as said: ended = subprocess.run(command, stdout=said, stderr=subprocess.STDOUT).returncode
    text = (out / f"{name}.txt").read_text(encoding="utf-8", errors="replace")
    told = [line for line in text.splitlines() if re.match(r"test result|test .* FAILED|error|thread .* panicked", line)]
    print("\n".join(line[:400] for line in told[:150]), f"\nexit {ended}", flush=True)
    if ended: red.append(name); print(text[-9000:], flush=True)
    return not ended
test = ["cargo", "test", "--locked", "--no-fail-fast"]
for name in sys.argv[1:]: step(name, [*test, "-p", name, "--lib"])
if step("bindings", [sys.executable, "-B", "dev/generated_bindings.py", "--write"]):
    (out / "bindings.patch").write_text(subprocess.run(["git", "diff", "--", "app", "packages"], capture_output=True, text=True).stdout + subprocess.run("git ls-files --others --exclude-standard app packages | while read f; do git diff --no-index /dev/null \"$f\"; done", shell=True, capture_output=True, text=True).stdout)
(out / "red.txt").write_text("\n".join(red) + "\n"); print("red:", red or "nothing"); sys.exit(bool(red))
