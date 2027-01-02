"""bindings_job.py: writes the generated bindings of the commit. out/bindings.patch is the difference, for "git apply"."""
import pathlib, subprocess, sys
out = pathlib.Path("out"); out.mkdir(exist_ok=True)
git = lambda *words: subprocess.run(["git", *words], check=True, text=True, stdout=subprocess.PIPE).stdout
code = subprocess.run([sys.executable, "-B", "dev/generated_bindings.py", "--write"]).returncode
git("add", "-A", "app/src/gen", "packages"); (out / "bindings.patch").write_text(git("diff", "--cached", "--binary", "--", "app/src/gen", "packages"))
print(git("diff", "--cached", "--stat", "--", "app/src/gen", "packages")); sys.exit(code)
