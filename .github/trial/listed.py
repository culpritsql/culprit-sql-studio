"""Whether the live tests that a job is about to start are there: the test binaries list their names before a server starts (lead, 2 January)."""
import importlib.util, subprocess, sys
def require(*wanted, engine="mssql"):
    """`wanted` are pairs of a package and the filter for it, as dev/smoke-providers.py gets them. Compiles what that script compiles."""
    sys.path.insert(0, "dev"); spec = importlib.util.spec_from_file_location("smoke", "dev/smoke-providers.py"); smoke = importlib.util.module_from_spec(spec); spec.loader.exec_module(smoke)
    crates = list(dict.fromkeys(crate for crate, _ in wanted)); missing = []
    done = subprocess.run(["cargo", "test", "--locked", *smoke.build_arguments([engine], crates), "--", "--list", "--ignored"], capture_output=True, text=True, encoding="utf-8")
    if done.returncode: print(done.stderr[-6000:]); raise SystemExit("the test binaries can't list their tests")
    every = [line[:-6] for line in done.stdout.splitlines() if line.endswith(": test")]
    for crate, selection in wanted:
        full = f"bindings::{engine}::{selection}" if crate == smoke.PROVIDER_ROSTER and not selection.startswith("bindings::") else selection
        met = [name for name in every if full in name]; print(f"{crate} {full}: {len(met)} tests", *met[:6], sep="\n  ", flush=True)
        if not met: missing.append(full)
    if missing: raise SystemExit(f"no test has this in its name: {missing}")
