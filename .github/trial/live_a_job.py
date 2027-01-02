"""live_a_job.py <folder>: see live-a.sh. Every part runs, also after a red one."""
import pathlib, re, subprocess, sys, time
out = pathlib.Path(sys.argv[1]); red = []; sys.path.insert(0, str(pathlib.Path(__file__).parent)); from listed import require
SERVERS = ["mssql-2017", "mssql-2019", "mssql", "mssql-2025"]; ROSTER, PROVIDER = "culprit-provider-roster", "culprit-mssql-provider"
CASES = (("elsewhere", PROVIDER, "a_table_of_another_database_is_named_unless_somebody_changes_it_or_the_login_may_not_see_it"),
         ("full", ROSTER, "native_captures::without_tempdb::who_has_all_of_tempdb_is_named_although_nobody_gets_a_page_there"),
         ("hot", ROSTER, "native_captures::without_tempdb::who_waits_for_a_hot_page_of_tempdb_is_named_while_everybody_wants_it"),
         ("rowgroups", ROSTER, "native_captures::rowgroups::owned_row_groups_that_cost_the_most_stay_in_a_list_that_is_cut"),
         ("tables", ROSTER, "native_captures::catalog::owned_tables_binding_round_trips_live_ordinary_and_temporal_telemetry_records"),
         ("temporal", PROVIDER, "owned_system_versioned_table_retains_native_history_finite_and_infinite_configuration_without_cleanup_claims"))
require(*((package, case) for _, package, case in CASES))
for name, package, case in CASES:
    began = time.time(); log = out / f"{name}.log"; case_alone = case.split("::")[-1]
    with open(log, "w", encoding="utf-8") as said:
        code = subprocess.run([sys.executable, "-B", "dev/smoke-providers.py", "--parallel", "4", "--test", package, case, *SERVERS], stdout=said, stderr=subprocess.STDOUT).returncode
    text = log.read_text(encoding="utf-8", errors="replace"); ok = len(re.findall(rf"(?m)^.*{case_alone}.* \.\.\. ok", text)); good = code == 0 and ok == len(SERVERS)
    print(f"##### {name}: {'ok' if good else 'RED'}, exit {code}, green on {ok} of {len(SERVERS)}, {time.time() - began:.0f} s", flush=True)
    print("\n".join(line[:500] for line in text.splitlines() if re.search(r"^=====|FAILED|panicked|\.\.\. ok|^error|left:|right:|, \w+: ", line))[-6000:], flush=True)
    if not good: red.append(name); print("\n".join(text.splitlines()[-60:])[-5000:], flush=True)
print("red:", red or "nothing"); sys.exit(bool(red))
