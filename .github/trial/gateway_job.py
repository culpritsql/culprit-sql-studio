"""The scene of a full gateway on four servers, while another session holds a lock on one of its tables when it tidies up: as it was before the last
commit, which has to fail with error 1222, and as it is, which has to wait. What both said is in out/before.txt and out/after.txt."""
import pathlib, re, subprocess, sys
rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 1
out = pathlib.Path("out"); out.mkdir(exist_ok=True)
P = "crates/engines/mssql/provider/src/"; SCENE = P + "native_test_support/hosted/busy_compilers.rs"; FILES = [P + "test_support.rs", SCENE]
case = "bindings::mssql::native_captures::shortages::who_waits_to_compile_is_found_with_the_gateway_that_lets_nobody_in"
HOLDS = '''        let mut holder = crate::test_support::connect(&login("culprit-lock-holder"), crate::conn::SessionKind::User).await?;
        tokio::spawn(async move {
            batch(&mut holder, "SET NOCOUNT ON; WHILE OBJECT_ID(N'tempdb..##culprit_end') IS NULL WAITFOR DELAY '00:00:00.100'; \\
BEGIN TRAN; SELECT TOP(1) id FROM dbo.culprit_joined_1 WITH(HOLDLOCK,TABLOCK); WAITFOR DELAY '00:00:06'; COMMIT").await;
        });
'''
ENDS = '''        batch(&mut self.admin, "CREATE TABLE ##culprit_end(id int); WAITFOR DELAY '00:00:01'").await;
'''
def force():
    """Only for this proof: the lock that a session of the scene can still have for a while after it hung up."""
    path = pathlib.Path(SCENE); text = path.read_text(encoding="utf-8")
    made = re.search(r'(?m)^ +batch\(&mut busy\.admin, "CREATE TABLE dbo\.culprit_joined_result.*\n', text); assert made
    text = text[:made.end()] + HOLDS + text[made.end():]
    drops = list(re.finditer(r"(?m)^ +(batch|clean_up)\(&mut self\.admin, &Self::drop_tables\(\)\)\.await;\n", text)); assert len(drops) == 1
    path.write_text(text[:drops[0].start()] + ENDS + text[drops[0].start():], encoding="utf-8")
def run(name):
    force()
    with open(out / f"{name}.txt", "w", encoding="utf-8") as said:
        ended = subprocess.run([sys.executable, "-B", "dev/smoke-providers.py", "--parallel", "4", *["--test", "culprit-provider-roster", case] * rounds, "mssql-2025", "mssql-2019", "mssql-2017", "mssql"],
                               stdout=said, stderr=subprocess.STDOUT).returncode
    text = (out / f"{name}.txt").read_text(encoding="utf-8", errors="replace")
    ok, failed = (len(re.findall(rf"(?m)^.*gateway_that_lets_nobody_in \.\.\. {word}", text)) for word in ("ok", "FAILED"))
    print(f"{name}: exit {ended}, {ok} ok, {failed} failed, {text.count('code: 1222')} with 1222, {text.count('the scene could not be removed')} say who holds a lock", flush=True)
    print("\n".join(line for line in text.splitlines() if re.search(r"panicked|code: |could not|=====|^error", line))[-5000:], flush=True)
    return ok, failed, text.count("code: 1222")
before = subprocess.run(["git", "log", "-1", "--skip=1", "--format=%P"], check=True, capture_output=True, text=True).stdout.split()[0]
subprocess.run(["git", "checkout", before, "--", *FILES], check=True); ok, _, limited = run("before")
subprocess.run(["git", "checkout", "HEAD", "--", *FILES], check=True); passed, _, still = run("after")
sys.exit(not (ok == 0 and limited and passed == rounds * 4 and not still))
