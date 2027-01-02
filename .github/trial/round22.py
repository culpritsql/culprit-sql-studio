"""Who compiles at a full small gateway. A statement whose compilation takes less memory than the small gateway's threshold needs no place there. So: how much memory each
statement of the question takes, where the threshold is, and how small a question about one request and the gateways could be."""
import json, re
from pathlib import Path
import importlib.util
def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py")); found = importlib.util.module_from_spec(spec); spec.loader.exec_module(found); return found
call, tell = module("round2").call, module("round21").tell
SAME_AS = {}
SMALL = {
    "request": "SELECT /* culprit */ session_id,request_id,CONVERT(varchar(40),start_time,126) AS started,wait_type,wait_time,CONVERT(varchar(130),sql_handle,2) AS sql_handle,"
               "statement_start_offset,statement_end_offset,database_id FROM sys.dm_exec_requests WHERE session_id=@P1 AND request_id=@P2",
    "request-plain": "SELECT /* culprit */ session_id,request_id,start_time,wait_type,wait_time,sql_handle,database_id FROM sys.dm_exec_requests WHERE session_id=@P1",
    "request-and-session": "SELECT /* culprit */ r.session_id,r.start_time,r.wait_type,r.sql_handle,s.login_time,s.program_name,s.host_name,s.login_name FROM sys.dm_exec_requests r "
               "JOIN sys.dm_exec_sessions s ON s.session_id=r.session_id WHERE r.session_id=@P1 OPTION(MAXDOP 1, LOOP JOIN)",
    "session": "SELECT /* culprit */ session_id,login_time,program_name,host_name,login_name FROM sys.dm_exec_sessions WHERE session_id=@P1",
    "text": "SELECT /* culprit */ text FROM sys.dm_exec_sql_text(CONVERT(varbinary(64),CONVERT(varchar(20),@P1),2))",
    "all-that-wait": "SELECT /* culprit */ session_id,request_id,start_time,wait_time,sql_handle FROM sys.dm_exec_requests WHERE wait_type=N'RESOURCE_SEMAPHORE_QUERY_COMPILE'",
}
def prepare(server, size, year):
    tell(server, "gateways", "SELECT CONCAT('SEEN pool ', pool_id, ' ', name, ' places ', max_count, ' taken ', active_count, ' waiting ', waiter_count, ' factor ', threshold_factor, "
                             "' threshold ', threshold, ' active ', is_active) FROM sys.dm_exec_query_optimizer_memory_gateways")
def variants(numbers, year, base, columns):
    statements = json.loads(Path(__file__).with_name("statements-group5.json").read_text())["mssql.focused-shared-compiler-admission"]
    found = {}
    for at, sql in enumerate(statements):
        last = max([int(n) for n in re.findall(r"@P(\d+)", sql)] or [0])
        found[f"own-{at}"] = [call(sql, (1,) * last) if last else sql]
    found.update({name: [call(sql, (1,) * max(int(n) for n in re.findall(r"@P(\d+)", sql or "")) if "@P" in sql else ()) if "@P" in sql else sql] for name, sql in SMALL.items()})
    return found
