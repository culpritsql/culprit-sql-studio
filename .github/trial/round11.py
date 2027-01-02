"""What a server says about the last batch of an idle session after an error: prev_error, and which text its connection leads to."""
import os, subprocess, time
SAME_AS = {}
STEPS = [
    ("a good batch", "SELECT 1"),
    ("207", "SELECT id FROM dbo.edge WHERE name = Mary"),
    ("a good batch after 207", "SELECT 2"),
    ("4104", "SELECT id FROM dbo.edge WHERE smith.mary = 1"),
    ("a good batch with a table after 4104", "SELECT id FROM dbo.edge"),
    ("102 and 207 at once", "SELECT id FROM dbo.edge WHERE name = Mary AND name = 'O'Brien"),
    ("a good batch after 102", "SELECT 3"),
    # No step with an open quote: sqlcmd takes the GO behind it for a part of the text and sends nothing any more.
    ("208 and 207", "SELECT id FROM dbo.edge_missing WHERE name = Mary"),
    ("208 in the second statement, 207 in the first", "SELECT id FROM dbo.edge WHERE name = Mary; SELECT id FROM dbo.edge_missing"),
    ("229 and 207", "EXECUTE AS USER = 'edge_user'; SELECT id FROM dbo.edge WHERE name = Mary; REVERT"),
    ("revert", "IF USER_NAME() = 'edge_user' REVERT"),
    ("207 caught by the batch", "BEGIN TRY EXEC('SELECT id FROM dbo.edge WHERE name = Mary') END TRY BEGIN CATCH SELECT 'caught' END CATCH"),
    ("8134", "SELECT 1/0"),
    ("a good batch after 8134", "SELECT 4"),
    ("an own error", "RAISERROR('own', 16, 1)"),
    ("open transaction", "BEGIN TRAN; UPDATE dbo.edge SET name = 'x' WHERE id = 1"),
    ("207 inside the transaction", "UPDATE dbo.edge SET name = Mary WHERE id = 1"),
    ("213 inside the transaction", "INSERT dbo.edge VALUES (2, Smith, Mary)"),
    ("2628 or 8152, a value is too long", "INSERT dbo.edge VALUES (3, 'a value that is much longer than the column')"),
    ("rollback", "IF @@TRANCOUNT > 0 ROLLBACK"),
    ("sp_prepexec with 207", "DECLARE @h int; EXEC sp_prepexec @h OUTPUT, N'', N'SELECT id FROM dbo.edge WHERE name = Mary'"),
    ("sp_prepexec with 102", "DECLARE @h int; EXEC sp_prepexec @h OUTPUT, N'', N'SELECT id FROM dbo.edge WHERE name = ''O''Brien'''"),
    ("sp_prepexec that works", "DECLARE @h int; EXEC sp_prepexec @h OUTPUT, N'@p int', N'SELECT id FROM dbo.edge WHERE id = @p', @p = 1"),
    ("sp_executesql with 207", "EXEC sp_executesql N'SELECT id FROM dbo.edge WHERE name = Mary'"),
    ("a good batch at the end", "SELECT 5"),
]
SEEN = """SELECT CONCAT('SEEN prev_error ', s.prev_error, ' status ', s.status, ' open ', s.open_transaction_count, ' rows ', s.row_count, ' took ms ', DATEDIFF(ms, s.last_request_start_time, s.last_request_end_time), ' plans ',
 (SELECT COUNT(*) FROM sys.dm_exec_cached_plans p CROSS APPLY sys.dm_exec_plan_attributes(p.plan_handle) a WHERE a.attribute = 'sql_handle' AND CONVERT(varbinary(64), a.value) = c.most_recent_sql_handle), ' text ', ISNULL(REPLACE(REPLACE(LEFT(t.text, 140), CHAR(10), ' '), CHAR(13), ''), 'none'),
 ' | buffer ', ISNULL(REPLACE(REPLACE(LEFT(b.event_info, 90), CHAR(10), ' '), CHAR(13), ''), 'none'))
FROM sys.dm_exec_sessions s JOIN sys.dm_exec_connections c ON c.session_id = s.session_id OUTER APPLY sys.dm_exec_sql_text(c.most_recent_sql_handle) t OUTER APPLY sys.dm_exec_input_buffer(s.session_id, NULL) b
WHERE s.host_name = 'edge'"""

def prepare(server, size, year):
    import measure_investigations as m
    server.sql("CREATE TABLE dbo.edge(id int PRIMARY KEY, name varchar(20)); INSERT dbo.edge VALUES (1, 'one'); CREATE USER edge_user WITHOUT LOGIN;", database="measured")
    held = subprocess.Popen(["docker", "exec", "-i", "-e", "SQLCMDPASSWORD", server.name, *m.SQLCMD, "-C", "-S", "localhost", "-U", "sa", "-H", "edge", "-d", "measured", "-l", "30", "-y", "0", "-I"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env={**os.environ, "SQLCMDPASSWORD": server.password})
    for what, batch in STEPS:
        held.stdin.write(batch + "\nGO\n"); held.stdin.flush(); time.sleep(2)
        try: told = [line for line in server.sql(SEEN).splitlines() if line.startswith("SEEN")]
        except Exception as problem: told = [f"PROBLEM {str(problem)[-300:]}"]
        print(f"EDGE {what}: {batch[:80]}\n   {told}", flush=True)
    said, _ = held.communicate(timeout=60)
    print("WHAT THE SESSION SAID\n" + server.redacted(said)[-6000:], flush=True)

def variants(numbers, year, base, columns): return {"nothing": ["SELECT /* culprit */ 1"]}
