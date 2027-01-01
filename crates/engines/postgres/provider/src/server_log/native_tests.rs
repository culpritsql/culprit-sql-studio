//! The log of a real server from PostgreSQL 15 on. Each test creates the login and the function exactly as the guide does.
use super::*;
use crate::{
    connect::INTERACTIVE,
    read::native_tests::{connector, spec},
    rows::tagged,
};
use culprit_model::{
    Error, ErrorCode, coverage::UnreadFiles, error::SourceRefusal, plan::MAX_NATIVE_FAILURE_OBSERVATIONS,
};
use culprit_postgres_knowledge::{
    family::server_log::connection::{CAPTURE_BYTES, LISTS_LOG, READS_LOG, SCRIPT},
    reads::Read,
};
use culprit_protocol::{CollectionStop, FileFeedPosition, connection::ConnectionSpec};
use std::{collections::BTreeMap, time::Duration};
use tokio_postgres::Client;

const PASSWORD: &str = "only on this server";
const WAIT: Duration = Duration::from_secs(20);
/// Nothing that a test finds may show it.
const CUSTOMER: &str = "4111 1111 1111 1111";
/// Any two of its groups have this. The digits alone can be in a checksum, and each server has other ones.
const PART_OF_CUSTOMER: &str = "111 1";
const FUNCTION: &str = "culprit.read_log(text, bigint, integer)";
const FUNCTION_NAME: &str = "culprit.read_log";

async fn admin() -> Client {
    let admin = connector().connect_unsettled_for_test(INTERACTIVE).await.unwrap();
    run(&admin, "SET default_transaction_read_only = off").await;
    admin
}

async fn run(on: &Client, sql: &str) {
    on.batch_execute(&tagged(sql)).await.unwrap_or_else(|error| panic!("{sql}: {error:?}"));
}

async fn text(on: &Client, sql: &str) -> Option<String> {
    on.query_one(&tagged(sql), &[]).await.unwrap_or_else(|error| panic!("{sql}: {error:?}")).get(0)
}

/// What the server says when it refuses this.
async fn refused(on: &Client, sql: &str) -> String {
    let error = on.batch_execute(&tagged(sql)).await.expect_err(sql);
    let said = error.as_db_error().unwrap_or_else(|| panic!("{sql}: {error:?}"));
    format!("{} {}", said.code().code(), said.message())
}

/// As the system user of the server, in its data directory. The server complains if nobody takes what it copies.
async fn shell(admin: &Client, command: &str) {
    run(admin, &format!("COPY (SELECT 1) TO PROGRAM $shell${command} && cat > /dev/null$shell$")).await;
}

/// Changes what a server can change while it runs. `None` takes it back.
async fn set(admin: &Client, setting: &str, value: Option<&str>) {
    let change = match value {
        Some(value) => format!("ALTER SYSTEM SET {setting} = {value}"),
        None => format!("ALTER SYSTEM RESET {setting}"),
    };
    run(admin, &change).await;
    run(admin, "SELECT pg_reload_conf()").await;
}

/// Waits until the server writes to another file than `before`, or into this folder, and says which one it is.
async fn current_file(admin: &Client, format: &str, accepts: impl Fn(&str) -> bool) -> String {
    let began = tokio::time::Instant::now();
    loop {
        match text(admin, &format!("SELECT pg_current_logfile('{format}')")).await {
            Some(file) if accepts(&file) => return file,
            other => assert!(began.elapsed() < WAIT, "the server still writes to {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The file that the server writes to now. A new one is empty until its first entry.
async fn file_with_an_entry(admin: &Client) -> String {
    let file = current_file(admin, "jsonlog", |_| true).await;
    fails_with(admin, "53200").await;
    let (began, size) = (tokio::time::Instant::now(), format!("SELECT size::text FROM pg_stat_file('{file}')"));
    while text(admin, &size).await.as_deref() == Some("0") {
        assert!(began.elapsed() < WAIT, "{file} is still empty");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    file.replace("log/", "")
}

/// The names of the files have the time in seconds.
async fn rotate(admin: &Client, format: &str) -> String {
    let before = current_file(admin, format, |_| true).await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    run(admin, "SELECT pg_rotate_logfile()").await;
    current_file(admin, format, |now| now != before).await
}

async fn fails_with(admin: &Client, code: &str) {
    let sql = format!("DO $$ BEGIN RAISE EXCEPTION USING ERRCODE = '{code}', MESSAGE = '{CUSTOMER}'; END $$");
    assert_eq!(refused(admin, &sql).await, format!("{code} {CUSTOMER}"));
}

/// A server with a JSON log and the guide's login, which has no right yet.
async fn server() -> Client {
    let admin = admin().await;
    for setting in ["log_directory", "log_filename"] {
        set(&admin, setting, None).await;
    }
    set(&admin, "log_destination", Some("stderr, jsonlog")).await;
    current_file(&admin, "jsonlog", |file| file.starts_with("log/")).await;
    run(&admin, "DROP SCHEMA IF EXISTS culprit CASCADE").await;
    for role in ["culprit_log_owner", "culprit_reader", "somebody_else"] {
        if text(&admin, &format!("SELECT to_regrole('{role}')::text")).await.is_some() {
            run(&admin, &format!("DROP OWNED BY {role}")).await;
            run(&admin, &format!("DROP ROLE {role}")).await;
        }
    }
    run(&admin, &format!("CREATE ROLE culprit_reader LOGIN PASSWORD '{PASSWORD}'")).await;
    admin
}

/// The same with the steps of the guide.
async fn server_of_the_guide() -> Client {
    let admin = server().await;
    run(&admin, "GRANT pg_monitor TO culprit_reader").await;
    run(&admin, SCRIPT).await;
    admin
}

fn login() -> ConnectionSpec {
    ConnectionSpec { user: Some("culprit_reader".into()), password: Some(PASSWORD.to_owned().into()), ..spec() }
}

async fn reader() -> Client {
    let connector = crate::wire::connector(&login(), crate::DRIVER.owner()).unwrap();
    connector.connect_unsettled_for_test(INTERACTIVE).await.unwrap()
}

/// Reads the log as the collector does, and keeps how far it came.
struct Collector {
    provider: PostgresProvider,
    kept: Arc<Kept>,
}

#[derive(Default)]
struct Kept(Mutex<BTreeMap<String, FileFeedPosition>>);

#[async_trait::async_trait]
impl LogPositions for Kept {
    async fn go_on(&self, feed_id: &str) -> Result<Option<FileFeedPosition>> {
        Ok(self.0.lock().unwrap().get(feed_id).cloned())
    }
}

impl Collector {
    fn new() -> Self {
        Self { provider: PostgresProvider::new(&login()).unwrap(), kept: Arc::default() }
    }

    async fn read(&self) -> Result<LogRead> {
        self.provider.follow_logs(Some(self.kept.clone()));
        let budget = Read::NativeFailures.declared().limit.clone();
        let mut source = self.provider.read_server_log(budget, None);
        let read = source.observe().await;
        let is_same = source.verify().await.unwrap();
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        let read = read?;
        assert!(is_same);
        assert!(read.log.range.bytes_read().is_some_and(|bytes| bytes <= u64::from(CAPTURE_BYTES / 2)));
        let shown = format!("{:?}{:?}{:?}", read.log.rows, read.log.range, read.log.left_out);
        assert!(!shown.contains(PART_OF_CUSTOMER), "{shown}");
        self.kept.0.lock().unwrap().insert(read.log.range.feed_id.clone(), read.log.range.end.clone());
        Ok(read)
    }

    /// The reads until one brings this failure. The server writes its log in a process of its own, so that can take a moment.
    async fn reads_until(&self, code: &str) -> Vec<LogRead> {
        let (began, mut reads) = (tokio::time::Instant::now(), Vec::new());
        loop {
            match self.read().await {
                Ok(read) => reads.push(read),
                Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceNotReady => {}
                Err(error) if has_no_entry(&error) => {}
                Err(error) => panic!("{error:?}"),
            }
            if reads.last().is_some_and(|read| codes([read]).iter().any(|found| found == code)) {
                return reads;
            }
            assert!(began.elapsed() < WAIT, "{code} isn't in the log: {:?}", codes(&reads));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// What somebody has to set up first.
    async fn needs(&self) -> String {
        let error = self.read().await.err().expect("a step is missing");
        match error.diagnostic().and_then(|diagnostic| diagnostic.not_set_up()) {
            Some(SourceRefusal::NotSetUp { needs, .. }) => needs.clone(),
            _ => panic!("{error:?}"),
        }
    }
}

/// The server has begun the log and written nothing into it yet.
fn has_no_entry(error: &Error) -> bool {
    let refusal = error.diagnostic().and_then(|diagnostic| diagnostic.not_set_up());
    matches!(refusal, Some(SourceRefusal::NotSetUp { needs, .. }) if ["jsonlog", "csvlog"].contains(&needs.as_str()))
}

/// Only those that the tests cause. The server and other tests write into the same log.
fn codes<'a>(reads: impl IntoIterator<Item = &'a LogRead>) -> Vec<String> {
    let all = reads.into_iter().flat_map(|read| &read.log.rows).map(|(_, row)| row.sql_state.clone());
    all.filter(|code| ["53000", "53100", "53200", "53400", "XX001"].contains(&code.as_str())).collect()
}

fn left_out(reads: &[LogRead]) -> Vec<&UnreadFiles> {
    reads.iter().map(|read| &read.log.left_out).filter(|left_out| !left_out.is_empty()).collect()
}

#[tokio::test]
#[ignore = "needs a disposable PostgreSQL server from 15 on with its logging collector"]
async fn the_rights_of_the_guide_are_enough_and_each_missing_one_is_named() {
    const READS_FILES: &str = "FUNCTION pg_read_binary_file(text, bigint, bigint, boolean)";
    let admin = server().await;
    let collector = Collector::new();
    assert_eq!(collector.needs().await, LISTS_LOG[0].right);
    run(&admin, "GRANT pg_monitor TO culprit_reader").await;
    assert_eq!(collector.needs().await, FUNCTION_NAME);
    run(&admin, SCRIPT).await;
    fails_with(&admin, "53200").await;
    collector.reads_until("53200").await;
    let no_superuser =
        "SELECT (NOT rolsuper AND NOT rolcanlogin)::text FROM pg_roles WHERE rolname = 'culprit_log_owner'";
    assert_eq!(text(&admin, no_superuser).await.as_deref(), Some("true"));

    run(&admin, &format!("REVOKE EXECUTE ON FUNCTION {FUNCTION} FROM culprit_reader")).await;
    assert_eq!(collector.needs().await, READS_LOG[0].right);
    run(&admin, &format!("GRANT EXECUTE ON FUNCTION {FUNCTION} TO culprit_reader")).await;

    // The role that reads files doesn't include the function that reads them.
    run(&admin, &format!("REVOKE EXECUTE ON {READS_FILES} FROM culprit_log_owner")).await;
    run(&admin, "GRANT pg_read_server_files TO culprit_log_owner").await;
    assert_eq!(collector.needs().await, FUNCTION_NAME);
    let file = current_file(&admin, "jsonlog", |_| true).await.replace("log/", "");
    let said = refused(&reader().await, &format!("SELECT culprit.read_log('{file}', 0, 10)")).await;
    assert_eq!(said, "42501 permission denied for function pg_read_binary_file");

    // Without a log for programs, the answer names the setting.
    set(&admin, "log_destination", None).await;
    let began = tokio::time::Instant::now();
    loop {
        match &*collector.needs().await {
            "log_destination" => break,
            other => assert!(began.elapsed() < WAIT, "{other}"),
        }
    }
}

#[tokio::test]
#[ignore = "needs a disposable PostgreSQL server from 15 on with its logging collector"]
async fn the_function_gives_a_part_of_a_log_and_nothing_else() {
    let admin = server_of_the_guide().await;
    let reader = reader().await;
    let file = file_with_an_entry(&admin).await;
    let part = text(&reader, &format!("SELECT encode(culprit.read_log('{file}', 2, 9), 'escape')")).await;
    assert_eq!(part.as_deref(), Some("timestamp"));
    let behind = text(&reader, &format!("SELECT length(culprit.read_log('{file}', 1000000000000, 5))::text")).await;
    assert_eq!(behind.as_deref(), Some("0"), "nothing is behind the end, and that's no error");

    const NO_LOG: &str = "P0001 the folder of the server log has no JSON or CSV log with this name";
    const NO_PART: &str = "P0001 start must be 0 or more, and bytes from 1 to 1048576";
    shell(&admin, "echo secret > log/other.conf; echo secret > other.json").await;
    let for_people = file.replace(".json", ".log");
    let others = [&*for_people, "other.conf", "other.json", "../other.json", "missing.json", "/etc/passwd"];
    for name in others.into_iter().chain(["../log/other.json", "..\\other.json", ""]) {
        let call = format!("SELECT culprit.read_log('{name}', 0, 10)");
        assert_eq!(refused(&reader, &call).await, NO_LOG, "{name}");
    }
    for (start, bytes) in [(-1, 10), (0, 0), (0, -1), (0, 1_048_577)] {
        let call = format!("SELECT culprit.read_log('{file}', {start}, {bytes})");
        assert_eq!(refused(&reader, &call).await, NO_PART, "{start}, {bytes}");
    }
    // The server lists a link as the file that it leads to. The guide says so.
    shell(&admin, "ln -sf ../other.json log/link.json").await;
    let linked = text(&reader, "SELECT encode(culprit.read_log('link.json', 0, 6), 'escape')").await;
    assert_eq!(linked.as_deref(), Some("secret"));
    shell(&admin, "rm log/link.json log/other.conf other.json").await;

    // Neither the login itself nor anybody else gets to the files.
    let directly = refused(&reader, "SELECT pg_read_binary_file('postgresql.conf', 0, 10, true)").await;
    assert_eq!(directly, "42501 permission denied for function pg_read_binary_file");
    run(&admin, "CREATE ROLE somebody_else").await;
    run(&admin, "GRANT USAGE ON SCHEMA culprit TO somebody_else").await;
    run(&admin, "SET ROLE somebody_else").await;
    let call = format!("SELECT culprit.read_log('{file}', 0, 10)");
    assert_eq!(refused(&admin, &call).await, "42501 permission denied for function read_log");
}

/// It could make the collector run whatever it wants with the rights of the collector's login.
#[tokio::test]
#[ignore = "needs a disposable PostgreSQL server from 15 on with its logging collector"]
async fn a_function_of_somebody_else_is_never_called() {
    const THEIRS: &str =
        "RETURNS bytea LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'somebody else was called'; END $$";
    let admin = server_of_the_guide().await;
    run(&admin, "CREATE ROLE somebody_else").await;
    run(&admin, "GRANT USAGE, CREATE ON SCHEMA culprit TO somebody_else").await;
    run(&admin, "SET ROLE somebody_else").await;
    for arguments in
        ["text, integer, integer", "text, bigint, bigint", "text, numeric, integer", "varchar, bigint, integer"]
    {
        run(&admin, &format!("CREATE FUNCTION culprit.read_log({arguments}) {THEIRS}")).await;
    }
    run(&admin, "RESET ROLE").await;
    // The server prefers theirs for numbers without a type.
    let called = refused(&reader().await, "SELECT culprit.read_log('postgresql.json', 0, 10)").await;
    assert_eq!(called, "P0001 somebody else was called");
    let collector = Collector::new();
    fails_with(&admin, "53200").await;
    collector.reads_until("53200").await;

    // Whoever owns the schema can replace what is in it, also between our question and our call.
    run(&admin, "ALTER SCHEMA culprit OWNER TO somebody_else").await;
    assert_eq!(collector.needs().await, FUNCTION_NAME);
    run(&admin, "ALTER SCHEMA culprit OWNER TO CURRENT_USER").await;
    fails_with(&admin, "53100").await;
    collector.reads_until("53100").await;
    run(&admin, "ALTER SCHEMA culprit OWNER TO somebody_else").await;
    run(&admin, "SET ROLE somebody_else").await;
    run(&admin, &format!("DROP FUNCTION {FUNCTION}")).await;
    run(&admin, &format!("CREATE FUNCTION {FUNCTION} {THEIRS}")).await;
    run(&admin, "RESET ROLE").await;
    assert_eq!(collector.needs().await, FUNCTION_NAME);
}

#[tokio::test]
#[ignore = "needs a disposable PostgreSQL server from 15 on with its logging collector"]
async fn the_script_leaves_a_schema_of_somebody_else_as_it_is() {
    let admin = server().await;
    run(&admin, "GRANT pg_monitor TO culprit_reader").await;
    run(&admin, "CREATE ROLE somebody_else").await;
    run(&admin, "CREATE SCHEMA culprit AUTHORIZATION somebody_else").await;
    assert_eq!(refused(&admin, SCRIPT).await, "42P06 schema \"culprit\" already exists");
    run(&admin, "ROLLBACK").await;
    assert_eq!(
        text(&admin, "SELECT to_regrole('culprit_log_owner')::text").await,
        None,
        "nothing of the script is left"
    );
    assert_eq!(text(&admin, &format!("SELECT to_regprocedure('{FUNCTION}')::text")).await, None);
    assert_eq!(Collector::new().needs().await, FUNCTION_NAME);
}

#[tokio::test]
#[ignore = "needs a disposable PostgreSQL server from 15 on with its logging collector"]
async fn each_failure_comes_once_also_over_rotated_files() {
    let admin = server_of_the_guide().await;
    rotate(&admin, "jsonlog").await;
    let collector = Collector::new();
    fails_with(&admin, "53200").await;
    let first = collector.reads_until("53200").await;
    assert!(left_out(&first).iter().all(|left_out| !left_out.lost && left_out.skipped.is_none()));
    // The rest of this file, a file that nobody reads while it's the newest one, and the next one.
    fails_with(&admin, "53100").await;
    rotate(&admin, "jsonlog").await;
    fails_with(&admin, "53000").await;
    rotate(&admin, "jsonlog").await;
    fails_with(&admin, "53400").await;
    let reads = collector.reads_until("53400").await;
    assert_eq!(codes(&reads), ["53100", "53000", "53400"]);
    assert_eq!(left_out(&reads), Vec::<&UnreadFiles>::new());
    let nothing_new = collector.read().await.unwrap();
    assert_eq!(codes([&nothing_new]), Vec::<String>::new());
    // The other format is a log of its own.
    set(&admin, "log_destination", Some("csvlog")).await;
    current_file(&admin, "csvlog", |file| file.ends_with(".csv")).await;
    fails_with(&admin, "XX001").await;
    assert_eq!(codes(&collector.reads_until("XX001").await), ["XX001"]);
}

#[tokio::test]
#[ignore = "needs a disposable PostgreSQL server from 15 on with its logging collector"]
async fn a_log_that_somebody_cuts_goes_on_and_says_that_something_is_lost() {
    let admin = server_of_the_guide().await;
    let file = rotate(&admin, "jsonlog").await;
    let collector = Collector::new();
    fails_with(&admin, "53200").await;
    collector.reads_until("53200").await;
    shell(&admin, &format!(": > {file}")).await;
    // The new first entry has another time than the one before.
    tokio::time::sleep(Duration::from_millis(10)).await;
    fails_with(&admin, "53100").await;
    let reads = collector.reads_until("53100").await;
    assert_eq!(codes(&reads), ["53100"]);
    assert!(left_out(&reads).iter().any(|left_out| left_out.lost), "{:?}", left_out(&reads));
}

#[tokio::test]
#[ignore = "needs a disposable PostgreSQL server from 15 on with its logging collector"]
async fn a_folder_outside_of_the_data_directory_can_be_read_as_the_guide_says() {
    let admin = server_of_the_guide().await;
    // The server creates a folder that isn't there.
    const RELATIVE: &str = "../../../../../../tmp/culprit-relative";
    set(&admin, "log_directory", Some("'/tmp/culprit-log'")).await;
    current_file(&admin, "jsonlog", |file| file.starts_with("/tmp/culprit-log/")).await;
    let collector = Collector::new();
    fails_with(&admin, "53200").await;
    collector.reads_until("53200").await;

    set(&admin, "log_directory", Some(&format!("'{RELATIVE}'"))).await;
    let file = current_file(&admin, "jsonlog", |file| file.starts_with(RELATIVE)).await;
    fails_with(&admin, "53100").await;
    let error = collector.read().await.err().expect("the server refuses a path that leads out of its data directory");
    assert_eq!(error.code, ErrorCode::PermissionDenied, "{error:?}");
    let name = file.rsplit('/').next().unwrap();
    let said = refused(&reader().await, &format!("SELECT culprit.read_log('{name}', 0, 10)")).await;
    // The releases name that directory differently.
    assert!(said.starts_with("42501 path must be in or below the "), "{said}");
    run(&admin, "GRANT pg_read_server_files TO culprit_log_owner").await;
    collector.reads_until("53100").await;
    set(&admin, "log_directory", None).await;
}

#[tokio::test]
#[ignore = "needs a disposable PostgreSQL server from 15 on with its logging collector"]
async fn a_log_that_grows_faster_than_a_read_goes_on_at_its_newest_entries() {
    let admin = server_of_the_guide().await;
    grows_faster_than_a_read(&admin, "jsonlog").await;
    // Here the newest entries can begin within a value.
    set(&admin, "log_destination", Some("csvlog")).await;
    grows_faster_than_a_read(&admin, "csvlog").await;
}

async fn grows_faster_than_a_read(admin: &Client, format: &str) {
    let file = rotate(admin, format).await.replace("log/", "");
    let collector = Collector::new();
    // As if somebody had just switched this log on. Only an entry of the server itself can come in between.
    let (_, ending) = file.rsplit_once('.').unwrap();
    shell(admin, &format!("for file in log/*.{ending}; do : > $file; done")).await;
    if let Err(error) = collector.read().await {
        assert!(has_no_entry(&error), "{error:?}");
    }
    fails_with(admin, "53200").await;
    collector.reads_until("53200").await;
    // More than 16 MiB, which is more than a read makes up for. Each message has lines that look like a failure in the log.
    fails_with(admin, "53100").await;
    let now =
        text(admin, "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')").await.unwrap();
    let line = format!(
        "{now}.000 UTC,{CUSTOMER},{CUSTOMER},1,{CUSTOMER},6915c000.21b,1,{CUSTOMER},{now} UTC,4/42,0,ERROR,53000,{CUSTOMER},\
         ,,,,,{CUSTOMER},,,{CUSTOMER},client backend,,0"
    );
    let many = format!(
        "DO $do$ BEGIN FOR n IN 1..18000 LOOP RAISE LOG '%', repeat('{line}' || chr(10), 5); END LOOP; END $do$"
    );
    run(admin, &many).await;
    fails_with(admin, "53400").await;
    let size = format!("SELECT (size > 20000000)::text FROM pg_ls_logdir() WHERE name = '{file}'");
    let began = tokio::time::Instant::now();
    while text(admin, &size).await.as_deref() != Some("true") {
        assert!(began.elapsed() < WAIT, "the server hasn't written all of it");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let reads = collector.reads_until("53400").await;
    assert_eq!(
        codes(&reads),
        ["53400"],
        "the first one was before the newest entries, and the others are only a value"
    );
    let skipped: Vec<_> = left_out(&reads).into_iter().filter_map(|left_out| left_out.skipped.clone()).collect();
    let [skipped] = skipped.as_slice() else { panic!("one gap, and not {skipped:?}") };
    assert!(skipped.from.is_some() && skipped.until.is_some(), "{skipped:?}");
    assert!(reads.iter().all(|read| read.log.rows.len() <= MAX_NATIVE_FAILURE_OBSERVATIONS));
}
