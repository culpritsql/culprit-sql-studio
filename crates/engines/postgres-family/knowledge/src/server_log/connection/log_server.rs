//! A server with the files of its log, as far as the statements of a read can see it. The tests of each engine ask it.
use super::*;
use crate::scripted::Answers;

/// Each file with its name, in the order in which the server began them.
pub type Files = Vec<(String, Vec<u8>)>;
/// A row with the names of its columns.
pub type Fields = Vec<(&'static str, Option<String>)>;

#[derive(Clone, Debug)]
pub struct LogServer {
    pub destinations: &'static str,
    pub writes_files: bool,
    pub lists: bool,
    pub has_function: bool,
    pub reads_log: bool,
    pub reads_files: bool,
    /// The list of the server begins with the newest one.
    pub files: Files,
}

impl LogServer {
    /// Its login has every right that the guide names.
    pub fn with(files: &[(&str, &str)]) -> Self {
        let files = files.iter().map(|(name, text)| ((*name).to_owned(), text.as_bytes().to_vec())).collect();
        Self {
            destinations: "stderr, jsonlog",
            writes_files: true,
            lists: true,
            has_function: true,
            reads_log: true,
            reads_files: false,
            files,
        }
    }

    pub fn append(&mut self, name: &str, text: &str) {
        match self.files.iter_mut().find(|(known, _)| known == name) {
            Some((_, bytes)) => bytes.extend(text.as_bytes()),
            None => self.files.push((name.to_owned(), text.as_bytes().to_vec())),
        }
    }

    /// The function gives what the file has from there on, and nothing behind its end.
    fn part(&self, name: &str, from: u64, count: u64) -> Result<&[u8]> {
        assert!(count <= PART, "the function refuses more");
        let file = self.files.iter().find(|(known, _)| known == name);
        let (_, bytes) = file.ok_or_else(|| Error::new(culprit_model::ErrorCode::QueryFailed, "no such log file"))?;
        let from = (from as usize).min(bytes.len());
        Ok(&bytes[from..(from + count as usize).min(bytes.len())])
    }

    /// `None` if the statement isn't about the log.
    pub fn answer(&self, sql: &str) -> Result<Option<Vec<Fields>>> {
        // A driver puts a tag behind the statement.
        if sql.contains(ACCESS_SQL) {
            let flag = |is: bool| Some(if is { "t" } else { "f" }.to_owned());
            return Ok(Some(vec![vec![
                ("destinations", Some(self.destinations.to_owned())),
                ("writes_files", Some(if self.writes_files { "on" } else { "off" }.to_owned())),
                ("lists", flag(self.lists)),
                ("has_function", flag(self.has_function)),
                ("reads_log", flag(self.reads_log)),
                ("reads_files", flag(self.reads_files)),
            ]]));
        }
        if sql.contains(" FROM pg_catalog.pg_ls_logdir() WHERE pg_catalog.right(") {
            let ending = if sql.contains("'.json'") { ".json" } else { ".csv" };
            let of_log = self.files.iter().rev().filter(|(name, _)| name.ends_with(ending)).collect::<Vec<_>>();
            let of_file = |(name, bytes): &&(String, Vec<u8>)| {
                let beginning = lines_of(&bytes[..bytes.len().min(BEGINNING as usize)]);
                let (size, files) = (bytes.len().to_string(), of_log.len().to_string());
                vec![
                    ("name", Some(name.clone())),
                    ("size", Some(size)),
                    ("files", Some(files)),
                    ("beginning", Some(beginning)),
                ]
            };
            return Ok(Some(of_log.iter().take(FILES).map(of_file).collect()));
        }
        if let Some((_, name)) = sql.split_once("SELECT size FROM pg_catalog.pg_ls_logdir() WHERE name = '") {
            let name = name.rsplit_once('\'').unwrap().0.replace("''", "'");
            let file = self.files.iter().filter(|(known, _)| *known == name);
            return Ok(Some(file.map(|(_, bytes)| vec![("size", Some(bytes.len().to_string()))]).collect()));
        }
        const NATIVE: &str = "pg_catalog.pg_read_binary_file(pg_catalog.current_setting('log_directory') || '/' || '";
        let (function, may_execute) =
            if sql.contains(NATIVE) { (NATIVE, self.reads_files) } else { ("culprit.read_log('", self.reads_log) };
        let calls = sql.split(function).skip(1).map(|call| {
            assert!(may_execute, "the login can't execute this: {sql}");
            let (name, rest) = call.split_once("', ").or_else(|| call.split_once("'::pg_catalog.text, ")).unwrap();
            let mut numbers = rest.split(", ").map(|number| {
                let end = number.find(|digit: char| !digit.is_ascii_digit()).unwrap_or(number.len());
                number[..end].parse().unwrap()
            });
            let (from, count) = (numbers.next().unwrap(), numbers.next().unwrap());
            self.part(&name.replace("''", "'"), from, count)
        });
        let parts = calls.collect::<Result<Vec<_>>>()?;
        Ok(match parts.as_slice() {
            [] => None,
            [part] if !sql.contains("sha256") => Some(vec![vec![("part", Some(lines_of(part)))]]),
            parts => {
                const NAMES: [&str; 6] = ["part_0", "part_1", "part_2", "part_3", "part_4", "part_5"];
                assert!(parts.len() <= NAMES.len(), "{} parts at once", parts.len());
                Some(vec![NAMES.into_iter().zip(parts.iter().map(|part| Some(digest(part)))).collect()])
            }
        })
    }

    pub fn rows(&self, sql: &str) -> Result<Option<Vec<Row>>> {
        let row = |fields: Fields| Row::from_fields(fields.into_iter().map(|(name, value)| (name.to_owned(), value)));
        Ok(self.answer(sql)?.map(|rows| rows.into_iter().map(row).collect()))
    }
}

/// `encode` breaks its lines.
fn lines_of(bytes: &[u8]) -> String {
    let text = STANDARD.encode(bytes);
    text.as_bytes().chunks(76).map(|line| std::str::from_utf8(line).unwrap()).collect::<Vec<_>>().join("\n")
}

/// What a read asks that begins with a server whose only file has this text.
pub fn recorded(log: &str, format: StructuredFormat) -> Answers {
    let (destinations, name) = match format {
        StructuredFormat::Json => ("jsonlog", "postgresql.json"),
        StructuredFormat::Csv13 | StructuredFormat::Csv => ("csvlog", "postgresql.csv"),
    };
    let server = LogServer { destinations, ..LogServer::with(&[(name, log)]) };
    let (access, count) = (Access { format, function: Function::Ours }, log.len() as u64);
    let rows = |sql: &str| server.rows(sql).unwrap().unwrap();
    Answers::default()
        .to([ACCESS_SQL], rows(ACCESS_SQL))
        .to([access.files_sql()], rows(&access.files_sql()))
        .to(["pg_catalog.sha256(culprit.read_log("], rows(&access.checksum_sql(name, 0, count)))
        .to(["pg_catalog.encode(culprit.read_log(", "AS part"], rows(&access.part_sql(name, 0, count)))
        .to([access.size_sql(name)], rows(&access.size_sql(name)))
}
