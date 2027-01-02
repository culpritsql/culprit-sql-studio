//! Plays a capture against the servers that its read recorded, and changes the server while it is going.
use super::recorded::{Asked, HOST, Lacks, PORT, Recorded};
use crate::{
    capture_recipes::CaptureLimit,
    row::{NativeRow, Val, replace},
    session::{FrozenDeclaration, FrozenRequest, Opening, ReadResult, SqlServerSession, scripted::StandingClock},
    sql_parameter::SqlParameter,
};
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, SourceShutdown, recipes::ReadUse};
use std::{ops::Range, time::Instant};

/// What the server says in these statements, instead of what it recorded.
#[derive(Clone)]
pub struct Says(pub Range<usize>, pub &'static str, pub Val);

/// The statements of one capture. The server and the connection can change while they go.
pub struct Session<'a> {
    pub server: &'a Recorded,
    /// A right that the login doesn't have.
    pub lacks: Option<&'a Lacks>,
    pub asked: Asked,
    /// `None` if nobody knows which connection it is.
    pub generation: Option<u64>,
    /// After so many statements the connection is lost, and the next one gets another.
    pub lost_after: usize,
    pub says: Vec<Says>,
    /// What the read adds to the load of the server.
    pub uses: ReadUse,
    /// The statements that find nothing on this server.
    pub without_rows: &'static [&'static str],
    /// Whether a row had one of these columns.
    pub said: bool,
    pub clock: StandingClock,
}

impl<'a> Session<'a> {
    pub fn new(server: &'a Recorded) -> Self {
        Self {
            server,
            lacks: None,
            asked: Asked::default(),
            generation: Some(1),
            lost_after: usize::MAX,
            says: vec![],
            uses: ReadUse::EVERYTHING,
            without_rows: &[],
            said: false,
            clock: StandingClock::default(),
        }
    }

    pub fn saying(server: &'a Recorded, says: impl IntoIterator<Item = Says>) -> Self {
        Self { says: says.into_iter().collect(), ..Self::new(server) }
    }

    pub fn sent(&self) -> usize {
        self.asked.sent.len()
    }
}

#[async_trait::async_trait]
impl SqlServerSession for Session<'_> {
    fn declared_use(&self) -> ReadUse {
        self.uses
    }

    fn engine(&self) -> culprit_model::Engine {
        super::engine()
    }

    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<Vec<NativeRow>> {
        Ok(self.query_results(sql, parameters, &[limit]).await?.remove(0))
    }

    async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        limits: &[usize],
    ) -> ReadResult<Vec<Vec<NativeRow>>> {
        let statement = self.sent();
        if statement == self.lost_after {
            self.generation = self.generation.map(|lost| lost + 1);
        }
        let mut results = self.server.answer(&mut self.asked, self.lacks, sql, &parameters, limits)?;
        if self.without_rows.contains(&sql) {
            results.iter_mut().for_each(Vec::clear);
        }
        for Says(_, column, value) in self.says.iter().filter(|says| says.0.contains(&statement)) {
            for row in results.iter_mut().flatten() {
                self.said |= row.get(column).is_some();
                *row = replace(row, &[(column, value.clone())]);
            }
        }
        Ok(results)
    }

    fn queries(&self) -> u32 {
        self.sent() as u32
    }

    fn now(&self) -> Instant {
        self.clock.now()
    }

    fn connection_generation(&self) -> Option<u64> {
        self.generation.filter(|_| self.sent() != self.lost_after)
    }

    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

/// A capture that its server answered.
pub struct Taken<Frame> {
    pub frame: Frame,
    /// How many statements it took, before the server had to prove itself again.
    pub statements: usize,
    pub confirmed: Result<bool>,
}

/// How the host opens this read on this server.
pub fn opening_of(limit: CaptureLimit, server: &Recorded) -> Opening {
    let (CaptureLimit::Source(bound) | CaptureLimit::Inclusive(bound) | CaptureLimit::List(bound)) = limit;
    Opening {
        subject: server.subject.clone(),
        budget: bound(&CollectionBudget::default()),
        host: HOST.into(),
        port: PORT,
        approval: None,
        kept_failures: Default::default(),
    }
}

pub async fn take<Request: FrozenRequest>(
    request: Request,
    opening: Opening,
    io: &mut Session<'_>,
) -> Result<Taken<<Request::Capture as FrozenDeclaration>::Frame>> {
    let mut capture = request.capture(opening)?;
    let frame = capture.observe(io).await?;
    let statements = io.sent();
    Ok(Taken { frame, statements, confirmed: capture.verify(io).await })
}

/// Whether somebody may publish the rows.
pub fn counts<Frame>(taken: &Result<Taken<Frame>>) -> bool {
    matches!(taken, Ok(Taken { confirmed: Ok(true), .. }))
}
