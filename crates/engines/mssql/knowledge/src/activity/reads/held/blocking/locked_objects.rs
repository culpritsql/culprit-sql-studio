//! What SQL Server calls the tables, indexes and procedures whose locks a chain waited for.
//!
//! A lock has only numbers. One small read of the catalog gives their names, and only in the database that the session
//! reads. The numbers of another database need a function that waits while somebody changes the object.
use super::super::{ActivityReader, SqlServerSession};
use crate::changing_modules::{alone, name_in_this_database};
use crate::row::{NativeRow, integer, invalid_data, optional_text, text};
use crate::session::{ReadError, stops_remaining_reads};
use crate::sql_parameter::SqlParameter;
use culprit_model::{
    Result, derived_diagnosis::DerivedObjectKind, time::canonical_time, wait_resources::ObservedWaitResource,
};
use culprit_protocol::{
    CollectionStop,
    activity::{ChainAnswer, ChainMember, LockedObject},
};
use std::collections::BTreeSet;

/// The numbers in the name of a lock that say which object it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Numbers {
    database: i32,
    entity: Entity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Entity {
    Object(i32),
    /// The rows of one partition of a table or an index.
    Rows(i64),
}

impl Numbers {
    /// `None` for a lock whose name doesn't say it, such as one on a page.
    fn of(resource: &str) -> Option<Self> {
        // With optimized locking a request waits for a transaction, and the row follows behind it.
        let rest = resource.strip_prefix("XACT: ").and_then(|rest| rest.split_once(' '));
        let (kind, rest) = rest.map_or(resource, |(_, row)| row).split_once(": ")?;
        let mut numbers = rest.split([':', ' ']);
        let database = numbers.next()?.parse().ok()?;
        let entity = numbers.next()?;
        let entity = match kind {
            "OBJECT" => Entity::Object(entity.parse().ok()?),
            "KEY" | "HOBT" => Entity::Rows(entity.parse().ok()?),
            _ => return None,
        };
        Some(Self { database, entity })
    }

    fn selector(self, ordinal: usize) -> String {
        let entity = match self.entity {
            Entity::Object(id) => format!("object=\"{id}\""),
            Entity::Rows(id) => format!("rows=\"{id}\""),
        };
        format!("<lock ordinal=\"{ordinal}\" database=\"{}\" {entity}/>", self.database)
    }
}

/// A lock that a session of the chain waited for when the poll saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WantedName {
    asked: ChainMember,
    resource: ObservedWaitResource,
    numbers: Numbers,
}

impl WantedName {
    pub fn of(asked: &ChainMember) -> Option<Self> {
        let wait = asked.lock_wait().filter(|_| asked.key.request.is_some())?;
        let named = |resource: &ObservedWaitResource| Some((resource.clone(), Numbers::of(&resource.native.id)?));
        let (resource, numbers) = wait.resources.iter().find_map(named)?;
        Some(Self { asked: asked.clone(), resource, numbers })
    }
}

// The names are of the moment when this runs. Nothing here waits for a lock: a session that changes the table can have
// one on the rows of the catalog, and then the names stay unknown.
fn query() -> String {
    let names = alone(
        concat!(
            "INSERT @name SELECT l.ordinal,",
            name_in_this_database!("o.object_id"),
            ",i.name,RTRIM(o.type) FROM @lock l LEFT JOIN sys.partitions p ON p.hobt_id=l.hobt_id",
            " JOIN sys.objects o ON o.object_id=ISNULL(l.object_id,p.object_id)",
            " LEFT JOIN sys.indexes i ON i.object_id=p.object_id AND i.index_id=p.index_id",
            " WHERE l.database_id=DB_ID() OPTION(MAXDOP 1,LOOP JOIN)"
        ),
        "DELETE @name",
    );
    format!(
        r#"DECLARE /* culprit */ @wanted xml=CONVERT(xml,@P1);
DECLARE @lock table(ordinal int PRIMARY KEY,database_id int,object_id int,hobt_id bigint);
INSERT @lock SELECT n.value('@ordinal[1]','int'),n.value('@database[1]','int'),n.value('@object[1]','int'),
 n.value('@rows[1]','bigint') FROM @wanted.nodes('/locks/lock') w(n);
DECLARE @name table(ordinal int PRIMARY KEY,name nvarchar(257),index_name nvarchar(128),type varchar(2));
{names}SELECT /* culprit */ ordinal,name,index_name,type,CONVERT(varchar(40),SYSUTCDATETIME(),126)+'Z' AS read_at FROM @name
 WHERE name IS NOT NULL"#
    )
}

fn kind(native: &str) -> DerivedObjectKind {
    match native {
        "U" => DerivedObjectKind::Table,
        "V" => DerivedObjectKind::View,
        "P" | "PC" | "X" | "RF" => DerivedObjectKind::Procedure,
        "FN" | "IF" | "TF" | "FS" | "FT" | "AF" => DerivedObjectKind::Function,
        "TR" | "TA" => DerivedObjectKind::Trigger,
        _ => DerivedObjectKind::Other,
    }
}

fn ordinal(row: &NativeRow) -> Result<usize> {
    usize::try_from(integer(row, "ordinal")?).map_err(|_| invalid_data())
}

fn named(row: &NativeRow, resource: &ObservedWaitResource) -> Result<LockedObject> {
    Ok(LockedObject {
        resource: resource.clone(),
        name: text(row, "name")?,
        index: optional_text(row, "index_name")?,
        kind: optional_text(row, "type")?.as_deref().map(kind),
        seen_at: canonical_time(&text(row, "read_at")?)?,
    })
}

impl<R: SqlServerSession> ActivityReader<R> {
    /// One query for all of them, each object once, and none if nobody waited for a lock with a name. After a stop the
    /// connection is gone, so nothing more can be asked. A name that is missing costs nothing else.
    pub(super) async fn name_locked_objects(
        &mut self,
        wanted: &[WantedName],
        stopped: bool,
        answers: &mut Vec<ChainAnswer>,
    ) -> Result<()> {
        let asked = wanted.iter().map(|lock| lock.numbers).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
        if asked.is_empty() || stopped {
            return Ok(());
        }
        let selectors = asked.iter().enumerate().map(|(at, lock)| lock.selector(at)).collect::<String>();
        let parameters = vec![SqlParameter::Text(format!("<locks>{selectors}</locks>"))];
        let rows = match self.io.query(&query(), parameters, asked.len()).await.map_err(ReadError::into_error) {
            Ok(rows) => rows,
            // SQL Server confirmed that it stopped, so what was read before still holds.
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::TimedOut => return Ok(()),
            Err(error) if stops_remaining_reads(&error) => return Err(error),
            Err(_) => return Ok(()),
        };
        for row in &rows {
            let Some(numbers) = ordinal(row).ok().and_then(|ordinal| asked.get(ordinal)) else { continue };
            for lock in wanted.iter().filter(|lock| lock.numbers == *numbers) {
                if let Ok(object) = named(row, &lock.resource) {
                    super::answer_for(answers, &lock.asked).waited_for = Some(object);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
