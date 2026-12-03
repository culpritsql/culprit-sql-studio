//! Visit the typed wire representation without encoding its contents.
use std::fmt;

use serde::{Serialize, Serializer, ser};

use super::{EngineRefusal, Roster};
use crate::EngineId;

/// A roster refusal or a value that could not be walked by Serde.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueAdmissionError {
    Refused(EngineRefusal),
    InvalidValue,
}

impl fmt::Display for ValueAdmissionError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => write!(out, "{refusal:?}"),
            Self::InvalidValue => out.write_str("could not serialize the value for engine admission"),
        }
    }
}

impl std::error::Error for ValueAdmissionError {}

impl From<ValueAdmissionError> for crate::Error {
    fn from(error: ValueAdmissionError) -> Self {
        match error {
            ValueAdmissionError::Refused(refusal) => refusal.into(),
            ValueAdmissionError::InvalidValue => Self::invalid(crate::t!("collection.invalid_source")),
        }
    }
}

pub(super) fn admit<T: Serialize + ?Sized>(roster: &Roster, value: &T) -> Result<(), ValueAdmissionError> {
    let mut first_refusal = None;
    let result = walk(value, |tag| {
        if first_refusal.is_some() {
            return Err(Stopped);
        }
        if roster.engines().any(|entry| engine_tag(entry.id()) == Some(tag)) {
            return Ok(());
        }
        first_refusal = Some(EngineRefusal::unknown(tag));
        Err(Stopped)
    });
    // Keep the first refusal even if a custom Serialize implementation catches the serializer error.
    match first_refusal {
        Some(refusal) => Err(ValueAdmissionError::Refused(refusal)),
        None => result.map_err(|_| ValueAdmissionError::InvalidValue),
    }
}

/// Read the static wire tag using the same recognition as the walk, without allocating a name.
fn engine_tag(id: EngineId) -> Option<&'static str> {
    let mut observed = None;
    walk(&id, |tag| {
        observed = Some(tag);
        Ok(())
    })
    .ok()?;
    observed
}

#[derive(Debug)]
struct Stopped;

impl fmt::Display for Stopped {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("engine admission walk stopped")
    }
}

impl std::error::Error for Stopped {}

impl ser::Error for Stopped {
    fn custom<T: fmt::Display>(_: T) -> Self {
        // A serializer's own error text can contain data from the value.
        Self
    }
}

type WalkResult<T = ()> = Result<T, Stopped>;

struct EngineWalk<F>(F);

fn walk<T, F>(value: &T, visit: F) -> WalkResult
where
    T: Serialize + ?Sized,
    F: FnMut(&'static str) -> WalkResult,
{
    value.serialize(&mut EngineWalk(visit))
}

macro_rules! ignore_scalars {
    ($($method:ident($input:ty)),+ $(,)?) => {
        $(fn $method(self, _: $input) -> WalkResult { Ok(()) })+
    };
}

impl<F: FnMut(&'static str) -> WalkResult> Serializer for &mut EngineWalk<F> {
    type Ok = ();
    type Error = Stopped;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    ignore_scalars! {
        serialize_bool(bool), serialize_i8(i8), serialize_i16(i16), serialize_i32(i32), serialize_i64(i64),
        serialize_i128(i128), serialize_u8(u8), serialize_u16(u16), serialize_u32(u32), serialize_u64(u64),
        serialize_u128(u128), serialize_f32(f32), serialize_f64(f64), serialize_char(char), serialize_str(&str),
        serialize_bytes(&[u8]),
    }

    fn collect_str<T: fmt::Display + ?Sized>(self, _: &T) -> WalkResult {
        Ok(())
    }

    fn serialize_none(self) -> WalkResult {
        Ok(())
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> WalkResult {
        value.serialize(self)
    }

    fn serialize_unit(self) -> WalkResult {
        Ok(())
    }

    fn serialize_unit_struct(self, _: &'static str) -> WalkResult {
        Ok(())
    }

    fn serialize_unit_variant(self, name: &'static str, _: u32, variant: &'static str) -> WalkResult {
        // This is the one recognition point for the saved engine id's Serde representation.
        if name == "Engine" {
            (self.0)(variant)?;
        }
        Ok(())
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, value: &T) -> WalkResult {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        value: &T,
    ) -> WalkResult {
        value.serialize(self)
    }

    fn serialize_seq(self, _: Option<usize>) -> WalkResult<Self> {
        Ok(self)
    }

    fn serialize_tuple(self, _: usize) -> WalkResult<Self> {
        Ok(self)
    }

    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> WalkResult<Self> {
        Ok(self)
    }

    fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> WalkResult<Self> {
        Ok(self)
    }

    fn serialize_map(self, _: Option<usize>) -> WalkResult<Self> {
        Ok(self)
    }

    fn serialize_struct(self, _: &'static str, _: usize) -> WalkResult<Self> {
        Ok(self)
    }

    fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> WalkResult<Self> {
        Ok(self)
    }
}

macro_rules! walk_compound {
    ($trait:ident { $($method:ident($($key:tt)?)),+ $(,)? }) => {
        impl<F: FnMut(&'static str) -> WalkResult> ser::$trait for &mut EngineWalk<F> {
            type Ok = ();
            type Error = Stopped;

            $(fn $method<T: Serialize + ?Sized>(&mut self, $($key: &'static str,)? value: &T) -> WalkResult {
                value.serialize(&mut **self)
            })+

            fn end(self) -> WalkResult { Ok(()) }
        }
    };
}

walk_compound!(SerializeSeq { serialize_element() });
walk_compound!(SerializeTuple { serialize_element() });
walk_compound!(SerializeTupleStruct { serialize_field() });
walk_compound!(SerializeTupleVariant { serialize_field() });
walk_compound!(SerializeMap { serialize_key(), serialize_value() });
walk_compound!(SerializeStruct { serialize_field(_) });
walk_compound!(SerializeStructVariant { serialize_field(_) });

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{Engine, engines::builtin_roster};

    fn sqlite_only() -> Roster {
        Roster::new([Engine::Sqlite]).unwrap()
    }

    fn refused(roster: &Roster, engine: Engine) -> ValueAdmissionError {
        ValueAdmissionError::Refused(roster.resolve(&engine).unwrap_err())
    }

    #[test]
    fn every_engine_emits_the_recognized_wire_event() {
        let empty = Roster::new([]).unwrap();
        for id in Engine::ALL {
            let mut observed = Vec::new();
            walk(&id, |tag| {
                observed.push(tag);
                Ok(())
            })
            .unwrap();
            assert_eq!(observed, [crate::wire_name(&id)], "unrecognized Serde shape for {id:?}");
            assert_eq!(empty.admit_value(&id), Err(refused(&empty, id)));
        }
    }

    #[test]
    fn text_and_unrelated_enum_variants_are_not_engine_ids() {
        #[derive(Serialize)]
        #[serde(rename_all = "lowercase")]
        enum Label {
            Mysql,
        }
        #[derive(Serialize)]
        struct Reply {
            engine: String,
            label: Label,
        }
        let roster = sqlite_only();
        assert_eq!(roster.admit_value("mysql"), Ok(()));
        assert_eq!(roster.admit_value(&Reply { engine: "mysql".into(), label: Label::Mysql }), Ok(()));
    }

    #[test]
    fn compound_values_walk_in_serialization_order_including_map_keys() {
        #[derive(Serialize)]
        struct Newtype(Engine);
        #[derive(Serialize)]
        struct TupleStruct(Engine, Engine);
        #[derive(Serialize)]
        enum Child {
            Newtype(Engine),
            Tuple(Engine, Engine),
            Struct { engine: Engine },
        }
        #[derive(Serialize)]
        struct Flat {
            owner: Option<Engine>,
            #[serde(skip_serializing_if = "Option::is_none")]
            absent: Option<Engine>,
            #[serde(skip)]
            _internal: Engine,
        }
        #[derive(Serialize)]
        struct Reply {
            #[serde(flatten)]
            flat: Flat,
            owners: BTreeMap<Engine, Vec<Child>>,
        }
        use Engine::{Clickhouse, Mssql, Mysql, Postgres, Sqlite, Yugabyte};
        let reply = Reply {
            flat: Flat { owner: Some(Sqlite), absent: None, _internal: Mysql },
            owners: BTreeMap::from([(
                Yugabyte,
                vec![Child::Newtype(Mssql), Child::Tuple(Mysql, Clickhouse), Child::Struct { engine: Postgres }],
            )]),
        };
        let input = (Newtype(Mssql), TupleStruct(Sqlite, Postgres), reply);
        let mut observed = Vec::new();
        walk(&input, |tag| {
            observed.push(tag);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            observed,
            ["mssql", "sqlite", "postgres", "sqlite", "yugabyte", "mssql", "mysql", "clickhouse", "postgres"]
        );
        let roster = sqlite_only();
        assert_eq!(roster.admit_value(&input), Err(refused(&roster, Mssql)));
        assert_eq!(roster.admit_value(&BTreeMap::from([(Mysql, Postgres)])), Err(refused(&roster, Mysql)));
        assert_eq!(roster.admit_value(&Flat { owner: None, absent: None, _internal: Mysql }), Ok(()));
    }

    #[test]
    fn serializer_failure_is_distinct_and_its_text_is_discarded() {
        struct Broken;
        impl Serialize for Broken {
            fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(ser::Error::custom("private source text"))
            }
        }

        let roster = sqlite_only();
        let error = roster.admit_value(&(Some(Engine::Sqlite), Broken)).unwrap_err();
        assert_eq!(error, ValueAdmissionError::InvalidValue);
        assert!(!error.to_string().contains("private source text"));
        let ordinary = crate::Error::from(error);
        assert_eq!(ordinary.code, crate::ErrorCode::InvalidInput);
        assert_eq!(ordinary.message, crate::t!("collection.invalid_source"));
        assert!(ordinary.hint.is_none());
    }

    #[test]
    fn a_custom_serializer_cannot_swallow_the_first_refusal() {
        struct RecoveringSerializer;
        impl Serialize for RecoveringSerializer {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                use ser::SerializeTuple;
                let mut tuple = serializer.serialize_tuple(2)?;
                let _ = tuple.serialize_element(&Engine::Mysql);
                let _ = tuple.serialize_element(&Engine::Mssql);
                tuple.end()
            }
        }

        let roster = sqlite_only();
        assert_eq!(roster.admit_value(&RecoveringSerializer), Err(refused(&roster, Engine::Mysql)));
    }

    #[cfg(feature = "telemetry")]
    mod fixtures {
        use super::*;
        use crate::{
            BaselinePurpose, BaselineReference, PlanHistory, PlanHistoryKind, Report, ResolvedSnapshot, ScanReference,
            Snapshot,
        };
        use serde::de::DeserializeOwned;

        macro_rules! fixture {
            ($file:literal) => {
                include_str!(concat!("../../../../../fixtures/", $file, ".json"))
            };
        }

        fn measure<T: DeserializeOwned + Serialize>(roster: &Roster, name: &str, input: &str) {
            let value: T = serde_json::from_str(input).unwrap();
            assert_eq!(roster.admit_value(&value), Ok(()), "{name}");
            let mut ids = 0;
            walk(&value, |_| {
                ids += 1;
                Ok(())
            })
            .unwrap();
            assert!(ids > 0, "{name} contains no recognized engine ids");
            println!("{name}: {ids}");
        }

        #[test]
        fn every_demo_snapshot_and_report_passes_the_full_roster() {
            let roster = builtin_roster();
            macro_rules! demos {
                ($type:ty, $($file:literal),+ $(,)?) => {
                    $(measure::<$type>(&roster, concat!($file, ".json"), fixture!($file));)+
                };
            }
            demos!(
                Snapshot,
                "clickhouse-demo",
                "mssql-demo",
                "mysql-demo",
                "postgres-demo",
                "sqlite-demo",
                "yugabyte-demo"
            );
            demos!(
                Report,
                "mariadb-demo.report",
                "mssql-demo-staging.report",
                "mssql-demo.report",
                "mysql-demo.report",
                "pg-demo.report",
                "sqlite-demo.report",
                "timescale-demo.report",
                "yugabyte-demo.report"
            );
        }

        #[test]
        fn demo_snapshot_refusal_matches_the_existing_constructor() {
            let roster = sqlite_only();
            let snapshot: Snapshot = serde_json::from_str(fixture!("mssql-demo")).unwrap();
            let expected = ResolvedSnapshot::resolve(&snapshot, &roster).err().unwrap();
            let actual = roster.admit_value(&snapshot).unwrap_err();
            assert_eq!(actual, ValueAdmissionError::Refused(expected.clone()));
            let existing =
                crate::Error::invalid(crate::message!("engine.connection.unknown_engine")).with_hint("mssql");
            let rendered = |error| serde_json::to_value(error).unwrap();
            assert_eq!(rendered(crate::Error::from(expected)), rendered(existing.clone()));
            assert_eq!(rendered(crate::Error::from(actual)), rendered(existing));
        }

        #[test]
        fn sqlite_values_refuse_each_independent_mysql_child() {
            let roster = sqlite_only();
            let expected = Err(refused(&roster, Engine::Mysql));
            let sqlite: Snapshot = serde_json::from_str(fixture!("sqlite-demo")).unwrap();
            let mysql: Snapshot = serde_json::from_str(fixture!("mysql-demo")).unwrap();
            let mysql_plan = mysql.workload.as_ref().unwrap().queries[0].plan.as_ref().unwrap();
            let mysql_baseline = BaselineReference {
                purpose: BaselinePurpose::WorkloadTrend,
                scan: ScanReference::of(&mysql),
                measurement: None,
            };
            assert_eq!(roster.admit_value(&sqlite), Ok(()));

            let mut current = sqlite.clone();
            current.workload.as_mut().unwrap().queries[0].plan = Some(mysql_plan.clone());
            assert_eq!(roster.admit_value(&current), expected, "current plan");

            let mut retained = sqlite.clone();
            retained.workload.as_mut().unwrap().queries[0].plan_history = Some(PlanHistory {
                source: Default::default(),
                kind: PlanHistoryKind::Cache,
                note: Default::default(),
                captured_plan_id: None,
                captured_plan: Some(mysql_plan.clone()),
            });
            assert_eq!(roster.admit_value(&retained), expected, "retained plan");

            let mut identified = sqlite.clone();
            identified.identity = Some(mysql.database_identity());
            assert_eq!(roster.admit_value(&identified), expected, "snapshot identity");

            let mut historical = sqlite;
            historical.workload.as_mut().unwrap().history_inputs.push(mysql_baseline.clone());
            assert_eq!(roster.admit_value(&historical), expected, "workload history scan database");

            let mut report: Report = serde_json::from_str(fixture!("sqlite-demo.report")).unwrap();
            assert_eq!(roster.admit_value(&report), Ok(()));
            report.provenance.as_mut().unwrap().baselines.push(mysql_baseline);
            assert_eq!(roster.admit_value(&report), expected, "report provenance baseline");
        }
    }
}
