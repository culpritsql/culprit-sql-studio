//! An immutable, explicitly owned set of admitted portable profiles.
use std::{
    cmp::Ordering,
    fmt,
    hash::{Hash, Hasher},
};

use super::{CheckSupport, Profile};
use crate::{Engine, EngineId, dialect::GrammarProfile};

mod value_admission;
pub use value_admission::ValueAdmissionError;
pub(super) use value_admission::{admit_claims, collect_claims};

pub type ResolveResult<T> = Result<T, EngineRefusal>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineRefusal {
    UnknownEngine { tag: Box<str> },
    DriverNotInstalled { id: EngineId },
    ParserNotInstalled { id: EngineId },
    InvalidSource,
    DepthLimit,
}

impl EngineRefusal {
    pub(super) fn unknown(tag: &str) -> Self {
        const MAX_TAG_CHARS: usize = 64;
        let tag = tag
            .chars()
            .take(MAX_TAG_CHARS)
            .filter(|&ch| {
                !ch.is_control()
                    && !matches!(
                        ch, '\\' | '\u{061c}' | '\u{200e}' | '\u{200f}'
                            | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    )
            })
            .collect();
        Self::UnknownEngine { tag }
    }
}

impl From<EngineRefusal> for crate::Error {
    fn from(refusal: EngineRefusal) -> Self {
        match refusal {
            EngineRefusal::UnknownEngine { tag } => {
                Self::invalid(crate::message!("engine.connection.unknown_engine")).with_hint(tag.into_string())
            }
            EngineRefusal::DriverNotInstalled { id } | EngineRefusal::ParserNotInstalled { id } => {
                Self::new(crate::ErrorCode::Unsupported, crate::message!("engine.plans.unrecognized.json"))
                    .with_hint(crate::wire_name(&id))
            }
            EngineRefusal::InvalidSource | EngineRefusal::DepthLimit => super::inputs::invalid_source(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterBuildError {
    DuplicateId(EngineId),
    DeclarationOrder { previous: EngineId, next: EngineId },
}

/// An admitted engine. The saved id can cross the wire; the handle is issued by a roster.
#[derive(Clone, Copy)]
pub struct ResolvedEngine {
    id: EngineId,
    profile: &'static Profile,
}

impl ResolvedEngine {
    pub fn id(self) -> EngineId {
        self.id
    }

    pub fn spec(self) -> &'static Profile {
        #[cfg(any(test, feature = "test-support"))]
        super::lookup_observer::profile();
        self.profile
    }

    pub fn label(self) -> &'static str {
        self.spec().label()
    }

    pub fn grammar(self) -> &'static GrammarProfile {
        self.spec().grammar()
    }
}

impl PartialEq for ResolvedEngine {
    fn eq(&self, rhs: &Self) -> bool {
        self.id == rhs.id
    }
}
impl Eq for ResolvedEngine {}
impl Hash for ResolvedEngine {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}
impl fmt::Display for ResolvedEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}
impl fmt::Debug for ResolvedEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.id, f)
    }
}

const BUILTIN_ORDER: [EngineId; 6] =
    [Engine::Mssql, Engine::Postgres, Engine::Yugabyte, Engine::Mysql, Engine::Sqlite, Engine::Clickhouse];

pub struct Roster {
    entries: Box<[ResolvedEngine]>,
}

impl Roster {
    /// Takes a subsequence of the built-in presentation order. An empty roster admits no engines.
    pub fn new(ids: impl IntoIterator<Item = EngineId>) -> Result<Self, RosterBuildError> {
        let ids: Vec<_> = ids.into_iter().collect();
        let rank = |id| BUILTIN_ORDER.iter().position(|&candidate| candidate == id).expect("exhaustive BUILTIN_ORDER");
        let mut seen = [false; BUILTIN_ORDER.len()];
        for &id in &ids {
            if std::mem::replace(&mut seen[rank(id)], true) {
                return Err(RosterBuildError::DuplicateId(id));
            }
        }
        for pair in ids.windows(2) {
            let (previous, next) = (pair[0], pair[1]);
            if rank(previous) > rank(next) {
                return Err(RosterBuildError::DeclarationOrder { previous, next });
            }
        }
        Ok(Self {
            entries: ids.into_iter().map(|id| ResolvedEngine { id, profile: super::builtin_profile(id) }).collect(),
        })
    }

    pub fn resolve(&self, id: &EngineId) -> ResolveResult<ResolvedEngine> {
        self.engines().find(|engine| engine.id == *id).ok_or_else(|| EngineRefusal::unknown(&crate::wire_name(id)))
    }

    pub fn resolve_tag(&self, tag: &str) -> ResolveResult<ResolvedEngine> {
        self.engines().find(|engine| crate::wire_name(&engine.id) == tag).ok_or_else(|| EngineRefusal::unknown(tag))
    }

    /// Require each owner carried by the value before native interpretation or output projection.
    pub fn admit_value<T: crate::EngineOwners<EngineId> + ?Sized>(&self, value: &T) -> Result<(), ValueAdmissionError> {
        value_admission::admit(self, value)
    }

    /// Map an excluded saved id to the existing public refusal without looking up its label.
    pub fn require(&self, id: &EngineId) -> crate::Result<ResolvedEngine> {
        self.resolve(id).map_err(Into::into)
    }

    pub fn engines(&self) -> impl ExactSizeIterator<Item = ResolvedEngine> + '_ {
        #[cfg(any(test, feature = "test-support"))]
        super::lookup_observer::roster();
        self.entries.iter().copied()
    }

    /// The historical Rust order. It is independent of presentation and membership.
    pub fn compare(&self, left: &EngineId, right: &EngineId) -> Ordering {
        left.cmp(right)
    }

    pub fn engines_where(&self, applies: impl Fn(CheckSupport) -> bool) -> Vec<EngineId> {
        self.engines().filter(|engine| applies(engine.profile.check_support())).map(ResolvedEngine::id).collect()
    }
}

pub fn builtin_roster() -> Roster {
    Roster::new(BUILTIN_ORDER).expect("built-in engines are distinct and in presentation order")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashSet, hash::DefaultHasher};

    // Two applicable impls make this inference ambiguous if the handle ever gains the prohibited trait.
    macro_rules! assert_not_implemented {
        ($trait:path) => {
            const _: fn() = || {
                trait Probe<Marker> {
                    fn check() {}
                }
                impl<T: ?Sized> Probe<()> for T {}
                impl<T: ?Sized + $trait> Probe<u8> for T {}
                let _ = <ResolvedEngine as Probe<_>>::check;
            };
        };
    }

    assert_not_implemented!(serde::Serialize);
    assert_not_implemented!(serde::de::DeserializeOwned);
    assert_not_implemented!(PartialOrd);
    assert_not_implemented!(Ord);

    #[test]
    fn unknown_engine_refusal_strips_controls_and_bounds_the_raw_input() {
        let roster = Roster::new([Engine::Sqlite]).unwrap();
        let tag = "x\n\u{001b}[31m\u{0085}\\y\u{061c}\u{200e}\u{200f}\u{2028}\u{2029}\u{202a}\u{202e}\u{2066}\u{2069}";
        assert_eq!(roster.resolve_tag(tag), Err(EngineRefusal::UnknownEngine { tag: "x[31my".into() }));
        let hostile_prefix = format!("{}extra", "\u{202e}".repeat(64));
        assert_eq!(roster.resolve_tag(&hostile_prefix), Err(EngineRefusal::UnknownEngine { tag: "".into() }));
    }

    #[test]
    fn disjoint_rosters_admit_only_their_own_ids() {
        let sqlite = Roster::new([Engine::Sqlite]).unwrap();
        let postgres = Roster::new([Engine::Postgres]).unwrap();
        for (admitted, excluded, id, tag) in
            [(&sqlite, &postgres, Engine::Sqlite, "sqlite"), (&postgres, &sqlite, Engine::Postgres, "postgres")]
        {
            let handle = admitted.resolve(&id).unwrap();
            assert_eq!(handle, admitted.resolve_tag(tag).unwrap());
            assert_eq!(excluded.resolve(&id), Err(EngineRefusal::unknown(tag)));
            assert_eq!(excluded.resolve_tag(tag), Err(EngineRefusal::unknown(tag)));
            assert_eq!(admitted.resolve_tag(&tag.to_uppercase()), Err(EngineRefusal::unknown(&tag.to_uppercase())));
        }
        assert_eq!(
            sqlite.resolve_tag(&"é".repeat(512)),
            Err(EngineRefusal::UnknownEngine { tag: "é".repeat(64).into() })
        );
        assert_eq!(Roster::new([]).unwrap().engines().len(), 0);
    }

    #[test]
    fn builtins_preserve_tags_labels_and_both_orders() {
        let roster = builtin_roster();
        let expected = [
            (Engine::Mssql, "mssql", "SQL Server", "Mssql"),
            (Engine::Postgres, "postgres", "PostgreSQL", "Postgres"),
            (Engine::Yugabyte, "yugabyte", "YugabyteDB", "Yugabyte"),
            (Engine::Mysql, "mysql", "MySQL", "Mysql"),
            (Engine::Sqlite, "sqlite", "SQLite", "Sqlite"),
            (Engine::Clickhouse, "clickhouse", "ClickHouse", "Clickhouse"),
        ];
        assert_eq!(roster.engines().len(), expected.len());
        for (engine, (id, tag, label, debug)) in roster.engines().zip(expected) {
            assert_eq!(engine.id(), id);
            assert_eq!(serde_json::to_string(&engine.id()).unwrap(), format!("\"{tag}\""));
            assert_eq!(engine.to_string(), label);
            assert_eq!(id.to_string(), label);
            assert_eq!(format!("{engine:?}"), debug);
        }
        let sorted =
            [Engine::Clickhouse, Engine::Mssql, Engine::Postgres, Engine::Yugabyte, Engine::Mysql, Engine::Sqlite];
        let subset = Roster::new([Engine::Sqlite]).unwrap();
        for (left_rank, left) in sorted.iter().enumerate() {
            for (right_rank, right) in sorted.iter().enumerate() {
                let order = left_rank.cmp(&right_rank);
                assert_eq!(roster.compare(left, right), order);
                assert_eq!(subset.compare(left, right), order);
            }
        }
        assert_eq!(roster.engines_where(|_| true), expected.map(|(id, ..)| id));
        assert_eq!(
            Roster::new([Engine::Sqlite, Engine::Mssql]).err(),
            Some(RosterBuildError::DeclarationOrder { previous: Engine::Sqlite, next: Engine::Mssql })
        );
        assert_eq!(
            Roster::new([Engine::Sqlite, Engine::Mssql, Engine::Sqlite]).err(),
            Some(RosterBuildError::DuplicateId(Engine::Sqlite))
        );
    }

    #[test]
    fn handle_equality_and_hash_use_only_the_id() {
        let roster = crate::builtin_roster();
        let handle = builtin_roster().resolve(&Engine::Sqlite).unwrap();
        let copied = handle;
        // A forged profile is possible inside this owner only. Exercise the law independently of the profile address.
        let other_profile =
            ResolvedEngine { profile: crate::test_support::engine(&roster, &Engine::Mysql).spec(), ..handle };
        assert!(!std::ptr::eq(handle.profile, other_profile.profile));
        assert_eq!(copied, other_profile);
        assert_eq!(HashSet::from([handle, other_profile]).len(), 1);
        let hash = |engine: ResolvedEngine| {
            let mut state = DefaultHasher::new();
            engine.hash(&mut state);
            state.finish()
        };
        assert_eq!(hash(handle), hash(other_profile));
        assert_ne!(handle, builtin_roster().resolve(&Engine::Mysql).unwrap());
    }
}
