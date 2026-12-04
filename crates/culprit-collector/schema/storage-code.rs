// Journal result codes admitted on the diagnostics wire. These are storage results only.
use super::{IoFailure, StorageWire};

pub(super) const NATIVE_STORAGE: StorageWire = StorageWire {
    namespace: "sqlite",
    label: "SQLite",
    classes: &[
        (IoFailure::NotFound, &[0x170a]),                                 // IOERR_DELETE_NOENT
        (IoFailure::Permission, &[3, 0x1c0a]),                            // PERM, IOERR_AUTH
        (IoFailure::Permission, &[8, 0x108, 0x208, 0x308, 0x508, 0x608]), // READONLY except DBMOVED
        (IoFailure::Full, &[13]),                                         // FULL has no extensions.
        (IoFailure::Corrupt, &[11, 0x10b, 0x20b, 0x30b, 26, 0x200a, 0x210a]), // CORRUPT, NOTADB, IOERR_DATA/CORRUPTFS
        (IoFailure::Other, &[5, 0x105, 0x205, 0x305]),                    // BUSY through BUSY_TIMEOUT
        (IoFailure::Other, &[6, 0x106, 0x206]),                           // LOCKED through LOCKED_VTAB
        (IoFailure::Other, &[0x408]),                                     // READONLY_DBMOVED is an operational failure.
        // IOERR through extension 36, excluding the four classified separately above.
        (
            IoFailure::Other,
            &[
                10, 0x10a, 0x20a, 0x30a, 0x40a, 0x50a, 0x60a, 0x70a, 0x80a, 0x90a, 0xa0a, 0xb0a, 0xc0a, 0xd0a, 0xe0a,
                0xf0a, 0x100a, 0x110a, 0x120a, 0x130a, 0x140a, 0x150a, 0x160a, 0x180a, 0x190a, 0x1a0a, 0x1b0a, 0x1d0a,
                0x1e0a, 0x1f0a, 0x220a, 0x230a, 0x240a,
            ],
        ),
        (IoFailure::Other, &[14, 0x10e, 0x20e, 0x30e, 0x40e, 0x50e, 0x60e]), // CANTOPEN through CANTOPEN_SYMLINK
        (IoFailure::Other, &[15, 22]),                                       // PROTOCOL, NOLFS
    ],
};
