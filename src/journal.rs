//! Conservative, durable transfer state. No message content or credentials stored.
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Schema every ordinary open upgrades to. Schema 5 (incremental migration) is never entered
/// implicitly: only `Journal::upgrade_to_v5` creates it, so jobs that never use incremental
/// migration keep a schema-4 file.
const SCHEMA_VERSION: i64 = 4;
const SCHEMA_V5: i64 = 5;
/// Schema 6 adds the client-side duplicate-hold evidence table. Like schema 5 it is entered only by an
/// explicit, backed-up upgrade; an older binary refuses it (it is not in ITS supported list).
const SCHEMA_V6: i64 = 6;
const SUPPORTED_SCHEMAS: [i64; 6] = [1, 2, 3, SCHEMA_VERSION, SCHEMA_V5, SCHEMA_V6];

/// First SQLite release without the "WAL-reset bug" (a data race that can corrupt a WAL database when two
/// connections write or checkpoint at the same instant; present in 3.7.0 through 3.51.2). Write-ahead logging is
/// never enabled, and an already-WAL journal is never used, on an older library. See docs/WAL_JOURNAL.md.
pub const WAL_MIN_SQLITE_VERSION_NUMBER: i32 = 3_051_003;
const JOURNAL_SIZE_LIMIT: i64 = 16 * 1024 * 1024;

/// How the journal file is stored (configuration key `journal_mode`). `auto` uses a write-ahead log with
/// `synchronous=FULL` whenever that can be done safely and otherwise keeps the rollback journal; `rollback`
/// keeps (or restores) the rollback journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JournalPref {
    #[default]
    Auto,
    Rollback,
}

/// True when the linked SQLite library is new enough to use WAL safely.
pub fn wal_safe_version(version_number: i32) -> bool {
    version_number >= WAL_MIN_SQLITE_VERSION_NUMBER
}

/// Name of a filesystem kind on which SQLite's WAL (shared-memory index, byte-range locks) cannot be trusted,
/// judged from `statfs` `f_type`. `None` means no known problem.
pub fn wal_unsafe_filesystem(f_type: u64) -> Option<&'static str> {
    match f_type {
        0x6969 => Some("nfs"),
        0x517B => Some("smb"),
        0xFF53_4D42 | 0xFE53_4D42 => Some("cifs/smb2"),
        0x6573_5546 => Some("fuse"),
        0x0102_1997 => Some("9p"),
        0x564C => Some("ncp"),
        0x5346_414F => Some("afs"),
        0x00C3_6400 => Some("ceph"),
        0x0BD0_0BD0 => Some("lustre"),
        0x786f_4256 => Some("vboxsf"),
        0x7461_636f => Some("ocfs2"),
        _ => None,
    }
}

fn directory_filesystem(dir: &Path) -> Option<&'static str> {
    #[cfg(feature = "fault-injection")]
    if let Ok(forced) = std::env::var("IMAPLANE_TEST_FS_TYPE") {
        // Test seam, compiled only into the fault-injection build: pretend the directory is on this filesystem.
        return wal_unsafe_filesystem(
            u64::from_str_radix(forced.trim_start_matches("0x"), 16).ok()?,
        );
    }
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid NUL-terminated path and `st` is a properly sized, writable statfs.
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    wal_unsafe_filesystem(st.f_type as u64)
}

/// What the journal storage looks like, for `status` and for tests.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct JournalStorage {
    pub mode: String,
    pub sqlite_version: String,
    pub wal_bytes: u64,
    pub wal_pending: bool,
    pub filesystem_suspect: Option<String>,
}

const V5_SCHEMA: &str = "
CREATE TABLE scans (
    folder TEXT NOT NULL,
    validity INTEGER NOT NULL CHECK(validity BETWEEN 1 AND 4294967295),
    generation INTEGER NOT NULL CHECK(generation >= 1),
    observed_uidnext INTEGER NOT NULL CHECK(observed_uidnext >= 1),
    uids TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    PRIMARY KEY(folder, validity, generation)
);
CREATE TABLE job_folders (
    source TEXT PRIMARY KEY,
    destination TEXT NOT NULL UNIQUE,
    origin TEXT NOT NULL CHECK(origin IN ('binding','added')),
    added_at TEXT NOT NULL
);
CREATE TABLE verification_events (
    folder TEXT NOT NULL,
    validity INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    level TEXT NOT NULL CHECK(level IN ('existence','metadata','full')),
    result TEXT NOT NULL,
    size INTEGER,
    observed_at TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE verification_runs (
    run_id INTEGER PRIMARY KEY AUTOINCREMENT,
    level TEXT NOT NULL CHECK(level IN ('existence','metadata','full')),
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    checked INTEGER NOT NULL,
    drift INTEGER NOT NULL,
    problems INTEGER NOT NULL
);
CREATE TRIGGER scans_no_update BEFORE UPDATE ON scans BEGIN SELECT RAISE(ABORT, 'scans are append-only'); END;
CREATE TRIGGER scans_no_delete BEFORE DELETE ON scans BEGIN SELECT RAISE(ABORT, 'scans are append-only'); END;
CREATE TRIGGER job_folders_no_update BEFORE UPDATE ON job_folders BEGIN SELECT RAISE(ABORT, 'folder mappings are immutable'); END;
CREATE TRIGGER job_folders_no_delete BEFORE DELETE ON job_folders BEGIN SELECT RAISE(ABORT, 'folder mappings are immutable'); END;
CREATE TRIGGER verification_events_no_update BEFORE UPDATE ON verification_events BEGIN SELECT RAISE(ABORT, 'verification events are append-only'); END;
CREATE TRIGGER verification_events_no_delete BEFORE DELETE ON verification_events BEGIN SELECT RAISE(ABORT, 'verification events are append-only'); END;
CREATE TRIGGER verification_runs_no_update BEFORE UPDATE ON verification_runs BEGIN SELECT RAISE(ABORT, 'verification runs are append-only'); END;
CREATE TRIGGER verification_runs_no_delete BEFORE DELETE ON verification_runs BEGIN SELECT RAISE(ABORT, 'verification runs are append-only'); END;
";

const V6_SCHEMA: &str = "
CREATE TABLE client_hold_events (
    folder TEXT NOT NULL,
    validity INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    observed_at TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('hold','release')),
    reason TEXT NOT NULL CHECK(reason IN ('SAME_CONTENT_THIS_JOB','SAME_CONTENT_EXISTING','SAME_ID_AND_BODY_EXISTING','SIBLING_UNCERTAIN','RELEASED')),
    fingerprint TEXT NOT NULL,
    detail TEXT NOT NULL CHECK(length(detail) <= 1000)
);
CREATE INDEX client_hold_events_key ON client_hold_events(folder, validity, uid);
CREATE TRIGGER client_hold_events_no_update BEFORE UPDATE ON client_hold_events BEGIN SELECT RAISE(ABORT, 'client hold events are append-only'); END;
CREATE TRIGGER client_hold_events_no_delete BEFORE DELETE ON client_hold_events BEGIN SELECT RAISE(ABORT, 'client hold events are append-only'); END;
";

/// Why a message is held back by the client-side duplicate check (evidence only; never a transfer state).
pub const HOLD_REASONS: [&str; 4] = [
    "SAME_CONTENT_THIS_JOB",
    "SAME_CONTENT_EXISTING",
    "SAME_ID_AND_BODY_EXISTING",
    "SIBLING_UNCERTAIN",
];

/// One row of the append-only hold log.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HoldEvent {
    pub folder: String,
    pub uid_validity: u32,
    pub uid: u32,
    pub observed_at: String,
    pub kind: String,
    pub reason: String,
    pub fingerprint: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageKey {
    pub folder: String,
    pub uid_validity: u32,
    pub uid: u32,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Summary {
    pub report_version: u32,
    pub scope: &'static str,
    pub planned: u64,
    pub uncertain: u64,
    pub accepted: u64,
    pub confirmed: u64,
    /// Planned messages an operator has explicitly skipped. They are NOT migrated.
    pub skipped: u64,
    /// Planned messages the client-side duplicate check is holding back (not skipped). They are NOT migrated
    /// and nothing was sent for them. Counted within `planned`.
    pub held: u64,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub key: MessageKey,
    pub hash: String,
    pub state: String,
    pub destination: Option<(u32, u32)>,
    pub date: Option<i64>,
    pub flags: Option<Vec<String>>,
    pub omitted: Vec<String>,
    pub baseline: Option<(u32, u32)>,
}

pub(crate) struct AppendMetadata<'a> {
    pub date: i64,
    pub flags: &'a [String],
    pub omitted: &'a [String],
    pub baseline: (u32, u32),
}

pub struct Journal(Connection, Evidence);

/// Verification evidence not yet written. Only full-content successes for records that are
/// already confirmed are buffered (they renew evidence but change no state); every state change
/// and every problem is written in its own transaction. Losing buffered rows in a crash costs
/// evidence, never correctness: nothing is claimed that is not durable.
#[derive(Default)]
struct Evidence {
    ready: std::cell::Cell<Option<bool>>,
    pending: Vec<PendingEvent>,
    /// Storage-mode decision deferred by `open_deferred` until the caller has checked the job's identity:
    /// (journal path, preference, whether an upgrade backup was already made during this open).
    storage: Option<(std::path::PathBuf, JournalPref, bool)>,
}
struct PendingEvent {
    key: MessageKey,
    size: Option<u64>,
    detail: String,
    observed_at: String,
}
const EVIDENCE_FLUSH_AT: usize = 256;
const INCOMPATIBLE_EVIDENCE: &str = "this schema-5 journal was created by a pre-release development build whose evidence tables cannot record lightweight checks; it is refused (nothing was changed). Schema 5 was never released: finish or abandon the job with that build, or start a new job";

/// What a journal can hold for verification evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceState {
    Absent,
    Current,
    Incompatible,
}

/// Verification times for one folder's confirmed messages (see `Journal::verification_overview`).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct FolderVerification {
    pub folder: String,
    pub confirmed: u64,
    /// Confirmed messages whose last successful full read-back has a recorded time.
    pub full_verification_recorded: u64,
    /// Confirmed messages with no recorded full-verification time (never invented).
    pub full_verification_unknown: u64,
    pub oldest_full_verification: Option<String>,
    pub newest_full_verification: Option<String>,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct VerificationOverview {
    pub evidence: &'static str,
    pub note: &'static str,
    pub folders: Vec<FolderVerification>,
}

/// The most recent full (SHA-256) verification that succeeded for a message, if one was recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullVerification {
    pub observed_at: String,
    pub size: Option<u64>,
}

/// A summary of one lightweight (existence or metadata) pass over already-confirmed records.
pub struct HistoryRun<'a> {
    pub level: &'a str,
    pub started_at: &'a str,
    pub checked: u64,
    pub drift: u64,
    pub problems: u64,
}

impl Journal {
    /// Existing journals only. A status typo must not create a new empty job.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with(path, JournalPref::Auto)
    }

    /// Open for writing with an explicit storage preference. This is the only path that may convert a journal
    /// between rollback and write-ahead-log storage (after a verified backup).
    pub fn open_with(path: &Path, pref: JournalPref) -> Result<Self> {
        let mut journal = Self::open_deferred(path, pref)?;
        journal.settle_storage()?;
        Ok(journal)
    }

    /// Like `open_with`, but the storage mode (rollback / write-ahead log) is left as it is until
    /// `settle_storage` is called. `Job::open` uses this so that a journal belonging to another job, or one the
    /// configuration does not match, is refused before it is converted. Schema upgrades still happen here.
    pub fn open_deferred(path: &Path, pref: JournalPref) -> Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        Self::configure(conn, Some(path), pref)
    }

    /// Apply the deferred storage decision (idempotent). See `select_storage_mode`.
    pub fn settle_storage(&mut self) -> Result<()> {
        if let Some((path, pref, backed_up)) = self.1.storage.take() {
            select_storage_mode(&self.0, &path, pref, backed_up)?;
        }
        Ok(())
    }

    /// Create a new private file without overwriting any existing job.
    pub fn create(path: &Path, binding: &str) -> Result<Self> {
        Self::create_with(path, binding, JournalPref::Auto)
    }

    pub fn create_with(path: &Path, binding: &str, pref: JournalPref) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let temporary = tempfile::NamedTempFile::new_in(parent)?;
        let mut conn = Connection::open(temporary.path())?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE job (id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL);
            CREATE TABLE transfers (
                folder TEXT NOT NULL,
                uid_validity INTEGER NOT NULL CHECK(uid_validity BETWEEN 1 AND 4294967295),
                uid INTEGER NOT NULL CHECK(uid BETWEEN 1 AND 4294967295),
                fingerprint TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('planned','uncertain','accepted','confirmed')),
                destination_validity INTEGER,
                destination_uid INTEGER,
                date INTEGER, flags TEXT, omitted TEXT, baseline_validity INTEGER, baseline_next INTEGER,
                PRIMARY KEY(folder, uid_validity, uid),
                UNIQUE(folder, destination_validity, destination_uid)
            );
            CREATE TABLE snapshots (folder TEXT PRIMARY KEY, validity INTEGER NOT NULL, uids TEXT NOT NULL);
            CREATE TABLE resolutions (folder TEXT NOT NULL, validity INTEGER NOT NULL, uid INTEGER NOT NULL, destination_validity INTEGER NOT NULL, destination_uid INTEGER NOT NULL, observed_at TEXT NOT NULL);",
        )?;
        tx.execute("INSERT INTO job VALUES (1, ?1)", [binding])?;
        tx.pragma_update(None, "user_version", 2)?;
        tx.commit()?;
        drop(Self::configure(conn, None, pref)?);
        temporary.persist_noclobber(path).map_err(|e| e.error)?;
        std::fs::File::open(parent)?.sync_all()?;
        Self::open_with(path, pref)
    }

    /// Read-only access (`status`, dry runs): never converts, upgrades, checkpoints or writes. A journal in
    /// write-ahead-log mode needs its `-shm` index to be readable and creatable; when the directory is not
    /// writable, a journal with no pending log (clean shutdown) is read as immutable, and one with a pending
    /// log is refused with an explanation rather than read inconsistently.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        use rusqlite::{ErrorCode, OpenFlags};
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let probe = |c: Connection| -> rusqlite::Result<(Connection, i64)> {
            c.busy_timeout(std::time::Duration::from_secs(5))?;
            let version: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
            Ok((c, version))
        };
        let first = Connection::open_with_flags(path, flags).and_then(probe);
        let (conn, version) = match first {
            Ok(ok) => ok,
            Err(rusqlite::Error::SqliteFailure(e, _))
                if matches!(e.code, ErrorCode::CannotOpen | ErrorCode::ReadOnly) =>
            {
                let pending = std::fs::metadata(sidecar(path, "-wal"))
                    .map(|m| m.len() > 0)
                    .unwrap_or(false);
                if pending {
                    bail!(
                        "this journal has a pending write-ahead log and its directory is not writable, so it cannot be read safely; run a command that opens the job (it recovers the log), or copy the journal together with its -wal file to a writable directory"
                    );
                }
                let uri = format!("file:{}?immutable=1", percent_encode_path(path));
                Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI)
                    .and_then(probe)
                    .context("open journal read-only")?
            }
            Err(e) => return Err(e.into()),
        };
        if !SUPPORTED_SCHEMAS.contains(&version) {
            bail!("unsupported journal schema {version}");
        }
        Ok(Self(conn, Evidence::default()))
    }

    /// Journal file mode and write-ahead-log state (read-only; valid on any journal).
    pub fn storage(&self, path: &Path) -> Result<JournalStorage> {
        let mode: String = self.0.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        let wal_bytes = std::fs::metadata(sidecar(path, "-wal"))
            .map(|m| m.len())
            .unwrap_or(0);
        Ok(JournalStorage {
            mode,
            sqlite_version: rusqlite::version().to_owned(),
            wal_bytes,
            wal_pending: wal_bytes > 0,
            filesystem_suspect: path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .or(Some(Path::new(".")))
                .and_then(directory_filesystem)
                .map(str::to_owned),
        })
    }

    /// The storage mode this connection actually uses and its synchronous setting (for tests and diagnostics).
    pub fn pragmas(&self) -> Result<(String, i64)> {
        Ok((
            self.0.query_row("PRAGMA journal_mode", [], |r| r.get(0))?,
            self.0
                .pragma_query_value(None, "synchronous", |r| r.get(0))?,
        ))
    }

    fn configure(mut conn: Connection, path: Option<&Path>, pref: JournalPref) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if !SUPPORTED_SCHEMAS.contains(&version) {
            bail!("unsupported journal schema {version}");
        }
        conn.pragma_update(None, "synchronous", "FULL")?;
        let mut backed_up = false;
        if version < SCHEMA_VERSION {
            if let Some(path) = path {
                crate::fault::point("before_upgrade_backup");
                backup_before_upgrade(&conn, path, &format!("v{version}"))?;
                crate::fault::point("after_upgrade_backup");
                backed_up = true;
            }
            crate::fault::point("before_schema_upgrade");
        }
        let deferred = path.map(|p| (p.to_path_buf(), pref, backed_up));
        if version == 1 {
            // Transactional additive upgrade. Never invent metadata or transfer evidence.
            let tx = conn.transaction()?;
            tx.execute_batch("ALTER TABLE transfers ADD COLUMN date INTEGER;
                ALTER TABLE transfers ADD COLUMN flags TEXT;
                ALTER TABLE transfers ADD COLUMN omitted TEXT;
                ALTER TABLE transfers ADD COLUMN baseline_validity INTEGER;
                ALTER TABLE transfers ADD COLUMN baseline_next INTEGER;
                CREATE TABLE snapshots (folder TEXT PRIMARY KEY, validity INTEGER NOT NULL, uids TEXT NOT NULL);
                CREATE TABLE resolutions (folder TEXT NOT NULL, validity INTEGER NOT NULL, uid INTEGER NOT NULL, destination_validity INTEGER NOT NULL, destination_uid INTEGER NOT NULL, observed_at TEXT NOT NULL);")?;
            tx.pragma_update(None, "user_version", 2)?;
            crate::fault::point("v1_upgrade_before_commit");
            tx.commit()?;
        } else if !(2..=SCHEMA_V6).contains(&version) {
            bail!(
                "unsupported journal schema {version}; expected {SCHEMA_VERSION}, {SCHEMA_V5} or {SCHEMA_V6}"
            );
        }
        conn.pragma_update(None, "synchronous", "FULL")?;
        if version < 3 {
            let tx = conn.transaction()?;
            tx.execute_batch("CREATE TABLE append_attempts (folder TEXT NOT NULL, validity INTEGER NOT NULL, uid INTEGER NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('prepared','literal_authorized')), PRIMARY KEY(folder,validity,uid));
                CREATE TABLE recovery_events (folder TEXT NOT NULL, validity INTEGER NOT NULL, uid INTEGER NOT NULL, observed_at TEXT NOT NULL, evidence TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS append_rejections (folder TEXT NOT NULL, validity INTEGER NOT NULL, uid INTEGER NOT NULL, observed_at TEXT NOT NULL, evidence TEXT NOT NULL);")?;
            tx.pragma_update(None, "user_version", 3)?;
            crate::fault::point("schema_upgrade_before_commit");
            tx.commit()?;
            crate::fault::point("after_schema_upgrade");
        }
        if version < 4 {
            // Additive and audit-only: an append-only event log, no existing row changes.
            let tx = conn.transaction()?;
            tx.execute_batch("CREATE TABLE IF NOT EXISTS operator_skip_events (folder TEXT NOT NULL, validity INTEGER NOT NULL, uid INTEGER NOT NULL, action TEXT NOT NULL CHECK(action IN ('skip','unskip')), observed_at TEXT NOT NULL, reason TEXT NOT NULL, fingerprint TEXT NOT NULL, rejection_evidence TEXT NOT NULL);")?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            crate::fault::point("skip_schema_upgrade_before_commit");
            tx.commit()?;
            crate::fault::point("after_skip_schema_upgrade");
        }
        conn.pragma_update(None, "trusted_schema", false)?;
        let mut journal = Self(conn, Evidence::default());
        journal.1.storage = deferred;
        Ok(journal)
    }

    pub(crate) fn reject_append(
        &mut self,
        key: &MessageKey,
        proof: &crate::transport::AppendRejection,
    ) -> Result<()> {
        let tx = self.0.transaction()?;

        let changed = tx.execute("UPDATE transfers SET state='planned' WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='uncertain' AND destination_uid IS NULL", params![key.folder, key.uid_validity, key.uid])?;
        if changed != 1 {
            bail!("APPEND rejection requires an uncertain record without attribution");
        }
        tx.execute(
            "INSERT INTO append_rejections VALUES (?1,?2,?3,?4,?5)",
            params![
                key.folder,
                key.uid_validity,
                key.uid,
                chrono::Utc::now().to_rfc3339(),
                format!(
                    "matching tagged {} [{}] scope={}",
                    proof.status,
                    proof.code,
                    proof.scope().name()
                )
            ],
        )?;
        crate::fault::point("rejection_before_commit");
        tx.commit()?;
        crate::fault::point("after_rejection");
        Ok(())
    }

    /// Explicit, additive, crash-safe upgrade from schema 4 to schema 5 (incremental migration).
    /// Returns false when the journal is already at schema 5.
    ///
    /// Safety properties: a consistent backup is written first (never overwriting an earlier one);
    /// everything happens in ONE transaction, so a crash leaves schema 4 untouched; only new tables
    /// and triggers are created, no existing row or table changes; `job_folders` is seeded from the
    /// stored binding, and the upgrade is refused (nothing changed) if the journal's evidence names
    /// a folder the binding does not.
    pub fn upgrade_to_v5(&mut self, path: &Path) -> Result<bool> {
        // Whether evidence tables exist changes with this call; never trust an earlier answer.
        self.1.ready.set(None);
        let version: i64 = self
            .0
            .pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version >= SCHEMA_V5 {
            return Ok(false);
        }
        if version != SCHEMA_VERSION {
            bail!(
                "only a schema {SCHEMA_VERSION} journal can be upgraded to schema {SCHEMA_V5} (found {version})"
            );
        }
        let folders = self.binding_folders()?;
        self.check_folders_declared(&folders)?;
        crate::fault::point("before_v5_backup");
        backup_before_upgrade(&self.0, path, &format!("v{version}"))?;
        crate::fault::point("after_v5_backup");
        crate::fault::point("before_v5_upgrade");
        let now = chrono::Utc::now().to_rfc3339();
        let tx = self.0.transaction()?;
        tx.execute_batch(V5_SCHEMA)?;
        for (source, destination) in &folders {
            tx.execute(
                "INSERT INTO job_folders (source,destination,origin,added_at) VALUES (?1,?2,'binding',?3)",
                params![source, destination, now],
            )?;
        }
        tx.pragma_update(None, "user_version", SCHEMA_V5)?;
        crate::fault::point("v5_upgrade_before_commit");
        tx.commit()?;
        crate::fault::point("after_v5_upgrade");
        Ok(true)
    }

    /// Explicit, additive, crash-safe upgrade to schema 6 (client-side duplicate-hold evidence). A schema 4
    /// journal is first taken through the schema 5 upgrade (its own backup and transaction), then a second
    /// verified backup is written and ONE transaction adds the append-only `client_hold_events` table and
    /// sets the version. A crash leaves schema 4/5 untouched. Returns false when already at schema 6.
    /// An older binary refuses a schema 6 journal; the backups are the way back (see docs).
    pub fn upgrade_to_v6(&mut self, path: &Path) -> Result<bool> {
        self.1.ready.set(None);
        let version = self.schema_version()?;
        if version >= SCHEMA_V6 {
            return Ok(false);
        }
        if version == SCHEMA_VERSION {
            self.upgrade_to_v5(path)?;
        } else if version != SCHEMA_V5 {
            bail!(
                "only a schema {SCHEMA_VERSION} or {SCHEMA_V5} journal can be upgraded to schema {SCHEMA_V6} (found {version})"
            );
        }
        crate::fault::point("before_v6_backup");
        backup_before_upgrade(&self.0, path, &format!("v{SCHEMA_V5}"))?;
        crate::fault::point("after_v6_backup");
        crate::fault::point("before_v6_upgrade");
        let tx = self.0.transaction()?;
        tx.execute_batch(V6_SCHEMA)?;
        tx.pragma_update(None, "user_version", SCHEMA_V6)?;
        crate::fault::point("v6_upgrade_before_commit");
        tx.commit()?;
        crate::fault::point("after_v6_upgrade");
        Ok(true)
    }

    fn require_v6(&self, what: &str) -> Result<()> {
        if self.schema_version()? < SCHEMA_V6 {
            bail!("{what} requires a schema 6 journal");
        }
        Ok(())
    }

    /// Record that the client-side duplicate check is holding this message back. EVIDENCE ONLY: the message
    /// stays `planned` (a planned row is created if none exists yet, in the same transaction), no attempt
    /// row is written and nothing is ever sent. Refused unless the transfer is a planned, never-attributed
    /// record (a hold can never describe a message that was, or may have been, appended).
    /// Returns false (nothing written) when the latest event already says exactly this.
    pub fn record_hold(
        &mut self,
        key: &MessageKey,
        reason: &str,
        fingerprint: &str,
        detail: &str,
    ) -> Result<bool> {
        self.require_v6("recording a duplicate hold")?;
        if !HOLD_REASONS.contains(&reason) {
            bail!("unknown hold reason");
        }
        if key.uid == 0 || key.uid_validity == 0 {
            bail!("UID and UIDVALIDITY must be nonzero");
        }
        let detail = bounded_detail(detail);
        crate::fault::point("hold_before_tx");
        let tx = self.0.transaction()?;
        let existing: Option<(String, String, Option<i64>)> = tx
            .query_row(
                "SELECT fingerprint,state,destination_uid FROM transfers WHERE folder=?1 AND uid_validity=?2 AND uid=?3",
                params![key.folder, key.uid_validity, key.uid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match existing {
            Some((stored, state, destination)) => {
                if stored != fingerprint {
                    bail!(
                        "source content changed for an existing UID; refusing to replace evidence"
                    );
                }
                if state != "planned" || destination.is_some() {
                    bail!(
                        "a duplicate hold requires a planned, never-attributed transfer (found {state})"
                    );
                }
            }
            None => {
                let other: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM transfers WHERE folder=?1 AND uid_validity<>?2)",
                    params![key.folder, key.uid_validity],
                    |r| r.get(0),
                )?;
                if other {
                    bail!("source UIDVALIDITY changed; re-planning required");
                }
                tx.execute(
                    "INSERT INTO transfers (folder,uid_validity,uid,fingerprint,state) VALUES (?1,?2,?3,?4,'planned')",
                    params![key.folder, key.uid_validity, key.uid, fingerprint],
                )?;
            }
        }
        let latest: Option<(String, String, String)> = tx
            .query_row(
                "SELECT kind,reason,detail FROM client_hold_events WHERE folder=?1 AND validity=?2 AND uid=?3 ORDER BY rowid DESC LIMIT 1",
                params![key.folder, key.uid_validity, key.uid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if latest
            .as_ref()
            .is_some_and(|(k, r, d)| k == "hold" && r == reason && *d == detail)
        {
            // Nothing new to say; the planned row (if it was just created) is committed with no event.
            tx.commit()?;
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO client_hold_events VALUES (?1,?2,?3,?4,'hold',?5,?6,?7)",
            params![
                key.folder,
                key.uid_validity,
                key.uid,
                chrono::Utc::now().to_rfc3339(),
                reason,
                fingerprint,
                detail
            ],
        )?;
        crate::fault::point("hold_before_commit");
        tx.commit()?;
        crate::fault::point("after_hold");
        Ok(true)
    }

    /// The hold is no longer justified: append a `release` row (audit only) so the message follows the
    /// normal path again. A no-op returning false when the latest event is not a hold.
    pub fn record_release(&mut self, key: &MessageKey) -> Result<bool> {
        if self.schema_version()? < SCHEMA_V6 {
            return Ok(false);
        }
        let tx = self.0.transaction()?;
        let latest: Option<(String, String)> = tx
            .query_row(
                "SELECT kind,fingerprint FROM client_hold_events WHERE folder=?1 AND validity=?2 AND uid=?3 ORDER BY rowid DESC LIMIT 1",
                params![key.folder, key.uid_validity, key.uid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((kind, fingerprint)) = latest else {
            return Ok(false);
        };
        if kind != "hold" {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO client_hold_events VALUES (?1,?2,?3,?4,'release','RELEASED',?5,'the duplicate risk no longer exists')",
            params![
                key.folder,
                key.uid_validity,
                key.uid,
                chrono::Utc::now().to_rfc3339(),
                fingerprint
            ],
        )?;
        crate::fault::point("release_before_commit");
        tx.commit()?;
        crate::fault::point("after_release");
        Ok(true)
    }

    /// The latest hold event for this message, if the latest event is a hold.
    pub fn latest_hold(&self, key: &MessageKey) -> Result<Option<HoldEvent>> {
        if !self.has_table("client_hold_events")? {
            return Ok(None);
        }
        Ok(self
            .0
            .query_row(
                "SELECT folder,validity,uid,observed_at,kind,reason,fingerprint,detail FROM client_hold_events WHERE folder=?1 AND validity=?2 AND uid=?3 ORDER BY rowid DESC LIMIT 1",
                params![key.folder, key.uid_validity, key.uid],
                hold_row,
            )
            .optional()?
            .filter(|e| e.kind == "hold"))
    }

    /// Every message that is currently held: the latest event is a hold, the transfer is still a planned,
    /// never-attributed record, and the operator has not skipped it. Read-only; valid on any journal.
    pub fn held_events(&self) -> Result<Vec<HoldEvent>> {
        if !self.has_table("client_hold_events")? {
            return Ok(Vec::new());
        }
        let has_skips = self.has_table("operator_skip_events")?;
        let not_skipped = if has_skips {
            " AND COALESCE((SELECT action FROM operator_skip_events s WHERE s.folder=e.folder AND s.validity=e.validity AND s.uid=e.uid ORDER BY s.rowid DESC LIMIT 1),'unskip')<>'skip'"
        } else {
            ""
        };
        let sql = format!(
            "SELECT e.folder,e.validity,e.uid,e.observed_at,e.kind,e.reason,e.fingerprint,e.detail FROM client_hold_events e \
             WHERE e.kind='hold' AND e.rowid=(SELECT max(rowid) FROM client_hold_events x WHERE x.folder=e.folder AND x.validity=e.validity AND x.uid=e.uid) \
             AND EXISTS(SELECT 1 FROM transfers t WHERE t.folder=e.folder AND t.uid_validity=e.validity AND t.uid=e.uid AND t.state='planned' AND t.destination_uid IS NULL){not_skipped} \
             ORDER BY e.folder,e.uid"
        );
        let mut stmt = self.0.prepare(&sql)?;
        let rows = stmt.query_map([], hold_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Fingerprints of messages that already have (or may have) a destination copy in this job, with the
    /// state: used to find an earlier sibling of identical content. `uncertain` siblings matter because
    /// the destination state is unknown.
    pub fn sibling_with_fingerprint(
        &self,
        fingerprint: &str,
        except: &MessageKey,
    ) -> Result<Option<(MessageKey, String)>> {
        Ok(self
            .0
            .query_row(
                "SELECT folder,uid_validity,uid,state FROM transfers WHERE fingerprint=?1 AND state IN ('uncertain','accepted','confirmed') AND NOT (folder=?2 AND uid_validity=?3 AND uid=?4) ORDER BY rowid LIMIT 1",
                params![fingerprint, except.folder, except.uid_validity, except.uid],
                |r| {
                    Ok((
                        MessageKey {
                            folder: r.get(0)?,
                            uid_validity: r.get(1)?,
                            uid: r.get(2)?,
                        },
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?)
    }

    /// The folder mappings recorded in the (never rewritten) job binding.
    fn binding_folders(&self) -> Result<Vec<(String, String)>> {
        let binding: String = self
            .0
            .query_row("SELECT binding FROM job WHERE id=1", [], |r| r.get(0))?;
        let value: serde_json::Value =
            serde_json::from_str(&binding).context("job binding is not valid JSON")?;
        let list = value
            .get("folders")
            .and_then(|f| f.as_array())
            .context("job binding has no folder list")?;
        let mut seen_source = std::collections::BTreeSet::new();
        let mut seen_destination = std::collections::BTreeSet::new();
        let mut result = Vec::new();
        for item in list {
            let field = |name: &str| {
                item.get(name)
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
                    .with_context(|| format!("job binding folder lacks {name}"))
            };
            let (source, destination) = (field("source")?, field("destination")?);
            if !seen_source.insert(source.clone()) || !seen_destination.insert(destination.clone())
            {
                bail!("job binding folder mappings are not one-to-one");
            }
            result.push((source, destination));
        }
        if result.is_empty() {
            bail!("job binding has no folders");
        }
        Ok(result)
    }

    /// Every folder that has journal evidence must be one the binding declares.
    fn check_folders_declared(&self, declared: &[(String, String)]) -> Result<()> {
        let mut stmt = self
            .0
            .prepare("SELECT folder FROM transfers UNION SELECT folder FROM snapshots")?;
        for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
            let folder = row?;
            if !declared.iter().any(|(source, _)| *source == folder) {
                bail!(
                    "journal has evidence for a folder the job binding does not declare; refusing to upgrade"
                );
            }
        }
        Ok(())
    }

    fn has_table(&self, name: &str) -> Result<bool> {
        Ok(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
            [name],
            |r| r.get(0),
        )?)
    }

    /// Folder mappings recorded by a schema-5 journal (empty before schema 5).
    pub fn job_folders(&self) -> Result<Vec<(String, String, String)>> {
        if !self.has_table("job_folders")? {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .0
            .prepare("SELECT source,destination,origin FROM job_folders ORDER BY rowid")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn schema_version(&self) -> Result<i64> {
        Ok(self
            .0
            .pragma_query_value(None, "user_version", |r| r.get(0))?)
    }

    /// The durable plan: for each folder the immutable generation-0 snapshot followed by every
    /// later discovery scan, in recorded order. On a schema-4 journal this is exactly `snapshots()`.
    /// Inconsistent evidence (a scan with another UIDVALIDITY, or a UID listed twice) is an error,
    /// never silently merged.
    pub fn work_list(&self) -> Result<Vec<(String, u32, Vec<u32>)>> {
        let mut plan: std::collections::BTreeMap<String, (u32, Vec<u32>)> = self
            .snapshots()?
            .into_iter()
            .map(|(folder, validity, uids)| (folder, (validity, uids)))
            .collect();
        if self.has_table("scans")? {
            let mut stmt = self.0.prepare(
                "SELECT folder,validity,uids FROM scans ORDER BY folder,validity,generation",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (folder, validity, json) = row?;
                let uids: Vec<u32> = serde_json::from_str(&json)?;
                let entry = plan.entry(folder.clone()).or_insert((validity, Vec::new()));
                if entry.0 != validity {
                    bail!("scan UIDVALIDITY differs from the recorded plan for {folder:?}");
                }
                entry.1.extend(uids);
            }
        }
        let mut result = Vec::new();
        for (folder, (validity, uids)) in plan {
            let distinct: std::collections::BTreeSet<_> = uids.iter().collect();
            if distinct.len() != uids.len() {
                bail!("a UID appears twice in the durable plan for {folder:?}");
            }
            result.push((folder, validity, uids));
        }
        Ok(result)
    }

    /// Every UID the journal already knows for a folder and UIDVALIDITY, whatever its transfer
    /// state (planned, skipped, rejected, uncertain, accepted, confirmed): the original snapshot,
    /// every recorded scan and every transfer row. Discovery treats only UIDs outside this set as new.
    pub fn known_uids(
        &self,
        folder: &str,
        validity: u32,
    ) -> Result<std::collections::BTreeSet<u32>> {
        known_in(&self.0, folder, validity)
    }

    /// Highest `UIDNEXT` observed by a recorded scan of this folder, if any.
    pub fn last_scan_uidnext(&self, folder: &str, validity: u32) -> Result<Option<u32>> {
        if !self.has_table("scans")? {
            return Ok(None);
        }
        Ok(self.0.query_row(
            "SELECT MAX(observed_uidnext) FROM scans WHERE folder=?1 AND validity=?2",
            params![folder, validity],
            |r| r.get(0),
        )?)
    }

    /// Record one discovery scan atomically: the new UIDs and the `UIDNEXT` they were found under
    /// become durable together or not at all. Only schema 5 can record a scan. The scan is refused
    /// if the folder has no plan, another UIDVALIDITY, a UID the journal already knows, a UID at or
    /// above `observed_uidnext`, or a `UIDNEXT` lower than an earlier observation. Returns the
    /// scan's generation.
    pub fn record_scan(
        &mut self,
        folder: &str,
        validity: u32,
        observed_uidnext: u32,
        uids: &[u32],
    ) -> Result<u32> {
        if self.schema_version()? < SCHEMA_V5 {
            bail!("recording a scan requires a schema 5 journal");
        }
        if uids.is_empty() || uids.windows(2).any(|w| w[0] >= w[1]) {
            bail!("a scan must list at least one UID, ascending and without repeats");
        }
        if uids.iter().any(|u| *u == 0 || *u >= observed_uidnext) {
            bail!("a scan UID lies outside the observed UIDNEXT horizon");
        }
        let tx = self.0.transaction()?;
        let planned: Option<u32> = tx
            .query_row(
                "SELECT validity FROM snapshots WHERE folder=?1",
                [folder],
                |r| r.get(0),
            )
            .optional()?;
        // A folder added after the job began has no original snapshot; its first scan is its baseline.
        let planned = match planned {
            Some(v) => Some(v),
            None => tx
                .query_row(
                    "SELECT validity FROM scans WHERE folder=?1 ORDER BY generation LIMIT 1",
                    [folder],
                    |r| r.get(0),
                )
                .optional()?,
        };
        if planned != Some(validity) {
            bail!("scan UIDVALIDITY differs from the folder's recorded plan");
        }
        let known = known_in(&tx, folder, validity)?;
        if uids.iter().any(|u| known.contains(u)) {
            bail!("a scan UID is already known to the journal");
        }
        let (previous_next, generation): (Option<u32>, u32) = tx.query_row(
            "SELECT MAX(observed_uidnext), COALESCE(MAX(generation),0)+1 FROM scans WHERE folder=?1 AND validity=?2",
            params![folder, validity],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if previous_next.is_some_and(|p| observed_uidnext < p)
            || known.last().is_some_and(|k| *k >= observed_uidnext)
        {
            bail!("source UIDNEXT is lower than earlier evidence; refusing to record the scan");
        }
        tx.execute(
            "INSERT INTO scans (folder,validity,generation,observed_uidnext,uids,scanned_at) VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                folder,
                validity,
                generation,
                observed_uidnext,
                serde_json::to_string(uids)?,
                chrono::Utc::now().to_rfc3339()
            ],
        )?;
        crate::fault::point("scan_before_commit");
        tx.commit()?;
        crate::fault::point("scan_after_commit");
        Ok(generation)
    }

    /// UIDs of unresolved `uncertain` transfers in a folder (any UIDVALIDITY).
    pub fn uncertain_uids(&self, folder: &str) -> Result<Vec<u32>> {
        let mut stmt = self.0.prepare(
            "SELECT uid FROM transfers WHERE folder=?1 AND state='uncertain' ORDER BY uid",
        )?;
        let rows = stmt.query_map([folder], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Destination UIDVALIDITY values recorded by transfers of a folder.
    pub fn destination_validities(&self, folder: &str) -> Result<std::collections::BTreeSet<u32>> {
        let mut stmt = self.0.prepare(
            "SELECT DISTINCT destination_validity FROM transfers WHERE folder=?1 AND destination_validity IS NOT NULL",
        )?;
        let rows = stmt.query_map([folder], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Identity check used by every command that does not add folders: the journal must belong to
    /// this configuration, and (schema 5) the configured folder mappings must be exactly the recorded ones.
    pub fn check_binding(&self, expected: &str) -> Result<()> {
        self.check_binding_mode(expected, false).map(|_| ())
    }

    /// Identity check that may admit new folders. The account part of the binding (hosts, ports,
    /// users) must match exactly. Every recorded mapping must be in the configuration, unchanged;
    /// a recorded folder that is missing, renamed or mapped elsewhere, and a new mapping that
    /// reuses a recorded destination, are refused. Mappings the job does not record yet are
    /// returned when `allow_new`, and refused (naming them) otherwise. A schema-4 journal with
    /// `allow_new == false` is compared byte for byte, exactly as before schema 5 existed.
    pub fn check_binding_mode(
        &self,
        expected: &str,
        allow_new: bool,
    ) -> Result<Vec<(String, String)>> {
        let actual: String = self
            .0
            .query_row("SELECT binding FROM job WHERE id=1", [], |r| r.get(0))?;
        if !self.has_table("job_folders")? && !allow_new {
            if actual != expected {
                // Same accounts and every recorded folder, only more folders configured: say how to add them.
                if let Ok(new) = self.check_binding_mode(expected, true) {
                    if !new.is_empty() {
                        let names: Vec<_> = new.iter().map(|(s, _)| s.as_str()).collect();
                        bail!(
                            "the configuration lists folder(s) {names:?} that this job does not record; folder mappings of an existing job are immutable except through `migrate --incremental --add-new-folders`"
                        );
                    }
                }
                bail!("journal belongs to a different migration");
            }
            return Ok(Vec::new());
        }
        let parse = |text: &str| -> Result<serde_json::Value> {
            serde_json::from_str(text).context("binding is not valid JSON")
        };
        let (have, want) = (parse(&actual)?, parse(expected)?);
        if have["source"] != want["source"] || have["destination"] != want["destination"] {
            bail!("journal belongs to a different migration");
        }
        let configured: Vec<(String, String)> = want["folders"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|f| {
                        (
                            f["source"].as_str().unwrap_or_default().to_owned(),
                            f["destination"].as_str().unwrap_or_default().to_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let recorded = self.recorded_folders()?;
        let canon = |n: &str| {
            if n.eq_ignore_ascii_case("INBOX") {
                "INBOX".to_owned()
            } else {
                n.to_owned()
            }
        };
        for (rs, rd) in &recorded {
            match configured.iter().find(|(s, _)| s == rs) {
                None => bail!(
                    "folder {rs:?} is recorded in this job but missing from the configuration; folder mappings are immutable (removing or renaming a folder is refused)"
                ),
                Some((_, d)) if d != rd => bail!(
                    "folder {rs:?} is recorded as mapped to {rd:?} but the configuration maps it to {d:?}; folder mappings are immutable (remapping is refused)"
                ),
                Some(_) => {}
            }
        }
        let mut new = Vec::new();
        for (s, d) in &configured {
            if recorded.iter().any(|(rs, _)| rs == s) {
                continue;
            }
            if let Some((rs, _)) = recorded.iter().find(|(_, rd)| canon(rd) == canon(d)) {
                bail!(
                    "destination {d:?} is already used by recorded source folder {rs:?}; a conflicting folder mapping is refused"
                );
            }
            new.push((s.clone(), d.clone()));
        }
        if !new.is_empty() && !allow_new {
            let names: Vec<_> = new.iter().map(|(s, _)| s.as_str()).collect();
            bail!(
                "the configuration lists folder(s) {names:?} that this job does not record; folder mappings of an existing job are immutable except through `migrate --incremental --add-new-folders`"
            );
        }
        Ok(new)
    }

    /// The job's folder mappings: `job_folders` on schema 5 (the authority, including added
    /// folders), otherwise the mappings in the never-rewritten binding.
    pub fn recorded_folders(&self) -> Result<Vec<(String, String)>> {
        if self.has_table("job_folders")? {
            return Ok(self
                .job_folders()?
                .into_iter()
                .map(|(s, d, _)| (s, d))
                .collect());
        }
        self.binding_folders()
    }

    /// True for a folder whose plan consists only of scans (it was added after the job began).
    pub fn is_scan_only(&self, folder: &str) -> Result<bool> {
        if !self.has_table("scans")? {
            return Ok(false);
        }
        Ok(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM scans WHERE folder=?1) AND NOT EXISTS(SELECT 1 FROM snapshots WHERE folder=?1)",
            [folder],
            |r| r.get(0),
        )?)
    }

    /// Add a folder to an existing schema-5 job, atomically: its immutable mapping and its first
    /// scan (the full, consistent UID listing; the baseline that fixes its source UIDVALIDITY and
    /// UIDNEXT, empty if the folder is empty) become durable together or not at all. Refused if the
    /// source or destination is already recorded or the journal holds any evidence for the folder.
    /// No existing snapshot, scan or mapping is touched.
    pub fn add_folder(
        &mut self,
        source: &str,
        destination: &str,
        validity: u32,
        observed_uidnext: u32,
        uids: &[u32],
    ) -> Result<()> {
        if self.schema_version()? < SCHEMA_V5 {
            bail!("adding a folder requires a schema 5 journal");
        }
        if validity == 0 || observed_uidnext == 0 {
            bail!("a folder baseline needs a nonzero UIDVALIDITY and UIDNEXT");
        }
        if uids.windows(2).any(|w| w[0] >= w[1])
            || uids.iter().any(|u| *u == 0 || *u >= observed_uidnext)
        {
            bail!("a folder baseline must list ascending UIDs below UIDNEXT");
        }
        let tx = self.0.transaction()?;
        let canon = |n: &str| {
            if n.eq_ignore_ascii_case("INBOX") {
                "INBOX".to_owned()
            } else {
                n.to_owned()
            }
        };
        let mappings: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT source,destination FROM job_folders")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        if mappings.iter().any(|(s, _)| canon(s) == canon(source)) {
            bail!("folder {source:?} is already part of this job");
        }
        if mappings.iter().any(|(_, d)| canon(d) == canon(destination)) {
            bail!("destination {destination:?} is already used by another folder of this job");
        }
        let evidence: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM transfers WHERE folder=?1) OR EXISTS(SELECT 1 FROM snapshots WHERE folder=?1) OR EXISTS(SELECT 1 FROM scans WHERE folder=?1)",
            [source],
            |r| r.get(0),
        )?;
        if evidence {
            bail!("the journal already holds evidence for folder {source:?}; refusing to add it");
        }
        let now = chrono::Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO job_folders (source,destination,origin,added_at) VALUES (?1,?2,'added',?3)",
            params![source, destination, now],
        )?;
        tx.execute(
            "INSERT INTO scans (folder,validity,generation,observed_uidnext,uids,scanned_at) VALUES (?1,?2,1,?3,?4,?5)",
            params![
                source,
                validity,
                observed_uidnext,
                serde_json::to_string(uids)?,
                now
            ],
        )?;
        crate::fault::point("folder_add_before_commit");
        tx.commit()?;
        crate::fault::point("folder_add_after_commit");
        Ok(())
    }

    pub fn plan(&mut self, key: &MessageKey, body: &[u8]) -> Result<()> {
        crate::fault::point("before_plan");
        if key.uid == 0 || key.uid_validity == 0 {
            bail!("UID and UIDVALIDITY must be nonzero");
        }
        let hash = fingerprint(body);
        let tx = self.0.transaction()?;
        let old: Option<String> = tx
            .query_row(
                "SELECT fingerprint FROM transfers WHERE folder=?1 AND uid_validity=?2 AND uid=?3",
                params![key.folder, key.uid_validity, key.uid],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(old) = old {
            if old != hash {
                bail!("source content changed for an existing UID; refusing to replace evidence");
            }
        } else {
            let other: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM transfers WHERE folder=?1 AND uid_validity<>?2)",
                params![key.folder, key.uid_validity],
                |r| r.get(0),
            )?;
            if other {
                bail!("source UIDVALIDITY changed; re-planning required");
            }
            tx.execute(
                "INSERT INTO transfers (folder,uid_validity,uid,fingerprint,state) VALUES (?1,?2,?3,?4,'planned')",
                params![key.folder, key.uid_validity, key.uid, hash],
            )?;
        }
        tx.commit()?;
        crate::fault::point("after_plan");
        Ok(())
    }

    /// One FULL preparation commit; no externally visible operation precedes it.
    /// Legacy public transition helpers remain for compatibility and focused tests.
    pub(crate) fn prepare_append(
        &mut self,
        key: &MessageKey,
        body: &[u8],
        metadata: AppendMetadata<'_>,
    ) -> Result<Record> {
        self.prepare_append_fingerprint(key, &fingerprint(body), metadata)
    }

    /// The same single FULL preparation commit, for content whose SHA-256 was computed while
    /// streaming. Identical checks: a differing stored fingerprint refuses to replace evidence.
    pub(crate) fn prepare_append_fingerprint(
        &mut self,
        key: &MessageKey,
        hash: &str,
        metadata: AppendMetadata<'_>,
    ) -> Result<Record> {
        crate::fault::point("before_plan");
        if key.uid == 0
            || key.uid_validity == 0
            || metadata.baseline.0 == 0
            || metadata.baseline.1 == 0
        {
            bail!("invalid append identity or baseline");
        }
        let hash = hash.to_string();
        let tx = self.0.transaction()?;
        let old: Option<(String, String, Option<i64>)> = tx.query_row("SELECT fingerprint,state,date FROM transfers WHERE folder=?1 AND uid_validity=?2 AND uid=?3", params![key.folder,key.uid_validity,key.uid], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        if let Some((previous, state, date)) = &old {
            if previous != &hash {
                bail!("source content changed for an existing UID; refusing to replace evidence");
            }
            if state != "planned" {
                bail!(
                    "only a planned transfer can prepare an APPEND; uncertain transfers cannot be retried"
                );
            }
            if date.is_some_and(|date| date != metadata.date) {
                bail!("source INTERNALDATE changed since planning");
            }
        } else {
            let changed: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM transfers WHERE folder=?1 AND uid_validity<>?2)",
                params![key.folder, key.uid_validity],
                |r| r.get(0),
            )?;
            if changed {
                bail!("source UIDVALIDITY changed; re-planning required");
            }
            tx.execute("INSERT INTO transfers (folder,uid_validity,uid,fingerprint,state) VALUES (?1,?2,?3,?4,'planned')", params![key.folder,key.uid_validity,key.uid,hash])?;
        }
        crate::fault::point("after_plan");
        crate::fault::point("before_metadata");
        // Preserve frozen date/flags on a previously planned, definitely rejected attempt.
        if old.as_ref().is_none_or(|(_, _, date)| date.is_none()) {
            require_one(tx.execute("UPDATE transfers SET date=?4,flags=?5,omitted=?6 WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='planned' AND date IS NULL", params![key.folder,key.uid_validity,key.uid,metadata.date,serde_json::to_string(metadata.flags)?,serde_json::to_string(metadata.omitted)?])?)?;
        }
        crate::fault::point("after_metadata");
        crate::fault::point("before_baseline");
        require_one(tx.execute("UPDATE transfers SET baseline_validity=?4,baseline_next=?5 WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='planned'", params![key.folder,key.uid_validity,key.uid,metadata.baseline.0,metadata.baseline.1])?)?;
        crate::fault::point("after_baseline");
        crate::fault::point("before_begin_append");
        require_one(tx.execute("UPDATE transfers SET state='uncertain' WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='planned'", params![key.folder,key.uid_validity,key.uid])?)?;
        tx.execute("INSERT INTO append_attempts VALUES (?1,?2,?3,'prepared') ON CONFLICT(folder,validity,uid) DO UPDATE SET phase='prepared'", params![key.folder,key.uid_validity,key.uid])?;
        crate::fault::point("begin_append_before_commit");
        tx.commit()?;
        crate::fault::point("after_begin_append");
        self.record(key)?.context("prepared record missing")
    }

    /// Must commit successfully before any APPEND bytes may be sent.
    /// An uncertain record cannot begin another upload, even after restart.
    pub fn begin_append(&mut self, key: &MessageKey) -> Result<()> {
        crate::fault::point("before_begin_append");
        let tx = self.0.transaction()?;
        require_one(tx.execute("UPDATE transfers SET state='uncertain' WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='planned'", params![key.folder,key.uid_validity,key.uid])?)?;
        tx.execute("INSERT INTO append_attempts VALUES (?1,?2,?3,'prepared') ON CONFLICT(folder,validity,uid) DO UPDATE SET phase='prepared'", params![key.folder,key.uid_validity,key.uid])?;
        crate::fault::point("begin_append_before_commit");
        tx.commit()?;
        crate::fault::point("after_begin_append");
        Ok(())
    }

    /// FULL commit must succeed BEFORE the adapter sends any literal bytes.
    pub(crate) fn authorize_literal(&mut self, key: &MessageKey) -> Result<()> {
        crate::fault::point("before_authorize_literal");
        let tx = self.0.transaction()?;
        require_one(tx.execute("UPDATE append_attempts SET phase='literal_authorized' WHERE folder=?1 AND validity=?2 AND uid=?3 AND phase='prepared' AND EXISTS(SELECT 1 FROM transfers WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='uncertain')", params![key.folder,key.uid_validity,key.uid])?)?;
        crate::fault::point("authorize_literal_before_commit");
        tx.commit()?;
        crate::fault::point("after_authorize_literal");
        Ok(())
    }

    /// Uncertain transfers of a folder whose durable fence is still `prepared`: the process ended after the
    /// transfer was prepared but before any literal byte was authorized, so no message was stored. Records
    /// without a fence row (legacy journals) and records whose literal was authorized are never listed.
    pub fn prepared_uncertain_uids(&self, folder: &str) -> Result<Vec<(u32, u32)>> {
        let mut stmt = self.0.prepare(
            "SELECT t.uid_validity, t.uid FROM transfers t JOIN append_attempts a
               ON a.folder=t.folder AND a.validity=t.uid_validity AND a.uid=t.uid
             WHERE t.folder=?1 AND t.state='uncertain' AND t.destination_uid IS NULL AND a.phase='prepared'
             ORDER BY t.uid",
        )?;
        let rows = stmt.query_map([folder], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Absence of this new fence on legacy records is NOT evidence of no send.
    pub(crate) fn recover_not_sent(
        &mut self,
        key: &MessageKey,
        destination_validity: u32,
    ) -> Result<()> {
        self.recover_not_sent_with(
            key,
            destination_validity,
            "literal never authorized; operator recovery",
        )
    }

    /// Same transition as the `recover` command, recorded as an automatic recovery (`auto_recover_not_sent`).
    pub(crate) fn recover_not_sent_automatic(
        &mut self,
        key: &MessageKey,
        destination_validity: u32,
    ) -> Result<()> {
        self.recover_not_sent_with(
            key,
            destination_validity,
            "literal never authorized; automatic recovery (auto_recover_not_sent)",
        )
    }

    fn recover_not_sent_with(
        &mut self,
        key: &MessageKey,
        destination_validity: u32,
        evidence: &'static str,
    ) -> Result<()> {
        let tx = self.0.transaction()?;
        require_one(tx.execute("UPDATE transfers SET state='planned' WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='uncertain' AND destination_uid IS NULL AND baseline_validity=?4 AND EXISTS(SELECT 1 FROM append_attempts WHERE folder=?1 AND validity=?2 AND uid=?3 AND phase='prepared')", params![key.folder,key.uid_validity,key.uid,destination_validity])?).context("no durable proof that literal sending was never authorized; manual review required")?;
        tx.execute(
            "INSERT INTO recovery_events VALUES (?1,?2,?3,?4,?5)",
            params![
                key.folder,
                key.uid_validity,
                key.uid,
                chrono::Utc::now().to_rfc3339(),
                evidence
            ],
        )?;
        tx.execute(
            "DELETE FROM append_attempts WHERE folder=?1 AND validity=?2 AND uid=?3",
            params![key.folder, key.uid_validity, key.uid],
        )?;
        crate::fault::point("recovery_before_commit");
        tx.commit()?;
        crate::fault::point("after_recovery");
        Ok(())
    }

    /// Call only for a tagged success carrying valid APPENDUID evidence.
    pub fn acknowledge(&mut self, key: &MessageKey, validity: u32, uid: u32) -> Result<()> {
        if validity == 0 || uid == 0 {
            bail!("invalid destination APPENDUID");
        }
        crate::fault::point("before_acknowledge");
        let tx = self.0.transaction()?;
        let count = tx.execute(
            "UPDATE transfers SET state='accepted',destination_validity=?4,destination_uid=?5
             WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='uncertain'",
            params![key.folder, key.uid_validity, key.uid, validity, uid],
        )?;
        require_one(count)?;
        crate::fault::point("acknowledge_before_commit");
        tx.commit()?;
        crate::fault::point("after_acknowledge");
        Ok(())
    }

    /// The engine verifies date and flags before this content/identity transition.
    /// Identity must match the acknowledged destination, not merely a hash match.
    pub fn confirm_content(
        &mut self,
        key: &MessageKey,
        validity: u32,
        uid: u32,
        body: &[u8],
    ) -> Result<()> {
        self.confirm_content_fingerprint(key, validity, uid, &fingerprint(body))
    }

    /// Same transition with a fingerprint already computed (for example while streaming).
    /// The SQL still requires it to equal the stored fingerprint, so a digest that does not
    /// match the journaled content can never confirm.
    pub fn confirm_content_fingerprint(
        &mut self,
        key: &MessageKey,
        validity: u32,
        uid: u32,
        fingerprint: &str,
    ) -> Result<()> {
        self.confirm_verified(key, validity, uid, fingerprint, None)
    }

    /// The only transition that creates `confirmed`. It is reached only after a full SHA-256
    /// read-back, and on a schema-5 journal it appends the matching `full`/`ok` evidence event in
    /// the same transaction (so the observed size is durable exactly when the state is).
    pub fn confirm_verified(
        &mut self,
        key: &MessageKey,
        validity: u32,
        uid: u32,
        fingerprint: &str,
        size: Option<u64>,
    ) -> Result<()> {
        crate::fault::point("before_confirm");
        let evidence = self.evidence_ready()?;
        let tx = self.0.transaction()?;
        let count = tx.execute(
            "UPDATE transfers SET state='confirmed' WHERE folder=?1 AND uid_validity=?2 AND uid=?3
             AND state='accepted' AND destination_validity=?4 AND destination_uid=?5 AND fingerprint=?6",
            params![key.folder, key.uid_validity, key.uid, validity, uid, fingerprint],
        ).context("persist content verification")?;
        require_one(count)?;
        if evidence {
            insert_event(
                &tx,
                key,
                "full",
                "ok",
                size,
                "content, INTERNALDATE and flags matched; record confirmed",
                &chrono::Utc::now().to_rfc3339(),
            )?;
        }
        tx.commit()?;
        crate::fault::point("after_confirm");
        Ok(())
    }

    /// Persist the UID set once. Resumes retain it; new arrivals need a new job.
    pub fn snapshot(&mut self, folder: &str, validity: u32, uids: &[u32]) -> Result<Vec<u32>> {
        let changed: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM transfers WHERE folder=?1 AND uid_validity<>?2)",
            params![folder, validity],
            |r| r.get(0),
        )?;
        if changed {
            bail!("source UIDVALIDITY differs from existing journal evidence");
        }

        let old: Option<(u32, String)> = self
            .0
            .query_row(
                "SELECT validity,uids FROM snapshots WHERE folder=?1",
                [folder],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((old_validity, json)) = old {
            if old_validity != validity {
                bail!("source UIDVALIDITY changed for {folder:?}; refusing to reuse the snapshot");
            }
            return Ok(serde_json::from_str(&json)?);
        }
        // A folder that exists only as discovery scans has no original snapshot, and one must never
        // be invented for it: that would re-plan every message the scans already cover.
        if self.has_table("scans")? {
            let scanned: bool = self.0.query_row(
                "SELECT EXISTS(SELECT 1 FROM scans WHERE folder=?1)",
                [folder],
                |r| r.get(0),
            )?;
            if scanned {
                bail!(
                    "folder {folder:?} has discovery scans but no original snapshot; refusing to create one"
                );
            }
        }
        self.0.execute(
            "INSERT INTO snapshots VALUES (?1,?2,?3)",
            params![folder, validity, serde_json::to_string(uids)?],
        )?;
        Ok(uids.to_vec())
    }

    pub fn snapshots(&self) -> Result<Vec<(String, u32, Vec<u32>)>> {
        let mut stmt = self
            .0
            .prepare("SELECT folder,validity,uids FROM snapshots ORDER BY folder")?;
        let mut result = Vec::new();
        for row in stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (f, v, json) = row?;
            result.push((f, v, serde_json::from_str(&json)?));
        }
        Ok(result)
    }

    pub fn metadata(
        &mut self,
        key: &MessageKey,
        date: i64,
        flags: &[String],
        omitted: &[String],
        baseline: (u32, u32),
    ) -> Result<()> {
        crate::fault::point("before_metadata");
        let flags = serde_json::to_string(flags)?;
        let omitted = serde_json::to_string(omitted)?;
        let changed = self.0.execute(
            "UPDATE transfers SET date=?4,flags=?5,omitted=?6,baseline_validity=?7,baseline_next=?8
            WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='planned' AND date IS NULL",
            params![
                key.folder,
                key.uid_validity,
                key.uid,
                date,
                flags,
                omitted,
                baseline.0,
                baseline.1
            ],
        )?;
        if changed != 1 {
            bail!("metadata already frozen or transfer is not planned");
        }
        crate::fault::point("after_metadata");
        Ok(())
    }

    /// Only an upload not yet attempted may refresh its destination baseline.
    pub fn refresh_baseline(&mut self, key: &MessageKey, baseline: (u32, u32)) -> Result<()> {
        crate::fault::point("before_baseline");
        let result = require_one(self.0.execute("UPDATE transfers SET baseline_validity=?4,baseline_next=?5 WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='planned'",
            params![key.folder,key.uid_validity,key.uid,baseline.0,baseline.1])?);
        result?;
        crate::fault::point("after_baseline");
        Ok(())
    }

    pub fn record(&self, key: &MessageKey) -> Result<Option<Record>> {
        Ok(self.0.query_row(
            "SELECT folder,uid_validity,uid,fingerprint,state,destination_validity,destination_uid,date,flags,omitted,baseline_validity,baseline_next FROM transfers WHERE folder=?1 AND uid_validity=?2 AND uid=?3",
            params![key.folder,key.uid_validity,key.uid], read_record).optional()?)
    }

    pub fn records(&self) -> Result<Vec<Record>> {
        let mut stmt = self.0.prepare("SELECT folder,uid_validity,uid,fingerprint,state,destination_validity,destination_uid,date,flags,omitted,baseline_validity,baseline_next FROM transfers ORDER BY folder,uid")?;
        let rows = stmt.query_map([], read_record)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn resolve_attribution(&mut self, key: &MessageKey, validity: u32, uid: u32) -> Result<()> {
        let tx = self.0.transaction()?;
        let count = tx.execute("UPDATE transfers SET state='accepted',destination_validity=?4,destination_uid=?5 WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='uncertain'",params![key.folder,key.uid_validity,key.uid,validity,uid])?;
        require_one(count)?;
        tx.execute(
            "INSERT INTO resolutions VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                key.folder,
                key.uid_validity,
                key.uid,
                validity,
                uid,
                chrono::Utc::now().to_rfc3339()
            ],
        )?;
        crate::fault::point("resolution_before_commit");
        tx.commit()?;
        crate::fault::point("after_resolution");
        Ok(())
    }

    pub fn invalidate(&mut self, key: &MessageKey) -> Result<()> {
        crate::fault::point("before_invalidate");
        self.0.execute("UPDATE transfers SET state='accepted' WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='confirmed'",params![key.folder,key.uid_validity,key.uid])?;
        crate::fault::point("after_invalidate");
        Ok(())
    }

    /// Demote a `confirmed` record to `accepted` because a check observed a real problem, and
    /// append the evidence (level, result, observed size) in the same transaction on schema 5.
    /// Nothing is deleted and nothing is re-uploaded: the destination identity stays recorded.
    pub fn demote(
        &mut self,
        key: &MessageKey,
        level: &str,
        result: &str,
        detail: &str,
        size: Option<u64>,
    ) -> Result<()> {
        crate::fault::point("before_invalidate");
        let evidence = self.evidence_ready()?;
        let tx = self.0.transaction()?;
        tx.execute("UPDATE transfers SET state='accepted' WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='confirmed'",params![key.folder,key.uid_validity,key.uid])?;
        if evidence {
            insert_event(
                &tx,
                key,
                level,
                result,
                size,
                detail,
                &chrono::Utc::now().to_rfc3339(),
            )?;
        }
        tx.commit()?;
        crate::fault::point("after_invalidate");
        Ok(())
    }

    /// What this journal can hold for verification evidence: nothing (before schema 5), the
    /// current tables, or tables made by a pre-release development build that cannot record
    /// lightweight checks. Never fails on an incompatible file, so read-only reporting can describe it.
    pub fn evidence_state(&self) -> Result<EvidenceState> {
        if !self.has_table("verification_events")? {
            return Ok(EvidenceState::Absent);
        }
        let ddl: String = self.0.query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='verification_events'",
            [],
            |r| r.get(0),
        )?;
        Ok(if ddl.contains("'existence'") {
            EvidenceState::Current
        } else {
            EvidenceState::Incompatible
        })
    }

    /// True when this journal can hold verification evidence: schema 5 with the current table
    /// definition. A schema-5 journal made by a pre-release build (events limited to `full`) is an
    /// error, never silently treated as evidence-free.
    pub fn evidence_ready(&self) -> Result<bool> {
        if let Some(ready) = self.1.ready.get() {
            return Ok(ready);
        }
        let ready = match self.evidence_state()? {
            EvidenceState::Absent => false,
            EvidenceState::Current => true,
            EvidenceState::Incompatible => bail!(INCOMPATIBLE_EVIDENCE),
        };
        self.1.ready.set(Some(ready));
        Ok(ready)
    }

    /// Refuse, before any network or write, a journal whose evidence tables came from a pre-release
    /// development build.
    pub fn require_compatible_evidence(&self) -> Result<()> {
        if self.evidence_state()? == EvidenceState::Incompatible {
            bail!(INCOMPATIBLE_EVIDENCE);
        }
        Ok(())
    }

    /// Per folder: how many messages are confirmed, when the content of those was last proven by a
    /// full SHA-256 read-back (oldest and newest recorded), and how many have no recorded time at
    /// all. Read-only and valid on any schema; nothing is invented for older journals.
    pub fn verification_overview(&self) -> Result<VerificationOverview> {
        let state = self.evidence_state()?;
        let mut latest: std::collections::HashMap<(String, u32, u32), String> =
            std::collections::HashMap::new();
        if state == EvidenceState::Current {
            let mut stmt = self.0.prepare(
                "SELECT folder,validity,uid,observed_at FROM verification_events WHERE level='full' AND result='ok' ORDER BY rowid",
            )?;
            for row in stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, u32>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })? {
                let (f, v, u, at) = row?;
                latest.insert((f, v, u), at);
            }
        }
        // Status must describe any journal it can open; an unreadable binding only costs the list of
        // folders that have no confirmed message yet (the others are found from the transfers).
        let mut folders: std::collections::BTreeMap<String, FolderVerification> = self
            .recorded_folders()
            .unwrap_or_default()
            .into_iter()
            .map(|(source, _)| {
                (
                    source.clone(),
                    FolderVerification {
                        folder: source,
                        ..FolderVerification::default()
                    },
                )
            })
            .collect();
        let mut stmt = self
            .0
            .prepare("SELECT folder,uid_validity,uid FROM transfers WHERE state='confirmed'")?;
        for row in stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, u32>(2)?,
            ))
        })? {
            let (f, v, u) = row?;
            let entry = folders
                .entry(f.clone())
                .or_insert_with(|| FolderVerification {
                    folder: f.clone(),
                    ..FolderVerification::default()
                });
            entry.confirmed += 1;
            match latest.get(&(f, v, u)) {
                Some(at) => {
                    entry.full_verification_recorded += 1;
                    if entry
                        .oldest_full_verification
                        .as_ref()
                        .is_none_or(|o| at < o)
                    {
                        entry.oldest_full_verification = Some(at.clone());
                    }
                    if entry
                        .newest_full_verification
                        .as_ref()
                        .is_none_or(|n| at > n)
                    {
                        entry.newest_full_verification = Some(at.clone());
                    }
                }
                None => entry.full_verification_unknown += 1,
            }
        }
        let (evidence, note) = match state {
            EvidenceState::Absent => (
                "none",
                "this journal predates schema 5 and records no verification times: every confirmed message has an unknown last full verification",
            ),
            EvidenceState::Current => (
                "recorded",
                "times are the last recorded successful full SHA-256 read-backs; messages confirmed before schema 5 have no recorded time. A metadata or existence check is never counted here",
            ),
            EvidenceState::Incompatible => (
                "incompatible",
                "the evidence tables were made by a pre-release development build and are not read; every confirmed message is reported with an unknown last full verification",
            ),
        };
        Ok(VerificationOverview {
            evidence,
            note,
            folders: folders.into_values().collect(),
        })
    }

    /// A full-content check passed for an already-confirmed record. This renews evidence only; it
    /// changes no state. Buffered and written in batches (see `Evidence`).
    pub fn note_full_ok(
        &mut self,
        key: &MessageKey,
        size: Option<u64>,
        detail: &str,
    ) -> Result<()> {
        if !self.evidence_ready()? {
            return Ok(());
        }
        self.1.pending.push(PendingEvent {
            key: key.clone(),
            size,
            detail: detail.into(),
            observed_at: chrono::Utc::now().to_rfc3339(),
        });
        if self.1.pending.len() >= EVIDENCE_FLUSH_AT {
            self.flush_evidence()?;
        }
        Ok(())
    }

    /// Write buffered renewal evidence in one transaction.
    pub fn flush_evidence(&mut self) -> Result<()> {
        if self.1.pending.is_empty() {
            return Ok(());
        }
        let tx = self.0.transaction()?;
        for e in &self.1.pending {
            insert_event(&tx, &e.key, "full", "ok", e.size, &e.detail, &e.observed_at)?;
        }
        crate::fault::point("evidence_before_commit");
        tx.commit()?;
        crate::fault::point("evidence_after_commit");
        self.1.pending.clear();
        Ok(())
    }

    /// Latest successful full verification per message of one folder, from the event table. A
    /// message with no such event (anything confirmed before schema 5) is simply absent: its
    /// verification time is unknown and is never reconstructed.
    pub fn last_full_verifications(
        &self,
        folder: &str,
    ) -> Result<std::collections::HashMap<(u32, u32), FullVerification>> {
        let mut map = std::collections::HashMap::new();
        if !self.evidence_ready()? {
            return Ok(map);
        }
        let mut stmt = self.0.prepare(
            "SELECT validity,uid,observed_at,size FROM verification_events
             WHERE folder=?1 AND level='full' AND result='ok' ORDER BY rowid",
        )?;
        let rows = stmt.query_map([folder], |r| {
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<i64>>(3)?,
            ))
        })?;
        for row in rows {
            let (v, u, at, size) = row?;
            let size = size.and_then(|s| u64::try_from(s).ok());
            // A later event without a size (legacy path) must not erase a size learned earlier.
            let known = map.get(&(v, u)).and_then(|f: &FullVerification| f.size);
            map.insert(
                (v, u),
                FullVerification {
                    observed_at: at,
                    size: size.or(known),
                },
            );
        }
        Ok(map)
    }

    /// Records of one folder that are currently `confirmed` and have a destination identity.
    pub fn confirmed_records(&self, folder: &str, validity: u32) -> Result<Vec<Record>> {
        let mut stmt = self.0.prepare("SELECT folder,uid_validity,uid,fingerprint,state,destination_validity,destination_uid,date,flags,omitted,baseline_validity,baseline_next FROM transfers WHERE folder=?1 AND uid_validity=?2 AND state='confirmed' AND destination_uid IS NOT NULL ORDER BY uid")?;
        let rows = stmt.query_map(params![folder, validity], read_record)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Summarise one lightweight pass (counts and times only; per-message rows are written solely
    /// for problems). Nothing here can change a transfer state.
    pub fn record_history_run(&mut self, run: &HistoryRun<'_>) -> Result<()> {
        if !self.evidence_ready()? {
            return Ok(());
        }
        let tx = self.0.transaction()?;
        tx.execute(
            "INSERT INTO verification_runs (level,started_at,finished_at,checked,drift,problems) VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                run.level,
                run.started_at,
                chrono::Utc::now().to_rfc3339(),
                run.checked as i64,
                run.drift as i64,
                run.problems as i64
            ],
        )?;
        crate::fault::point("history_run_before_commit");
        tx.commit()?;
        crate::fault::point("history_run_after_commit");
        Ok(())
    }

    pub fn summary(&self) -> Result<Summary> {
        let mut result = Summary {
            report_version: 1,
            scope: "historical journal content evidence; no live or metadata verification",
            planned: 0,
            uncertain: 0,
            accepted: 0,
            confirmed: 0,
            skipped: 0,
            held: 0,
        };
        let mut stmt = self
            .0
            .prepare("SELECT state, count(*) FROM transfers GROUP BY state")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (state, count) = row?;
            let count = u64::try_from(count).context("invalid negative transfer count")?;
            match state.as_str() {
                "planned" => result.planned = count,
                "uncertain" => result.uncertain = count,
                "accepted" => result.accepted = count,
                "confirmed" => result.confirmed = count,
                _ => bail!("unknown journal state"),
            }
        }
        // Read-only status opens journals older than schema 4 without upgrading them.
        let has_events: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='operator_skip_events')",
            [],
            |r| r.get(0),
        )?;
        if has_events {
            let skipped: i64 = self.0.query_row(
                "SELECT count(*) FROM transfers t WHERE t.state='planned' AND t.destination_uid IS NULL AND (SELECT action FROM operator_skip_events e WHERE e.folder=t.folder AND e.validity=t.uid_validity AND e.uid=t.uid ORDER BY e.rowid DESC LIMIT 1)='skip'",
                [],
                |r| r.get(0),
            )?;
            result.skipped = u64::try_from(skipped).context("invalid skip count")?;
        }
        result.held = u64::try_from(self.held_events()?.len()).context("invalid hold count")?;
        Ok(result)
    }

    /// The operator's reason when this message is currently skipped, else None.
    /// A skip only has force while the record is still an unattributed planned
    /// transfer; it can never make any other state look skipped.
    pub fn active_skip(&self, key: &MessageKey) -> Result<Option<String>> {
        Ok(self
            .0
            .query_row(
                "SELECT e.reason FROM operator_skip_events e WHERE e.folder=?1 AND e.validity=?2 AND e.uid=?3 AND e.action='skip' AND e.rowid=(SELECT max(rowid) FROM operator_skip_events WHERE folder=?1 AND validity=?2 AND uid=?3) AND EXISTS(SELECT 1 FROM transfers t WHERE t.folder=?1 AND t.uid_validity=?2 AND t.uid=?3 AND t.state='planned' AND t.destination_uid IS NULL)",
                params![key.folder, key.uid_validity, key.uid],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Record an operator decision NOT to migrate a permanently rejected message.
    /// Refuses unless the transfer is a planned, unattributed record (a state only
    /// reachable when no APPEND is outstanding) with at least one durable tagged
    /// rejection. The message stays planned: a skip is evidence of intent, never
    /// of delivery, and it changes no transfer state.
    pub fn skip_rejected(&mut self, key: &MessageKey, reason: &str) -> Result<()> {
        let reason = checked_reason(reason)?;
        let has_holds = self.has_table("client_hold_events")?;
        let tx = self.0.transaction()?;
        let fingerprint: String = tx
            .query_row(
                "SELECT fingerprint FROM transfers WHERE folder=?1 AND uid_validity=?2 AND uid=?3 AND state='planned' AND destination_uid IS NULL",
                params![key.folder, key.uid_validity, key.uid],
                |r| r.get(0),
            )
            .optional()?
            .context("skip refused: only a planned, never-attributed transfer (not uncertain, accepted or confirmed) can be skipped")?;
        let rejection: Option<String> = tx
            .query_row(
                "SELECT evidence FROM append_rejections WHERE folder=?1 AND validity=?2 AND uid=?3 ORDER BY rowid DESC LIMIT 1",
                params![key.folder, key.uid_validity, key.uid],
                |r| r.get(0),
            )
            .optional()?;
        // A durable client-side duplicate hold is equally valid evidence for a skip. It never was a
        // server rejection and is recorded as what it is.
        let hold: Option<(String, String)> = if has_holds {
            tx.query_row(
                "SELECT kind||' '||reason, detail FROM client_hold_events WHERE folder=?1 AND validity=?2 AND uid=?3 ORDER BY rowid DESC LIMIT 1",
                params![key.folder, key.uid_validity, key.uid],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?
            .filter(|(kind, _)| kind.starts_with("hold "))
        } else {
            None
        };
        let evidence: String = match (rejection, hold) {
            (_, Some((what, detail))) => format!("client-side duplicate {what}: {detail}"),
            (Some(rejection), None) => rejection,
            (None, None) => bail!(
                "skip refused: no durable tagged APPEND rejection or client-side duplicate hold exists for this message"
            ),
        };
        let latest: Option<String> = tx
            .query_row(
                "SELECT action FROM operator_skip_events WHERE folder=?1 AND validity=?2 AND uid=?3 ORDER BY rowid DESC LIMIT 1",
                params![key.folder, key.uid_validity, key.uid],
                |r| r.get(0),
            )
            .optional()?;
        if latest.as_deref() == Some("skip") {
            bail!("message is already skipped");
        }
        tx.execute(
            "INSERT INTO operator_skip_events VALUES (?1,?2,?3,'skip',?4,?5,?6,?7)",
            params![
                key.folder,
                key.uid_validity,
                key.uid,
                chrono::Utc::now().to_rfc3339(),
                reason,
                fingerprint,
                evidence
            ],
        )?;
        crate::fault::point("skip_before_commit");
        tx.commit()?;
        crate::fault::point("after_skip");
        Ok(())
    }

    /// Reverse a skip so the message follows the normal path again. Audited.
    pub fn unskip(&mut self, key: &MessageKey, reason: &str) -> Result<()> {
        let reason = checked_reason(reason)?;
        let tx = self.0.transaction()?;
        let (action, fingerprint, evidence): (String, String, String) = tx
            .query_row(
                "SELECT action, fingerprint, rejection_evidence FROM operator_skip_events WHERE folder=?1 AND validity=?2 AND uid=?3 ORDER BY rowid DESC LIMIT 1",
                params![key.folder, key.uid_validity, key.uid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .context("message has no operator skip to reverse")?;
        if action != "skip" {
            bail!("message is not currently skipped");
        }
        tx.execute(
            "INSERT INTO operator_skip_events VALUES (?1,?2,?3,'unskip',?4,?5,?6,?7)",
            params![
                key.folder,
                key.uid_validity,
                key.uid,
                chrono::Utc::now().to_rfc3339(),
                reason,
                fingerprint,
                evidence
            ],
        )?;
        crate::fault::point("unskip_before_commit");
        tx.commit()?;
        crate::fault::point("after_unskip");
        Ok(())
    }
}

fn hold_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<HoldEvent> {
    Ok(HoldEvent {
        folder: r.get(0)?,
        uid_validity: r.get(1)?,
        uid: r.get(2)?,
        observed_at: r.get(3)?,
        kind: r.get(4)?,
        reason: r.get(5)?,
        fingerprint: r.get(6)?,
        detail: r.get(7)?,
    })
}

/// Hold detail is bounded, single-line text built from identifiers and counts, never message text.
fn bounded_detail(detail: &str) -> String {
    detail
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(1000)
        .collect()
}

/// Operator text is echoed in reports: bounded, non-empty, and free of control
/// characters so it cannot forge terminal output or log lines.
fn checked_reason(reason: &str) -> Result<&str> {
    let reason = reason.trim();
    if reason.is_empty() {
        bail!("a non-empty --reason is required");
    }
    if reason.chars().count() > 500 || reason.chars().any(char::is_control) {
        bail!("reason must be at most 500 characters with no control characters");
    }
    Ok(reason)
}

/// Path of a SQLite sidecar file (`-wal`, `-shm`) next to the journal.
fn sidecar(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    std::path::PathBuf::from(name)
}

fn percent_encode_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut out = String::new();
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Choose, verify and (when needed) switch the journal's storage mode. Runs only for write opens of an existing
/// file. Rules:
///  * WAL needs a SQLite without the WAL-reset bug and a filesystem that supports its shared-memory index;
///    otherwise the journal stays in (or the open refuses an already-WAL journal on) the safe configuration.
///  * An existing journal that holds data is backed up (verified, never overwritten) before the one-time switch.
///  * After any switch the connection is re-verified: WAL really on, `synchronous=FULL` really in force.
fn select_storage_mode(
    conn: &Connection,
    path: &Path,
    pref: JournalPref,
    backed_up: bool,
) -> Result<()> {
    let current: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    let is_wal = current.eq_ignore_ascii_case("wal");
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let suspect = directory_filesystem(dir);
    let version_ok = wal_safe_version(rusqlite::version_number());
    match (pref, is_wal) {
        (JournalPref::Auto, true) => {
            if !version_ok {
                bail!(
                    "this journal is in write-ahead-log mode but the linked SQLite {} predates the 3.51.3 fix for the WAL-reset bug; refusing to use it",
                    rusqlite::version()
                );
            }
            if let Some(fs) = suspect {
                bail!(
                    "this journal is in write-ahead-log mode but its directory is on a {fs} filesystem, where WAL durability cannot be guaranteed; move the state directory to a local filesystem (copy journal.sqlite3 together with any -wal file), or set journal_mode = \"rollback\" to convert it back"
                );
            }
        }
        (JournalPref::Auto, false) => {
            if !version_ok {
                eprintln!(
                    "WARNING: SQLite {} predates the 3.51.3 fix for the WAL-reset bug; the journal stays in rollback mode",
                    rusqlite::version()
                );
            } else if let Some(fs) = suspect {
                eprintln!(
                    "WARNING: the state directory is on a {fs} filesystem where WAL durability cannot be guaranteed; the journal stays in rollback mode"
                );
            } else {
                let has_data: bool =
                    conn.query_row("SELECT EXISTS(SELECT 1 FROM transfers)", [], |r| r.get(0))?;
                if has_data && !backed_up {
                    crate::fault::point("before_wal_backup");
                    backup_before_upgrade(conn, path, "prewal")?;
                    crate::fault::point("after_wal_backup");
                }
                crate::fault::point("before_wal_switch");
                let got: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
                crate::fault::point("after_wal_switch");
                if !got.eq_ignore_ascii_case("wal") {
                    eprintln!(
                        "WARNING: SQLite could not enable write-ahead logging here (mode stays {got}); the journal stays in rollback mode"
                    );
                }
            }
        }
        (JournalPref::Rollback, true) => {
            if has_other_data(conn)? && !backed_up {
                backup_before_upgrade(conn, path, "prerollback")?;
            }
            let got: String = conn.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
            if !got.eq_ignore_ascii_case("delete") {
                bail!(
                    "could not convert the journal back to rollback mode (it is now {got}); is another process using it?"
                );
            }
        }
        (JournalPref::Rollback, false) => {}
    }
    // Verify what is actually in force on THIS connection; never assume a pragma took effect.
    conn.pragma_update(None, "synchronous", "FULL")?;
    let synchronous: i64 = conn.pragma_query_value(None, "synchronous", |r| r.get(0))?;
    if synchronous != 2 {
        bail!("journal synchronous mode is {synchronous}, not FULL; refusing to continue");
    }
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if mode.eq_ignore_ascii_case("wal") {
        conn.pragma_update(None, "journal_size_limit", JOURNAL_SIZE_LIMIT)?;
    }
    Ok(())
}

fn has_other_data(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row("SELECT EXISTS(SELECT 1 FROM transfers)", [], |r| r.get(0))?)
}

/// SQLite online backup includes committed WAL pages. Publish without clobbering
/// even symlinks; failures stop migration before any schema change.
fn backup_before_upgrade(conn: &Connection, path: &Path, label: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temporary = tempfile::NamedTempFile::new_in(parent)?;
    let mut destination = Connection::open(temporary.path())?;
    {
        let backup = rusqlite::backup::Backup::new(conn, &mut destination)?;
        backup.run_to_completion(128, std::time::Duration::from_millis(10), None)?;
    }
    let integrity: String = destination.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if integrity != "ok" {
        bail!("pre-upgrade backup failed integrity check");
    }
    drop(destination);
    temporary.as_file().sync_all()?;
    let stem = path
        .file_name()
        .context("journal has no filename")?
        .to_string_lossy();
    let mut temporary = temporary;
    for suffix in 0..10000 {
        let name = if suffix == 0 {
            format!("{stem}.{label}.bak")
        } else {
            format!("{stem}.{label}.bak.{suffix}")
        };
        match temporary.persist_noclobber(parent.join(name)) {
            Ok(_) => {
                std::fs::File::open(parent)?.sync_all()?;
                return Ok(());
            }
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                temporary = error.file;
            }
            Err(error) => return Err(error.error.into()),
        }
    }
    bail!("too many pre-upgrade backups; refusing upgrade")
}

/// Union of the plan (snapshot and scans) and every transfer row for one folder and validity.
fn insert_event(
    conn: &Connection,
    key: &MessageKey,
    level: &str,
    result: &str,
    size: Option<u64>,
    detail: &str,
    observed_at: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO verification_events (folder,validity,uid,level,result,size,observed_at,detail) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            key.folder,
            key.uid_validity,
            key.uid,
            level,
            result,
            size.map(|s| s as i64),
            observed_at,
            detail
        ],
    )?;
    Ok(())
}

impl Drop for Journal {
    fn drop(&mut self) {
        // Best effort only; a failure here loses renewal evidence, never state.
        let _ = self.flush_evidence();
    }
}

fn known_in(
    conn: &Connection,
    folder: &str,
    validity: u32,
) -> Result<std::collections::BTreeSet<u32>> {
    let mut known = std::collections::BTreeSet::new();
    let mut lists: Vec<String> = Vec::new();
    let snapshot: Option<(u32, String)> = conn
        .query_row(
            "SELECT validity,uids FROM snapshots WHERE folder=?1",
            [folder],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((v, json)) = snapshot {
        if v != validity {
            bail!("source UIDVALIDITY differs from the recorded plan");
        }
        lists.push(json);
    }
    let has_scans: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='scans')",
        [],
        |r| r.get(0),
    )?;
    if has_scans {
        let mut stmt = conn.prepare("SELECT uids FROM scans WHERE folder=?1 AND validity=?2")?;
        for row in stmt.query_map(params![folder, validity], |r| r.get::<_, String>(0))? {
            lists.push(row?);
        }
    }
    for json in lists {
        known.extend(serde_json::from_str::<Vec<u32>>(&json)?);
    }
    let mut stmt = conn.prepare("SELECT uid FROM transfers WHERE folder=?1 AND uid_validity=?2")?;
    for row in stmt.query_map(params![folder, validity], |r| r.get::<_, u32>(0))? {
        known.insert(row?);
    }
    Ok(known)
}

pub fn fingerprint(body: &[u8]) -> String {
    format!("{:x}", Sha256::digest(body))
}

fn require_one(count: usize) -> Result<()> {
    if count != 1 {
        bail!("transfer transition rejected: missing record, wrong state or mismatching evidence");
    }
    Ok(())
}

fn read_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<Record> {
    fn list(r: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<Vec<String>>> {
        let value: Option<String> = r.get(index)?;
        value
            .map(|s| {
                serde_json::from_str(&s).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        index,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })
            })
            .transpose()
    }
    let dv: Option<u32> = r.get(5)?;
    let du: Option<u32> = r.get(6)?;
    let bv: Option<u32> = r.get(10)?;
    let bn: Option<u32> = r.get(11)?;
    Ok(Record {
        key: MessageKey {
            folder: r.get(0)?,
            uid_validity: r.get(1)?,
            uid: r.get(2)?,
        },
        hash: r.get(3)?,
        state: r.get(4)?,
        destination: dv.zip(du),
        date: r.get(7)?,
        flags: list(r, 8)?,
        omitted: list(r, 9)?.unwrap_or_default(),
        baseline: bv.zip(bn),
    })
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    fn prepared() -> (tempfile::TempDir, Journal, MessageKey) {
        let directory = tempfile::tempdir().unwrap();
        let mut journal =
            Journal::create(&directory.path().join("journal.sqlite3"), "binding").unwrap();
        let key = MessageKey {
            folder: "INBOX".into(),
            uid_validity: 7,
            uid: 1,
        };
        journal.plan(&key, b"body").unwrap();
        journal.metadata(&key, 100, &[], &[], (11, 1)).unwrap();
        journal.begin_append(&key).unwrap();
        (directory, journal, key)
    }
    #[test]
    fn recovery_requires_pre_literal_evidence_and_matching_destination_epoch() {
        let (_directory, mut journal, key) = prepared();
        assert!(journal.recover_not_sent(&key, 12).is_err());
        assert_eq!(journal.record(&key).unwrap().unwrap().state, "uncertain");
        journal.recover_not_sent(&key, 11).unwrap();
        assert_eq!(journal.record(&key).unwrap().unwrap().state, "planned");
        assert!(journal.recover_not_sent(&key, 11).is_err());
        journal.begin_append(&key).unwrap();
        journal.authorize_literal(&key).unwrap();
        assert!(journal.recover_not_sent(&key, 11).is_err());
        assert_eq!(journal.record(&key).unwrap().unwrap().state, "uncertain");
        assert_eq!(
            journal
                .0
                .query_row("SELECT count(*) FROM recovery_events", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
    }
    #[test]
    fn v2_upgrade_does_not_invent_unsent_evidence() {
        let (directory, journal, key) = prepared();
        journal
            .0
            .execute_batch(
                "DROP TABLE append_attempts; DROP TABLE recovery_events; PRAGMA user_version=2;",
            )
            .unwrap();
        drop(journal);
        let mut journal = Journal::open(&directory.path().join("journal.sqlite3")).unwrap();
        assert!(journal.recover_not_sent(&key, 11).is_err());
        assert_eq!(journal.record(&key).unwrap().unwrap().state, "uncertain");
        assert_eq!(
            journal
                .0
                .query_row("SELECT count(*) FROM append_attempts", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    #[test]
    fn failed_authorization_transaction_preserves_prepared_evidence() {
        let (_directory, mut journal, key) = prepared();
        journal.0.execute_batch("CREATE TRIGGER reject_authorization BEFORE UPDATE ON append_attempts BEGIN SELECT RAISE(ABORT, 'simulated journal write failure'); END;").unwrap();
        assert!(journal.authorize_literal(&key).is_err());
        assert_eq!(
            journal
                .0
                .query_row("SELECT phase FROM append_attempts", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            "prepared"
        );
        journal.recover_not_sent(&key, 11).unwrap();
    }
}

#[cfg(test)]
mod upgrade_backup_tests {
    use super::*;
    #[test]
    fn backup_includes_committed_pages_still_in_wal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite3");
        let mut journal = Journal::create(&path, "binding").unwrap();
        journal.0.execute_batch("DROP TABLE append_attempts; DROP TABLE recovery_events; PRAGMA user_version=2; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;").unwrap();
        let key = MessageKey {
            folder: "INBOX".into(),
            uid_validity: 7,
            uid: 9,
        };
        journal.plan(&key, b"committed only in WAL").unwrap();
        let upgraded = Journal::open(&path).unwrap();
        assert_eq!(
            upgraded.record(&key).unwrap().unwrap().hash,
            fingerprint(b"committed only in WAL")
        );
        let backup = Connection::open(dir.path().join("journal.sqlite3.v2.bak")).unwrap();
        assert_eq!(
            backup
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            backup
                .query_row("SELECT fingerprint FROM transfers", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            fingerprint(b"committed only in WAL")
        );
    }
    #[test]
    fn backup_is_consistent_private_and_never_overwrites_previous_evidence() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite3");
        let mut journal = Journal::create(&path, "binding").unwrap();
        let key = MessageKey {
            folder: "INBOX".into(),
            uid_validity: 7,
            uid: 1,
        };
        journal.plan(&key, b"preserved").unwrap();
        journal
            .0
            .execute_batch(
                "DROP TABLE append_attempts; DROP TABLE recovery_events; PRAGMA user_version=2;",
            )
            .unwrap();
        drop(journal);
        let first = dir.path().join("journal.sqlite3.v2.bak");
        std::fs::write(&first, b"existing backup must survive").unwrap();
        let journal = Journal::open(&path).unwrap();
        assert_eq!(
            journal.record(&key).unwrap().unwrap().hash,
            fingerprint(b"preserved")
        );
        assert_eq!(
            std::fs::read(first).unwrap(),
            b"existing backup must survive"
        );
        let saved = dir.path().join("journal.sqlite3.v2.bak.1");
        assert_eq!(
            std::fs::metadata(&saved).unwrap().permissions().mode() & 0o077,
            0
        );
        let backup = Connection::open(saved).unwrap();
        assert_eq!(
            backup
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            backup
                .query_row("SELECT fingerprint FROM transfers", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            fingerprint(b"preserved")
        );
        assert_eq!(
            backup
                .query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
    }
}

#[cfg(test)]
mod preparation_tests {
    use super::*;
    #[test]
    fn combined_preparation_freezes_metadata_and_never_resets_uncertainty() {
        let dir = tempfile::tempdir().unwrap();
        let mut journal = Journal::create(&dir.path().join("journal.sqlite3"), "binding").unwrap();
        let key = MessageKey {
            folder: "INBOX".into(),
            uid_validity: 5,
            uid: 1,
        };
        let metadata = || AppendMetadata {
            date: 123,
            flags: &[],
            omitted: &[],
            baseline: (8, 10),
        };
        let record = journal.prepare_append(&key, b"body", metadata()).unwrap();
        assert_eq!(record.state, "uncertain");
        assert_eq!(record.date, Some(123));
        assert_eq!(record.baseline, Some((8, 10)));
        assert_eq!(
            journal
                .0
                .pragma_query_value(None, "synchronous", |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert!(journal.prepare_append(&key, b"body", metadata()).is_err());
        journal.authorize_literal(&key).unwrap();
        assert!(
            journal
                .prepare_append(&key, b"different", metadata())
                .is_err()
        );
        assert_eq!(
            journal.record(&key).unwrap().unwrap().hash,
            fingerprint(b"body")
        );
    }
}

#[cfg(test)]
mod skip_tests {
    use super::*;
    use crate::transport::AppendRejection;

    fn fixture() -> (tempfile::TempDir, Journal, MessageKey) {
        let dir = tempfile::tempdir().unwrap();
        let mut journal = Journal::create(&dir.path().join("journal.sqlite3"), "b").unwrap();
        let key = MessageKey {
            folder: "INBOX".into(),
            uid_validity: 7,
            uid: 3,
        };
        journal.plan(&key, b"body").unwrap();
        (dir, journal, key)
    }
    fn prepare(journal: &mut Journal, key: &MessageKey) {
        journal
            .prepare_append(
                key,
                b"body",
                AppendMetadata {
                    date: 1,
                    flags: &[],
                    omitted: &[],
                    baseline: (9, 1),
                },
            )
            .unwrap();
    }
    fn reject(journal: &mut Journal, key: &MessageKey) {
        prepare(journal, key);
        journal
            .reject_append(
                key,
                &AppendRejection {
                    code: "CANNOT",
                    status: "NO",
                },
            )
            .unwrap();
    }

    #[test]
    fn skip_requires_prior_rejection_evidence_and_a_clean_reason() {
        let (_dir, mut journal, key) = fixture();
        assert!(journal.skip_rejected(&key, "why").is_err());
        reject(&mut journal, &key);
        for bad in ["", "   ", "line\nbreak", "esc\u{1b}[31m", &"x".repeat(501)] {
            assert!(journal.skip_rejected(&key, bad).is_err(), "{bad:?}");
        }
        assert_eq!(journal.active_skip(&key).unwrap(), None);
        journal.skip_rejected(&key, "ticket 7").unwrap();
        assert_eq!(
            journal.active_skip(&key).unwrap().as_deref(),
            Some("ticket 7")
        );
        assert!(journal.skip_rejected(&key, "again").is_err(), "double skip");
        let summary = journal.summary().unwrap();
        assert_eq!(
            (summary.skipped, summary.planned, summary.confirmed),
            (1, 1, 0)
        );
    }

    #[test]
    fn skip_never_applies_to_uncertain_or_attributed_transfers() {
        let (_dir, mut journal, key) = fixture();
        reject(&mut journal, &key);
        // A later attempt makes the record uncertain: a skip must be refused.
        prepare(&mut journal, &key);
        assert!(journal.skip_rejected(&key, "no").is_err());
        journal.authorize_literal(&key).unwrap();
        assert!(journal.skip_rejected(&key, "no").is_err());
        journal.acknowledge(&key, 9, 5).unwrap();
        assert!(journal.skip_rejected(&key, "no").is_err());
        assert_eq!(journal.summary().unwrap().skipped, 0);
    }

    #[test]
    fn a_skip_loses_force_if_the_transfer_leaves_planned_and_unskip_is_audited() {
        let (_dir, mut journal, key) = fixture();
        reject(&mut journal, &key);
        journal.skip_rejected(&key, "first").unwrap();
        journal.unskip(&key, "provider fixed").unwrap();
        assert_eq!(journal.active_skip(&key).unwrap(), None);
        assert!(journal.unskip(&key, "twice").is_err());
        journal.skip_rejected(&key, "second").unwrap();
        // Defense in depth: even a stale skip cannot hide an uncertain transfer.
        journal
            .0
            .execute("UPDATE transfers SET state='uncertain'", [])
            .unwrap();
        assert_eq!(journal.active_skip(&key).unwrap(), None);
        let actions: Vec<String> = journal
            .0
            .prepare("SELECT action FROM operator_skip_events ORDER BY rowid")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(actions, ["skip", "unskip", "skip"]);
    }

    #[test]
    fn schema_three_upgrades_additively_to_four_with_a_backup_and_status_reads_old_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite3");
        let mut journal = Journal::create(&path, "b").unwrap();
        let key = MessageKey {
            folder: "INBOX".into(),
            uid_validity: 7,
            uid: 3,
        };
        journal.plan(&key, b"body").unwrap();
        journal
            .0
            .execute_batch("DROP TABLE operator_skip_events; PRAGMA user_version=3;")
            .unwrap();
        drop(journal);
        // Offline status must read a schema-3 journal without upgrading it.
        let old = Journal::open_read_only(&path).unwrap();
        assert_eq!(old.summary().unwrap().skipped, 0);
        drop(old);
        let version = |p: &Path| -> i64 {
            Connection::open(p)
                .unwrap()
                .pragma_query_value(None, "user_version", |r| r.get(0))
                .unwrap()
        };
        assert_eq!(version(&path), 3);
        let upgraded = Journal::open(&path).unwrap();
        assert_eq!(version(&path), 4);
        assert_eq!(version(&dir.path().join("journal.sqlite3.v3.bak")), 3);
        assert_eq!(
            upgraded.record(&key).unwrap().unwrap().hash,
            fingerprint(b"body")
        );
    }

    const JSON_BINDING: &str = r#"{"source":["h","993","u"],"destination":["h","993","u"],"folders":[{"source":"INBOX","destination":"INBOX"}]}"#;

    fn key_for(uid: u32) -> MessageKey {
        MessageKey {
            folder: "INBOX".into(),
            uid_validity: 7,
            uid,
        }
    }

    /// A schema-5 journal whose folder holds a message in every historical state.
    fn every_state() -> (tempfile::TempDir, std::path::PathBuf, Journal) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite3");
        drop(Journal::create(&path, JSON_BINDING).unwrap());
        let mut j = Journal::open(&path).unwrap();
        j.snapshot("INBOX", 7, &[1, 2, 3, 4, 5, 6, 8]).unwrap();
        // 1: planned, never attempted
        j.plan(&key_for(1), b"body").unwrap();
        // 2: rejected and operator-skipped (still 'planned')
        j.plan(&key_for(2), b"body").unwrap();
        reject(&mut j, &key_for(2));
        j.skip_rejected(&key_for(2), "ticket").unwrap();
        // 3: rejected, not skipped (still 'planned')
        j.plan(&key_for(3), b"body").unwrap();
        reject(&mut j, &key_for(3));
        // 4: uncertain
        j.plan(&key_for(4), b"body").unwrap();
        prepare(&mut j, &key_for(4));
        // 5: accepted
        j.plan(&key_for(5), b"body").unwrap();
        prepare(&mut j, &key_for(5));
        j.acknowledge(&key_for(5), 9, 105).unwrap();
        // 6: confirmed
        j.plan(&key_for(6), b"body").unwrap();
        prepare(&mut j, &key_for(6));
        j.acknowledge(&key_for(6), 9, 106).unwrap();
        j.confirm_content(&key_for(6), 9, 106, b"body").unwrap();
        // 8 is only in the snapshot (no transfer row). UID 7 was never in anything.
        assert!(j.upgrade_to_v5(&path).unwrap());
        (dir, path, j)
    }

    #[test]
    fn known_uids_covers_every_state_so_nothing_is_rediscovered() {
        let (_dir, _path, mut j) = every_state();
        let states: Vec<String> = [1, 2, 3, 4, 5, 6]
            .iter()
            .map(|u| j.record(&key_for(*u)).unwrap().unwrap().state)
            .collect();
        assert_eq!(
            states,
            [
                "planned",
                "planned",
                "planned",
                "uncertain",
                "accepted",
                "confirmed"
            ]
        );
        assert!(j.active_skip(&key_for(2)).unwrap().is_some());
        let expected: std::collections::BTreeSet<u32> = [1, 2, 3, 4, 5, 6, 8].into();
        assert_eq!(j.known_uids("INBOX", 7).unwrap(), expected);
        // 7 is genuinely new; every known UID, in every state, is refused as a "new" UID.
        for known in [1, 2, 3, 4, 5, 6, 8] {
            assert!(
                j.record_scan("INBOX", 7, 20, &[known]).is_err(),
                "UID {known}"
            );
        }
        assert_eq!(j.record_scan("INBOX", 7, 20, &[7, 10]).unwrap(), 1);
        assert_eq!(j.record_scan("INBOX", 7, 25, &[21]).unwrap(), 2);
        let all: std::collections::BTreeSet<u32> = [1, 2, 3, 4, 5, 6, 7, 8, 10, 21].into();
        assert_eq!(j.known_uids("INBOX", 7).unwrap(), all);
        // The original snapshot is untouched and the plan is snapshot first, then scans in order.
        assert_eq!(j.snapshots().unwrap()[0].2, vec![1, 2, 3, 4, 5, 6, 8]);
        assert_eq!(
            j.work_list().unwrap()[0].2,
            vec![1, 2, 3, 4, 5, 6, 8, 7, 10, 21]
        );
    }

    #[test]
    fn a_scan_is_validated_and_all_or_nothing() {
        let (_dir, _path, mut j) = every_state();
        let before = j.work_list().unwrap();
        for (validity, next, uids) in [
            (7, 20, vec![]),       // nothing to record
            (7, 20, vec![12, 11]), // not ascending
            (7, 20, vec![11, 11]), // repeated
            (7, 20, vec![0]),      // UID zero
            (7, 20, vec![20]),     // at the horizon
            (7, 20, vec![9, 25]),  // one inside, one beyond: all-or-nothing
            (8, 20, vec![9]),      // another UIDVALIDITY
        ] {
            assert!(
                j.record_scan("INBOX", validity, next, &uids).is_err(),
                "{validity} {next} {uids:?}"
            );
        }
        assert!(
            j.record_scan("OTHER", 7, 20, &[9]).is_err(),
            "no recorded plan for the folder"
        );
        // UIDNEXT below a known UID, and below an earlier observation, is refused.
        assert!(j.record_scan("INBOX", 7, 8, &[7]).is_err());
        j.record_scan("INBOX", 7, 30, &[11]).unwrap();
        assert!(j.record_scan("INBOX", 7, 29, &[12]).is_err());
        assert_eq!(j.last_scan_uidnext("INBOX", 7).unwrap(), Some(30));
        let mut expected = before;
        expected[0].2.push(11);
        assert_eq!(
            j.work_list().unwrap(),
            expected,
            "only the one valid scan exists"
        );
        // A schema-4 journal cannot record scans.
        let dir = tempfile::tempdir().unwrap();
        let p4 = dir.path().join("journal.sqlite3");
        drop(Journal::create(&p4, JSON_BINDING).unwrap());
        let mut v4 = Journal::open(&p4).unwrap();
        v4.snapshot("INBOX", 7, &[1]).unwrap();
        assert!(v4.record_scan("INBOX", 7, 9, &[2]).is_err());
        assert_eq!(v4.last_scan_uidnext("INBOX", 7).unwrap(), None);
    }

    #[test]
    fn a_scan_only_folder_never_gets_an_original_snapshot() {
        let (_dir, path, mut j) = every_state();
        // Simulate what a later phase will create: a folder known only through scans.
        let conn = Connection::open(&path).unwrap();
        conn.execute("INSERT INTO scans VALUES ('ADDED',3,1,5,'[1,2]','t')", [])
            .unwrap();
        assert!(j.snapshot("ADDED", 3, &[1, 2, 3]).is_err());
        assert!(j.snapshot("ADDED", 4, &[9]).is_err());
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM snapshots WHERE folder='ADDED'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "no snapshot may have been created");
        // An ordinary folder is unaffected.
        assert_eq!(j.snapshot("INBOX", 7, &[99]).unwrap()[0], 1);
    }

    #[test]
    fn uncertain_uids_and_destination_epochs_are_reported_per_folder() {
        let (_dir, _path, j) = every_state();
        assert_eq!(j.uncertain_uids("INBOX").unwrap(), vec![4]);
        assert!(j.uncertain_uids("OTHER").unwrap().is_empty());
        assert_eq!(j.destination_validities("INBOX").unwrap(), [9].into());
        assert!(j.destination_validities("OTHER").unwrap().is_empty());
    }
}

#[cfg(test)]
mod auto_recovery_tests {
    use super::*;
    fn key(uid: u32) -> MessageKey {
        MessageKey {
            folder: "INBOX".into(),
            uid_validity: 5,
            uid,
        }
    }
    fn metadata() -> AppendMetadata<'static> {
        AppendMetadata {
            date: 123,
            flags: &[],
            omitted: &[],
            baseline: (8, 10),
        }
    }
    #[test]
    fn only_a_prepared_fence_is_listed_and_automatic_recovery_is_audited_as_automatic() {
        let dir = tempfile::tempdir().unwrap();
        let mut journal = Journal::create(&dir.path().join("journal.sqlite3"), "binding").unwrap();
        journal.prepare_append(&key(1), b"one", metadata()).unwrap();
        journal.prepare_append(&key(2), b"two", metadata()).unwrap();
        journal.authorize_literal(&key(2)).unwrap();
        assert_eq!(
            journal.prepared_uncertain_uids("INBOX").unwrap(),
            vec![(5, 1)]
        );
        assert!(journal.prepared_uncertain_uids("Other").unwrap().is_empty());
        // The authorized literal can never be recovered automatically, even if asked to.
        assert!(journal.recover_not_sent_automatic(&key(2), 8).is_err());
        assert_eq!(journal.record(&key(2)).unwrap().unwrap().state, "uncertain");
        // A different destination epoch is refused too.
        assert!(journal.recover_not_sent_automatic(&key(1), 9).is_err());
        assert_eq!(journal.record(&key(1)).unwrap().unwrap().state, "uncertain");
        journal.recover_not_sent_automatic(&key(1), 8).unwrap();
        assert_eq!(journal.record(&key(1)).unwrap().unwrap().state, "planned");
        assert!(journal.prepared_uncertain_uids("INBOX").unwrap().is_empty());
        let evidence: Vec<String> = journal
            .0
            .prepare("SELECT evidence FROM recovery_events")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(evidence.len(), 1);
        assert!(evidence[0].contains("automatic recovery"));
    }
    #[test]
    fn manual_recovery_keeps_its_original_evidence_text() {
        let dir = tempfile::tempdir().unwrap();
        let mut journal = Journal::create(&dir.path().join("journal.sqlite3"), "binding").unwrap();
        journal.prepare_append(&key(1), b"one", metadata()).unwrap();
        journal.recover_not_sent(&key(1), 8).unwrap();
        let evidence: String = journal
            .0
            .query_row("SELECT evidence FROM recovery_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(evidence, "literal never authorized; operator recovery");
    }
}
