//! Prunes Arti's directory database, before it is kept, to what lets Arti
//! start warm: one consensus, the microdescriptors it lists, the authority
//! certificates still in force, and nothing that reveals when the
//! application last ran. `docs/STATE.md` describes the steps and why each
//! is safe.
//!
//! The pruning works on a copy SQLite makes of the database, never on the
//! database Arti writes, so it can run while Arti does.

use std::path::Path;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};

/// How long SQLite may take for the statements of one copy or one pruning,
/// which take a moment. A database crafted to keep it busy forever is
/// given up on.
const LONGEST: Duration = Duration::from_secs(120);

/// The tables of Arti's directory database whose contents have been
/// reviewed, each with its columns, as `tor-dirmgr` 0.49 writes them. A
/// database with any other table, or column, is not kept: what it holds
/// has not been judged.
const REVIEWED: &[(&str, &[&str])] = &[
    ("TorSchemaMeta", &["name", "version", "readable_by"]),
    (
        "ExtDocs",
        &["digest", "created", "expires", "type", "filename"],
    ),
    ("Microdescs", &["sha256_digest", "last_listed", "contents"]),
    (
        "Authcerts",
        &["id_digest", "sk_digest", "published", "expires", "contents"],
    ),
    (
        "Consensuses",
        &[
            "valid_after",
            "fresh_until",
            "valid_until",
            "flavor",
            "pending",
            "sha3_of_signed_part",
            "digest",
        ],
    ),
    ("RouterDescs", &["sha1_digest", "published", "contents"]),
    (
        "BridgeDescs",
        &["bridge_line", "fetched", "until", "contents"],
    ),
    ("ProtocolStatus", &["zero", "date", "statuses"]),
];

/// The name of the database file in Arti's cache folder.
pub(crate) const DATABASE: &str = "dir.sqlite3";

/// The folder of the documents the database refers to.
pub(crate) const DOCUMENTS: &str = "dir_blobs";

/// What is kept of the directory.
pub(crate) struct Pruned {
    /// The compact copy of the database.
    pub(crate) database: Vec<u8>,
    /// The file name of the one consensus document kept.
    pub(crate) document: String,
}

/// Prunes a copy of the database in `cache`, Arti's cache folder, and makes
/// a compact copy of the result there under `copy_name`, as `docs/STATE.md`
/// describes.
///
/// The database itself is only read, as of one moment, the way SQLite
/// reads while another connection writes. Returns `None` if there is no
/// consensus worth keeping or anything fails; the directory is then not
/// kept at all.
///
/// The database may have been unsealed from a kept state, which anyone who
/// can write the user's files could have crafted. SQLite is therefore told
/// to trust nothing its schema says, runs none of its triggers, reads none
/// of its views, and is given a time limit. No statement is built from
/// anything the database holds.
pub(crate) fn prune(cache: &Path, copy_name: &str) -> Option<Pruned> {
    let snapshot = cache.join(format!("{copy_name}.snapshot"));
    let copy = cache.join(copy_name);
    let pruned = snapshot_of(&cache.join(DATABASE), &snapshot).and_then(|()| {
        let connection =
            Connection::open_with_flags(&snapshot, OpenFlags::SQLITE_OPEN_READ_WRITE).ok()?;
        defend(&connection)?;
        // The copy belongs to this call and is gone when it returns, so no
        // journal to undo changes needs to be written beside it.
        connection
            .execute_batch("PRAGMA journal_mode = MEMORY; PRAGMA temp_store = MEMORY;")
            .ok()?;
        within(&connection, LONGEST, || prune_open(&connection, &copy)).flatten()
    });
    // Both copies hold the directory, the first with every date in it. If
    // the folder is on a disk, they are overwritten before being removed.
    let on_disk = !crate::working_dir::in_memory(cache);
    remove(&snapshot, on_disk);
    let database = std::fs::read(&copy).ok();
    remove(&copy, on_disk);
    let document = pruned?;
    // A document name must be a plain file name.
    if !is_plain_name(&document) {
        return None;
    }
    Some(Pruned {
        database: database?,
        document,
    })
}

/// Removes the copy at `path`, overwriting it first if it is `on_disk`.
fn remove(path: &Path, on_disk: bool) {
    if on_disk && let Ok(mut file) = std::fs::File::options().write(true).open(path) {
        super::overwrite(&mut file);
    }
    let _ = std::fs::remove_file(path);
}

/// Copies the database at `live` to `snapshot` as it stands at one moment,
/// opened read-only.
fn snapshot_of(live: &Path, snapshot: &Path) -> Option<()> {
    let connection = Connection::open_with_flags(live, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    defend(&connection)?;
    let snapshot = snapshot.to_str()?;
    within(&connection, LONGEST, || {
        connection.execute("VACUUM INTO ?1", params![snapshot]).ok()
    })??;
    Some(())
}

/// Has SQLite take nothing on trust from the database `connection` is open
/// on: no function or virtual table its schema names is run, none of its
/// triggers fire, none of its views are read, and statements that reach
/// beneath the database's own structure are refused.
fn defend(connection: &Connection) -> Option<()> {
    for (setting, on) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
    ] {
        if connection.set_db_config(setting, on).ok()? != on {
            return None;
        }
    }
    Some(())
}

/// Runs `work`, the statements of `connection`, and interrupts whichever is
/// running once `longest` has passed, which then fails.
///
/// SQLite forgets an interrupt that comes while no statement runs, so once
/// the time is up it is repeated until `work` returns: a statement that
/// starts later is interrupted too. Returns `None`, and runs nothing, if
/// the system gives no thread to watch the time with: nothing runs without
/// its limit.
fn within<T>(connection: &Connection, longest: Duration, work: impl FnOnce() -> T) -> Option<T> {
    use std::sync::mpsc::RecvTimeoutError;
    let stop = connection.get_interrupt_handle();
    let (done, waiting) = std::sync::mpsc::channel::<()>();
    let watching = std::thread::Builder::new().spawn(move || {
        if waiting.recv_timeout(longest) != Err(RecvTimeoutError::Timeout) {
            return;
        }
        loop {
            stop.interrupt();
            if waiting.recv_timeout(Duration::from_millis(10)) != Err(RecvTimeoutError::Timeout) {
                return;
            }
        }
    });
    let watching = watching.ok()?;
    let worked = work();
    drop(done);
    let _ = watching.join();
    Some(worked)
}

/// Returns whether `name` is a file name that cannot lead elsewhere on any
/// system.
///
/// It must consist of letters, digits, `_`, `-` and `.`, be no longer than
/// a file name may be, not start with a dot, which would hide it, nor end
/// with one, which Windows drops, and not be a name Windows reserves for a
/// device in any folder. The rule is the same on every system, so a name
/// that is valid on one is valid on all.
pub(crate) fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        && !is_device_name(name)
}

/// Returns whether Windows treats `name` as a device rather than a file,
/// judged by the part before its first dot, in either case, so with any
/// extension or none.
fn is_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let numbered = |device: &str| {
        stem.len() == 4
            && stem.is_char_boundary(3)
            && stem[..3].eq_ignore_ascii_case(device)
            && stem.as_bytes()[3].is_ascii_digit()
    };
    ["con", "prn", "aux", "nul"]
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device))
        || numbered("com")
        || numbered("lpt")
}

fn prune_open(connection: &Connection, copy: &Path) -> Option<String> {
    // 1. The newest microdescriptor consensus that is not pending and that
    //    Arti would still use: up to three days after it stops being valid.
    let kept: Option<(i64, String, String)> = connection
        .query_row(
            "SELECT rowid, valid_after, digest FROM Consensuses
             WHERE flavor = 'microdesc' AND pending = 0
               AND datetime(valid_until, '+3 days') > datetime('now')
             ORDER BY valid_until DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .ok()?;
    let (row, valid_after, digest) = kept?;
    if !reviewed(connection).ok()? {
        return None;
    }
    let document: String = connection
        .query_row(
            "SELECT filename FROM ExtDocs WHERE digest = ?1",
            params![digest],
            |found| found.get(0),
        )
        .ok()?;
    connection.execute_batch("BEGIN IMMEDIATE").ok()?;
    let steps = || -> rusqlite::Result<()> {
        connection.execute("DELETE FROM Consensuses WHERE rowid != ?1", params![row])?;
        // 2. Only the kept consensus's document, dated by the consensus.
        connection.execute("DELETE FROM ExtDocs WHERE digest != ?1", params![digest])?;
        connection.execute(
            "UPDATE ExtDocs SET created = ?1 WHERE digest = ?2",
            params![valid_after, digest],
        )?;
        // 3. The microdescriptors the kept consensus lists, which Arti
        //    marked with its valid_after when it took the consensus. Those
        //    that a newer consensus Arti was still fetching also lists are
        //    marked with that consensus's later hour, which is not kept.
        connection.execute(
            "DELETE FROM Microdescs WHERE last_listed < ?1",
            params![valid_after],
        )?;
        connection.execute(
            "UPDATE Microdescs SET last_listed = ?1",
            params![valid_after],
        )?;
        // 4. Authority certificates still in force.
        connection.execute(
            "DELETE FROM Authcerts WHERE datetime(expires) < datetime('now')",
            [],
        )?;
        // 5. Descriptors this crate's Arti does not use.
        for table in ["RouterDescs", "BridgeDescs"] {
            if has_table(connection, table)? {
                connection.execute(&format!("DELETE FROM {table}"), [])?;
            }
        }
        // 6. The protocol status, which Arti dates by the newest consensus
        //    it has checked, whether usable yet or not.
        if has_table(connection, "ProtocolStatus")? {
            connection.execute("UPDATE ProtocolStatus SET date = ?1", params![valid_after])?;
        }
        Ok(())
    };
    if steps().is_err() {
        let _ = connection.execute_batch("ROLLBACK");
        return None;
    }
    connection.execute_batch("COMMIT").ok()?;
    // TorSchemaMeta stays as it is.
    // 7. A compact copy, with nothing left of the deleted rows.
    connection
        .execute("VACUUM INTO ?1", params![copy.to_str()?])
        .ok()?;
    Some(document)
}

/// Returns whether every table of the database is one of [`REVIEWED`],
/// with none but its reviewed columns.
fn reviewed(connection: &Connection) -> rusqlite::Result<bool> {
    // Arti's schema has no trigger or view. One in a database that was
    // unsealed from a kept state, which anyone who can write the user's
    // files could have crafted, would be copied into the directory Arti
    // runs on, where its triggers fire.
    let others: i64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('trigger', 'view')",
        [],
        |row| row.get(0),
    )?;
    if others > 0 {
        return Ok(false);
    }
    let mut tables = connection.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
    )?;
    let names = tables
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for name in names {
        let Some((_, columns)) = REVIEWED.iter().find(|(table, _)| *table == name) else {
            return Ok(false);
        };
        // `table_xinfo`, unlike `table_info`, lists generated and hidden
        // columns too.
        let mut info = connection.prepare("SELECT name FROM pragma_table_xinfo(?1)")?;
        let found = info
            .query_map(params![name], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if found
            .iter()
            .any(|column| !columns.contains(&column.as_str()))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn has_table(connection: &Connection, name: &str) -> rusqlite::Result<bool> {
    connection.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        params![name],
        |row| row.get::<_, i64>(0).map(|count| count > 0),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Writes into `cache` a directory as Arti leaves it: a database of the
    /// reviewed schema with one consensus that is valid now, what it lists,
    /// and its document under `dir_blobs`. Returns the document's name.
    pub(crate) fn a_directory_in(cache: &Path) -> String {
        std::fs::create_dir_all(cache.join(DOCUMENTS)).unwrap();
        let connection = Connection::open(cache.join(DATABASE)).unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        consensus(&connection, -1, false, "now");
        microdesc(&connection, "listed", -1);
        drop(connection);
        let document = "con_microdesc_now".to_owned();
        std::fs::write(
            cache.join(DOCUMENTS).join(&document),
            b"network-status-version 3",
        )
        .unwrap();
        document
    }

    /// Arti 0.49's schema, from `tor-dirmgr`'s `storage/sqlite.rs`, at its
    /// latest version.
    const SCHEMA: &str = "
      CREATE TABLE TorSchemaMeta (name TEXT NOT NULL PRIMARY KEY, version INTEGER NOT NULL,
        readable_by INTEGER NOT NULL);
      INSERT INTO TorSchemaMeta (name, version, readable_by) VALUES ('TorDirStorage', 3, 0);
      CREATE TABLE ExtDocs (digest TEXT PRIMARY KEY NOT NULL, created DATE NOT NULL,
        expires DATE NOT NULL, type TEXT NOT NULL, filename TEXT NOT NULL);
      CREATE TABLE Microdescs (sha256_digest TEXT PRIMARY KEY NOT NULL,
        last_listed DATE NOT NULL, contents BLOB NOT NULL);
      CREATE TABLE Authcerts (id_digest TEXT NOT NULL, sk_digest TEXT NOT NULL,
        published DATE NOT NULL, expires DATE NOT NULL, contents BLOB NOT NULL,
        PRIMARY KEY (id_digest, sk_digest));
      CREATE TABLE Consensuses (valid_after DATE NOT NULL, fresh_until DATE NOT NULL,
        valid_until DATE NOT NULL, flavor TEXT NOT NULL, pending BOOLEAN NOT NULL,
        sha3_of_signed_part TEXT NOT NULL, digest TEXT NOT NULL,
        FOREIGN KEY (digest) REFERENCES ExtDocs (digest) ON DELETE CASCADE);
      CREATE INDEX Consensuses_vu on CONSENSUSES(valid_until);
      CREATE TABLE RouterDescs (sha1_digest TEXT PRIMARY KEY NOT NULL,
        published DATE NOT NULL, contents BLOB NOT NULL);
      CREATE TABLE BridgeDescs (bridge_line TEXT PRIMARY KEY NOT NULL, fetched DATE NOT NULL,
        until DATE NOT NULL, contents BLOB NOT NULL);
      CREATE TABLE ProtocolStatus (zero INTEGER PRIMARY KEY NOT NULL, date DATE NOT NULL,
        statuses TEXT NOT NULL);
    ";

    /// Returns a time `hours` from now, in Arti's date format.
    fn at(connection: &Connection, hours: i64) -> String {
        connection
            .query_row(
                "SELECT strftime('%Y-%m-%d %H:00:00.0+00:00', 'now', ?1)",
                params![format!("{hours:+} hours")],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn database(dir: &Path) -> Connection {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let connection = Connection::open(dir.join(DATABASE)).unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        connection
    }

    fn consensus(connection: &Connection, hours: i64, pending: bool, name: &str) {
        let (after, fresh, until) = (
            at(connection, hours),
            at(connection, hours + 1),
            at(connection, hours + 3),
        );
        connection
            .execute(
                "INSERT INTO ExtDocs VALUES (?1, datetime('now'), ?2, 'con_microdesc', ?3)",
                params![
                    format!("sha3-256-{name}"),
                    until,
                    format!("con_microdesc_{name}")
                ],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO Consensuses VALUES (?1, ?2, ?3, 'microdesc', ?4, 'x', ?5)",
                params![after, fresh, until, pending, format!("sha3-256-{name}")],
            )
            .unwrap();
    }

    fn microdesc(connection: &Connection, name: &str, hours: i64) {
        let listed = at(connection, hours);
        connection
            .execute(
                "INSERT INTO Microdescs VALUES (?1, ?2, x'00')",
                params![name, listed],
            )
            .unwrap();
    }

    #[test]
    fn one_consensus_and_what_it_lists_are_kept() {
        let dir = std::env::temp_dir().join(format!("underneath-prune-{}", std::process::id()));
        let connection = database(&dir);
        consensus(&connection, -50, false, "old");
        consensus(&connection, -2, false, "kept");
        consensus(&connection, -1, true, "pending");
        microdesc(&connection, "listed", -2);
        microdesc(&connection, "older", -50);
        // Also listed by the pending consensus, and dated by it, like the
        // protocol status.
        microdesc(&connection, "listed-again", -1);
        let later = at(&connection, -1);
        connection
            .execute(
                "INSERT INTO ProtocolStatus VALUES (0, ?1, '{}')",
                params![later],
            )
            .unwrap();
        for (id, hours) in [("current", 1000), ("expired", -1000)] {
            let expires = at(&connection, hours);
            connection
                .execute(
                    "INSERT INTO Authcerts VALUES (?1, 'sk', ?2, ?2, x'00')",
                    params![id, expires],
                )
                .unwrap();
        }
        connection
            .execute("INSERT INTO RouterDescs VALUES ('r', 'x', x'00')", [])
            .unwrap();
        connection
            .execute("INSERT INTO BridgeDescs VALUES ('b', 'x', 'y', x'00')", [])
            .unwrap();
        drop(connection);

        let pruned = prune(&dir, "copy.sqlite3").unwrap();
        assert_eq!(pruned.document, "con_microdesc_kept");
        let copy = dir.join("check.sqlite3");
        std::fs::write(&copy, &pruned.database).unwrap();
        let connection = Connection::open(&copy).unwrap();
        let strings = |sql: &str| -> Vec<String> {
            let mut statement = connection.prepare(sql).unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(strings("SELECT digest FROM Consensuses"), ["sha3-256-kept"]);
        assert_eq!(strings("SELECT digest FROM ExtDocs"), ["sha3-256-kept"]);
        assert_eq!(
            strings("SELECT created FROM ExtDocs"),
            strings("SELECT valid_after FROM Consensuses")
        );
        assert_eq!(
            strings("SELECT sha256_digest FROM Microdescs ORDER BY sha256_digest"),
            ["listed", "listed-again"]
        );
        // One hour is left in it: the kept consensus's.
        let hour = strings("SELECT valid_after FROM Consensuses");
        assert_eq!(strings("SELECT DISTINCT last_listed FROM Microdescs"), hour);
        assert_eq!(strings("SELECT date FROM ProtocolStatus"), hour);
        assert_eq!(strings("SELECT id_digest FROM Authcerts"), ["current"]);
        assert_eq!(
            strings("SELECT sha1_digest FROM RouterDescs"),
            Vec::<String>::new()
        );
        assert_eq!(
            strings("SELECT bridge_line FROM BridgeDescs"),
            Vec::<String>::new()
        );
        assert!(!dir.join("copy.sqlite3").exists());
        assert!(!dir.join("copy.sqlite3.snapshot").exists());
        // The database Arti writes was only read.
        let live = Connection::open(dir.join(DATABASE)).unwrap();
        let count: i64 = live
            .query_row("SELECT COUNT(*) FROM Consensuses", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_a_usable_consensus_nothing_is_kept() {
        let dir =
            std::env::temp_dir().join(format!("underneath-prune-none-{}", std::process::id()));
        let connection = database(&dir);
        consensus(&connection, -200, false, "stale");
        consensus(&connection, -1, true, "pending");
        drop(connection);
        assert!(prune(&dir, "copy.sqlite3").is_none());
        assert!(prune(&dir.join("missing"), "copy.sqlite3").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn document_names_lead_nowhere_else() {
        for good in [
            "con_microdesc_sha3-256-ab12",
            "console",
            "com",
            "com10",
            "lpt",
            "null",
            "a.con",
            &"x".repeat(255),
        ] {
            assert!(is_plain_name(good), "{good}");
        }
        for bad in ["", ".hidden", "../x", "a/b", "a\\b", "a b", "name."] {
            assert!(!is_plain_name(bad), "{bad}");
        }
        // The names Windows reserves for devices, with or without an
        // extension, in either case.
        for device in [
            "CON",
            "con",
            "Prn",
            "AUX",
            "nul",
            "NUL.txt",
            "com1",
            "COM9.log",
            "Lpt1",
            "lpt0",
            "aux.tar.gz",
        ] {
            assert!(!is_plain_name(device), "{device}");
        }
        assert!(!is_plain_name(&"x".repeat(256)));
    }

    #[test]
    fn a_database_made_to_harm_runs_nothing_and_none_runs_for_ever() {
        let dir =
            std::env::temp_dir().join(format!("underneath-prune-hostile-{}", std::process::id()));
        let connection = database(&dir);
        consensus(&connection, -2, false, "kept");
        microdesc(&connection, "listed", -2);
        // A trigger of the database's own, which would undo the pruning of
        // the certificates as it happens.
        let expired = at(&connection, -1000);
        connection
            .execute(
                "INSERT INTO Authcerts VALUES ('expired', 'sk', ?1, ?1, x'00')",
                params![expired],
            )
            .unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER planted AFTER DELETE ON Authcerts BEGIN
                   INSERT INTO Authcerts VALUES ('planted', 'sk', 'x', '9999-01-01', x'00');
                 END;",
            )
            .unwrap();
        drop(connection);
        // Not kept at all: no trigger is copied into the directory Arti
        // runs on.
        assert!(prune(&dir, "copy.sqlite3").is_none());
        let connection = database(&dir);

        // A statement that would never end is interrupted.
        let endless = within(&connection, Duration::from_millis(50), || {
            connection.query_row(
                "WITH RECURSIVE more(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM more)
                 SELECT COUNT(*) FROM more",
                [],
                |row| row.get::<_, i64>(0),
            )
        });
        assert!(endless.expect("a thread to watch the time").is_err());
        // One that ends in time is allowed to finish.
        let one = within(&connection, Duration::from_secs(60), || {
            connection.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
        });
        assert_eq!(one.expect("a thread to watch the time").unwrap(), 1);
        // One that starts only after the time is up is interrupted too.
        let late = within(&connection, Duration::from_millis(20), || {
            std::thread::sleep(Duration::from_millis(100));
            connection.query_row(
                "WITH RECURSIVE more(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM more)
                 SELECT COUNT(*) FROM more",
                [],
                |row| row.get::<_, i64>(0),
            )
        });
        assert!(late.expect("a thread to watch the time").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_database_with_a_view_is_not_kept() {
        let dir = std::env::temp_dir().join(format!("underneath-view-{}", std::process::id()));
        let connection = database(&dir);
        consensus(&connection, -2, false, "kept");
        connection
            .execute_batch("CREATE VIEW Seen AS SELECT * FROM Microdescs")
            .unwrap();
        drop(connection);
        assert!(prune(&dir, "copy.sqlite3").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_database_of_another_schema_is_not_kept() {
        let dir =
            std::env::temp_dir().join(format!("underneath-prune-schema-{}", std::process::id()));
        for change in [
            "CREATE TABLE Notes (text TEXT); INSERT INTO Notes VALUES ('kept by mistake')",
            "ALTER TABLE Microdescs ADD COLUMN seen DATE",
            "ALTER TABLE Microdescs ADD COLUMN short TEXT AS (substr(sha256_digest, 1, 4)) VIRTUAL",
        ] {
            let connection = database(&dir);
            consensus(&connection, -2, false, "kept");
            assert!(reviewed(&connection).unwrap());
            connection.execute_batch(change).unwrap();
            assert!(!reviewed(&connection).unwrap(), "{change}");
            drop(connection);
            assert!(prune(&dir, "copy.sqlite3").is_none(), "{change}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
