//! Read-only projection of the Android receiver's committed journal state.
//! Neither directory entries nor caller-provided document URIs are authority.
use super::{FileOffer, KeyFingerprint, Sha256Digest, TransferId};
use crate::Error;
use rusqlite::{params, Connection, OpenFlags, Row};
use std::{os::unix::fs::PermissionsExt, path::Path};

const PREFIX: &str = "android-inbox-v1/";
const PAGE_LIMIT: u32 = 64;

fn valid_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn checked_id(reference: &str) -> Option<&str> {
    let mut parts = reference.strip_prefix(PREFIX)?.split(':');
    let id = parts.next().filter(|id| valid_id(id))?;
    let number = |v: &str| v.parse::<u64>().ok().filter(|n| n.to_string() == v);
    number(parts.next()?)?;
    if number(parts.next()?)? == 0 || parts.next().is_some() {
        return None;
    }
    Some(id)
}

/// Internal Android catalog record. JNI hands out only a validated -read-only-
/// object descriptor and display metadata, never the journal's reference,
/// authenticated peer information, or an authority to write.
pub struct CommittedAndroidObject {
    pub object_id: String,
    pub offer: FileOffer,
    pub destination_ref: String,
}

/// Does not create or modify records, accept a transfer or issue an ACK.
pub struct AndroidInboxCatalog {
    db: Connection,
}

impl AndroidInboxCatalog {
    /// App-private path from the native storage owner, not a URI or intent.
    /// SQLite read-only/no-follow open must not create a replacement journal.
    pub fn open_app_journal(path: &Path) -> Result<Self, Error> {
        let info = std::fs::symlink_metadata(path)?;
        if !info.is_file() || info.permissions().mode() & 0o077 != 0 {
            return Err(Error::Unauthorized);
        }
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA query_only = ON;")?;
        Ok(Self { db })
    }

    /// Iterate with an app-internal cursor; do not expose transfer IDs to the
    /// system Files client. No prompt action or peer packet can use this API.
    pub fn page_after(
        &self,
        last: Option<&TransferId>,
    ) -> Result<Vec<CommittedAndroidObject>, Error> {
        // Resolve ambiguous object IDs once per page, across the entire
        // journal. Filtering by the cursor inside this set could expose the
        // later half of a duplicate pair.
        let mut scan = self.db.prepare(
            "SELECT id,peer,manifest,name,bytes,sha,destination_ref FROM transfers
             WHERE phase = 'committed' AND destination_ref GLOB (?3 || '*') AND id > ?1
               AND substr(destination_ref, 1, length(?3) + 32) NOT IN (
                   SELECT substr(destination_ref, 1, length(?3) + 32) AS object_key FROM transfers
                   WHERE id IS NOT NULL AND phase = 'committed'
                     AND destination_ref GLOB (?3 || '*')
                   GROUP BY object_key HAVING count(*) > 1
               )
             ORDER BY id LIMIT ?2",
        )?;
        let mut rows = scan.query(params![
            last.map(TransferId::as_str).unwrap_or(""),
            PAGE_LIMIT,
            PREFIX
        ])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            result.push(read(row)?);
        }
        Ok(result)
    }

    /// An exact native document request may resolve only one local object.
    /// Native storage still verifies the original object descriptor and digest.
    pub fn find_committed(&self, object_id: &str) -> Result<Option<CommittedAndroidObject>, Error> {
        if !valid_id(object_id) {
            return Ok(None);
        }
        let mut scan = self.db.prepare(
            "SELECT id,peer,manifest,name,bytes,sha,destination_ref FROM transfers
            WHERE phase = 'committed' AND destination_ref GLOB ?1 LIMIT 2",
        )?;
        let mut rows = scan.query([format!("{PREFIX}{object_id}:*")])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let result = read(row)?;
        if rows.next()?.is_some() || result.object_id != object_id {
            return Err(Error::Unauthorized);
        }
        Ok(Some(result))
    }
}

fn read(row: &Row<'_>) -> Result<CommittedAndroidObject, Error> {
    let destination_ref: String = row.get(6)?;
    let object_id = checked_id(&destination_ref)
        .ok_or(Error::Unauthorized)?
        .to_owned();
    let offer = FileOffer {
        id: TransferId::parse(&row.get::<_, String>(0)?)?,
        peer: KeyFingerprint::parse(&row.get::<_, String>(1)?)?,
        manifest: Sha256Digest::parse(&row.get::<_, String>(2)?)?,
        name: row.get(3)?,
        bytes: u64::try_from(row.get::<_, i64>(4)?).map_err(|_| Error::Unauthorized)?,
        sha256: Sha256Digest::parse(&row.get::<_, String>(5)?)?,
    };
    offer.validate()?;
    Ok(CommittedAndroidObject {
        object_id,
        offer,
        destination_ref,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::journal::Journal;

    #[cfg(target_os = "linux")]
    #[test]
    fn android_receive_journal_uses_private_wal_and_never_opens_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("journal.sqlite");
        let db = Journal::open_android_inbox(&journal).unwrap();
        let mode: String = db
            .db
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        let sync: u32 = db
            .db
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        assert_eq!(sync, 2);
        assert_eq!(
            std::fs::metadata(&journal).unwrap().permissions().mode() & 0o077,
            0
        );
        assert!(AndroidInboxCatalog::open_app_journal(&journal)
            .unwrap()
            .page_after(None)
            .unwrap()
            .is_empty());
        drop(db);

        let alias = dir.path().join("alias.sqlite");
        std::os::unix::fs::symlink(&journal, &alias).unwrap();
        assert!(Journal::open_android_inbox(&alias).is_err());
        assert!(std::fs::symlink_metadata(&alias).unwrap().is_symlink());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn android_native_reopen_preserves_exact_unresolved_private_intent() {
        use crate::journal::Phase;
        use std::os::unix::fs::MetadataExt;

        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("journal.sqlite");
        let offer = FileOffer {
            id: TransferId::parse(&"1".repeat(32)).unwrap(),
            peer: KeyFingerprint::parse(&"a".repeat(64)).unwrap(),
            manifest: Sha256Digest::parse(&"b".repeat(64)).unwrap(),
            name: "inert-native-fixture".into(),
            bytes: 17,
            sha256: Sha256Digest::parse(&"c".repeat(64)).unwrap(),
        };
        let reference = format!("{PREFIX}{}:1:2", "e".repeat(32));
        let mut journal = Journal::open_android_inbox(&path).unwrap();
        journal.reserve(&offer).unwrap();
        journal.record_commit_intent(&offer, &reference).unwrap();
        let original = std::fs::metadata(&path).unwrap();
        drop(journal);

        let journal = Journal::open_android_inbox(&path).unwrap();
        let reopened = std::fs::metadata(&path).unwrap();
        assert_eq!(
            (reopened.dev(), reopened.ino()),
            (original.dev(), original.ino())
        );
        assert_eq!(reopened.mode() & 0o7777, 0o600);
        let mode: String = journal
            .db
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        let sync: u32 = journal
            .db
            .pragma_query_value(None, "synchronous", |r| r.get(0))
            .unwrap();
        assert_eq!((mode.as_str(), sync), ("wal", 2));

        let snapshot = journal.lookup(&offer).unwrap().unwrap();
        assert_eq!(snapshot.phase, Phase::CommitIntent);
        assert_eq!(
            snapshot.destination_ref.as_deref(),
            Some(reference.as_str())
        );
        assert!(snapshot.receipt.is_none());
        assert!(AndroidInboxCatalog::open_app_journal(&path)
            .unwrap()
            .page_after(None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn catalog_excludes_pending_and_other_destinations_and_refuses_reused_objects() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("journal.sqlite");
        let journal = Journal::open(&path).unwrap();
        let db = &journal.db;
        let peer = "a".repeat(64);
        let object = "1".repeat(32);
        let ref1 = format!("{PREFIX}{object}:5:6");
        let pending = "2".repeat(32);
        let ref2 = format!("{PREFIX}{pending}:5:7");
        let insert = |id: &str, phase: &str, dest: Option<&str>| {
            db.execute(
                "INSERT INTO transfers VALUES (?1,?2,?2,'example',0,?2,?3,?4)",
                params![id.repeat(32), peer, phase, dest],
            )
            .unwrap();
        };
        insert("1", "committed", Some(&ref1));
        insert("2", "intent", Some(&ref2));
        insert("3", "committed", Some("some-other-provider"));
        insert("4", "reserved", None);
        let catalog = AndroidInboxCatalog::open_app_journal(&path).unwrap();
        let page = catalog.page_after(None).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].destination_ref, ref1);
        assert_eq!(page[0].offer.name, "example");
        assert_eq!(page[0].object_id, object);
        assert!(catalog
            .page_after(Some(&page[0].offer.id))
            .unwrap()
            .is_empty());
        assert!(catalog.find_committed(&pending).unwrap().is_none());
        assert!(catalog.find_committed("*").unwrap().is_none());
        assert!(catalog.find_committed(&object).unwrap().is_some());
        insert("5", "committed", Some(&ref1));
        assert!(matches!(
            catalog.find_committed(&object),
            Err(Error::Unauthorized)
        ));
        assert!(catalog.page_after(None).unwrap().is_empty());
    }

    #[test]
    fn catalog_checks_reused_ids_on_both_sides_of_the_page_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite");
        let journal = Journal::open(&path).unwrap();
        let peer = "b".repeat(64);
        let add = |id: u32, object: u32, phase: &str| {
            journal
                .db
                .execute(
                    "INSERT INTO transfers VALUES (?1,?2,?2,'same-name',0,?2,?3,?4)",
                    params![
                        format!("{id:032x}"),
                        peer,
                        phase,
                        format!("{PREFIX}{object:032x}:5:{id}")
                    ],
                )
                .unwrap();
        };

        // Only the opaque object ID determines ambiguity, not the displayed
        // name, transfer ID or inode. Neither repeated row may be listed.
        for i in 1..=PAGE_LIMIT + 2 {
            add(i, i, "committed");
        }
        add(PAGE_LIMIT + 3, 1, "committed");
        add(PAGE_LIMIT + 4, 2, "intent");
        let catalog = AndroidInboxCatalog::open_app_journal(&path).unwrap();
        let first = catalog.page_after(None).unwrap();
        assert_eq!(first.len(), PAGE_LIMIT as usize);
        assert_eq!(first[0].object_id, format!("{:032x}", 2));
        let rest = catalog
            .page_after(Some(&first.last().unwrap().offer.id))
            .unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].object_id, format!("{:032x}", PAGE_LIMIT + 2));
        assert!(catalog
            .page_after(Some(&rest[0].offer.id))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn catalog_skips_null_transfer_ids_even_when_counting_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite");
        let journal = Journal::open(&path).unwrap();
        let peer = "b".repeat(64);
        let id = "1".repeat(32);
        let reference = format!("{PREFIX}{id}:5:6");
        for transfer in [Some(&id), None] {
            journal
                .db
                .execute(
                    "INSERT INTO transfers VALUES (?1,?2,?2,'example',0,?2,'committed',?3)",
                    params![transfer, peer, reference],
                )
                .unwrap();
        }
        let catalog = AndroidInboxCatalog::open_app_journal(&path).unwrap();
        let page = catalog.page_after(None).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].offer.id.as_str(), id);
        // A malformed journal can never authorize a descriptor handoff.
        assert!(catalog.find_committed(&id).is_err());
    }

    #[test]
    fn read_only_catalog_rejects_missing_or_aliased_journal_without_creating_one() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("journal.sqlite");
        assert!(AndroidInboxCatalog::open_app_journal(&path).is_err());
        assert!(!path.exists());
        let _journal = Journal::open(&path).unwrap();
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(path, &alias).unwrap();
        assert!(AndroidInboxCatalog::open_app_journal(&alias).is_err());
    }
}
