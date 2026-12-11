//! Native Android Files read surface. Only the protected app provider calls
//! this surface. No socket, approval, journal mutation or write descriptor.
use crate::received_storage::{ReceivedStorage, INBOX_DIRECTORY};
use jni::{
    objects::{JClass, JObject, JString},
    sys::{jint, jlong, jobjectArray, jsize},
    JNIEnv,
};
use opendrop_core::{
    identity::TransferId,
    journal::{AndroidInboxCatalog, CommittedAndroidObject},
    Error,
};
use rustix::fs::{open, Mode, OFlags};
use std::{
    fs::File,
    io,
    os::fd::IntoRawFd,
    path::{Component, Path},
};

const JOURNAL_FILE: &str = "journal.sqlite";

// Fixed categories only: never return an app path, SQL, or receipt metadata
// to the Java bridge as part of an error message.
fn catalog_failure(error: &Error, fallback: &'static str) -> &'static str {
    match error {
        Error::Database(error) => match error.sqlite_error().map(|code| code.extended_code) {
            Some(1550) => "catalog-journal-path-alias", // SQLITE_CANTOPEN_SYMLINK
            Some(code) if code & 0xff == 14 => "catalog-journal-cannot-open", // SQLITE_CANTOPEN
            Some(code) if code & 0xff == 8 => "catalog-journal-read-only-error", // SQLITE_READONLY
            Some(code) if code & 0xff == 10 => "catalog-journal-io-error", // SQLITE_IOERR
            _ => "catalog-journal-database-error",
        },
        _ => fallback,
    }
}

fn surface(root: &str) -> Result<Option<(AndroidInboxCatalog, ReceivedStorage)>, &'static str> {
    // Kotlin supplies Context.filesDir, not an Intent, peer or provider path.
    // Protect the known root and leaf anyway. Do not invent an app location.
    let path = Path::new(root);
    if root.len() > 4096
        || !path.is_absolute()
        || path.parent().is_none()
        || path
            .components()
            .any(|p| !matches!(p, Component::RootDir | Component::Normal(_)))
    {
        return Err("catalog-app-root-invalid");
    }
    let dir: File = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| "catalog-app-root-unavailable")?
    .into();
    let journal_path = path.join(INBOX_DIRECTORY).join(JOURNAL_FILE);
    let storage = match ReceivedStorage::open_existing(&dir) {
        Ok(storage) => storage,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // The normal app does not create a receiver journal merely
            // because Android Files browsed its root.
            return match std::fs::symlink_metadata(journal_path) {
                Err(missing) if missing.kind() == io::ErrorKind::NotFound => Ok(None),
                _ => Err("catalog-object-directory-missing"),
            };
        }
        Err(_) => return Err("catalog-object-directory-unavailable"),
    };
    match AndroidInboxCatalog::open_app_journal(&journal_path) {
        Ok(journal) => Ok(Some((journal, storage))),
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(catalog_failure(&error, "catalog-journal-metadata-rejected")),
    }
}

fn java_string(env: &mut JNIEnv<'_>, value: &JString<'_>) -> Option<String> {
    env.get_string(value).ok().map(Into::into)
}

fn encode(env: &mut JNIEnv<'_>, records: Vec<CommittedAndroidObject>) -> Option<jobjectArray> {
    let slots = jsize::try_from(records.len().checked_mul(5)?).ok()?;
    let array = env
        .new_object_array(slots, "java/lang/String", JObject::null())
        .ok()?;
    let mut index = 0;
    for record in records {
        for value in [
            record.offer.id.as_str(),
            &record.object_id,
            &record.offer.name,
            &record.offer.bytes.to_string(),
            record.offer.sha256.as_str(),
        ] {
            let item = env.new_string(value).ok()?;
            env.set_object_array_element(&array, index, &item).ok()?;
            env.delete_local_ref(item).ok()?;
            index += 1;
        }
    }
    Some(array.into_raw())
}

#[no_mangle]
pub extern "system" fn Java_org_opendrop_app_ReceivedFilesNative_catalogPage(
    mut env: JNIEnv<'_>,
    _: JClass<'_>,
    root: JString<'_>,
    cursor: JString<'_>,
) -> jobjectArray {
    let mut run = || {
        let root = java_string(&mut env, &root)?;
        let cursor = java_string(&mut env, &cursor)?;
        let cursor = if cursor.is_empty() {
            None
        } else {
            Some(TransferId::parse(&cursor).ok()?)
        };
        let result = match surface(&root) {
            Ok(Some((journal, _))) => journal
                .page_after(cursor.as_ref())
                .map_err(|error| catalog_failure(&error, "catalog-committed-row-invalid")),
            Ok(None) => Ok(Vec::new()),
            Err(issue) => Err(issue),
        };
        let records = match result {
            Ok(records) => records,
            Err(issue) => {
                let _ = env.throw_new("java/io/FileNotFoundException", issue);
                return None;
            }
        };
        encode(&mut env, records)
    };
    run().unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_org_opendrop_app_ReceivedFilesNative_catalogFind(
    mut env: JNIEnv<'_>,
    _: JClass<'_>,
    root: JString<'_>,
    id: JString<'_>,
) -> jobjectArray {
    let mut run = || {
        let root = java_string(&mut env, &root)?;
        let id = java_string(&mut env, &id)?;
        let records = match surface(&root).ok()? {
            Some((journal, _)) => journal.find_committed(&id).ok()?.into_iter().collect(),
            None => Vec::new(),
        };
        encode(&mut env, records)
    };
    run().unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_org_opendrop_app_ReceivedFilesNative_openVerified(
    mut env: JNIEnv<'_>,
    _: JClass<'_>,
    root: JString<'_>,
    id: JString<'_>,
    name: JString<'_>,
    bytes: jlong,
    sha: JString<'_>,
    cancellation: JObject<'_>,
) -> jint {
    let mut run = || {
        let root = java_string(&mut env, &root)?;
        let id = java_string(&mut env, &id)?;
        let name = java_string(&mut env, &name)?;
        let sha = java_string(&mut env, &sha)?;
        let (journal, storage) = surface(&root).ok()??;
        let record = journal.find_committed(&id).ok()??;
        if record.offer.name != name
            || i64::try_from(record.offer.bytes).ok()? != bytes
            || record.offer.sha256.as_str() != sha
        {
            return None;
        }
        let file = storage
            .inspect_cancellable(&record.destination_ref, &record.offer, || {
                if cancellation.is_null()
                    || env
                        .call_method(&cancellation, "isCanceled", "()Z", &[])
                        .and_then(|v| v.z())
                        .is_ok_and(|stopped| !stopped)
                {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "received-file open stopped",
                    ))
                }
            })
            .ok()?;
        // The original consumed document ID must still have the same
        // committed reference. A stale recovery/other provider record is not it.
        let now = journal.find_committed(&id).ok()??;
        if now.destination_ref != record.destination_ref || now.offer != record.offer {
            return None;
        }
        Some(file.into_raw_fd())
    };
    run().unwrap_or(-1)
}
