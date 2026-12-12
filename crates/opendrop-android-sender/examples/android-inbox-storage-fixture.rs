//! Local filesystem capability check loaded only by Android instrumentation.
//! This is not an OpenDrop receipt, consent, peer, network or app entry point.
#[cfg(target_os = "android")]
#[path = "../src/android_storage_root.rs"]
mod android_storage_root;
#[cfg(target_os = "android")]
#[path = "../src/owned_inbox.rs"]
mod owned_inbox;

#[cfg(target_os = "android")]
mod android_fixture {
    use jni::{
        objects::{JClass, JString},
        sys::{jboolean, jint, JNI_TRUE},
        JNIEnv,
    };
    use rustix::fs::{fsync, mkdirat, open, openat, renameat_with, Mode, OFlags, RenameFlags};
    use std::{
        fs::File,
        io::{Read, Write},
        os::unix::fs::MetadataExt,
        path::Path,
    };

    // Status codes only. Digests/content are inert fixtures, no paths or IDs
    // are ever reported to Gradle, adb output or CI.
    const SUPPORTED: jint = 1;
    const UNAVAILABLE: jint = 2;
    const DISAGREED: jint = 3;
    const IO_FIXTURE: jint = 4;

    const OWNER_DIRECTORY: Mode = Mode::from_bits_truncate(0o700);
    const OWNER_FILE: Mode = Mode::from_bits_truncate(0o600);
    const OPEN_DIRECTORY: OFlags = OFlags::from_bits_retain(
        OFlags::RDONLY.bits()
            | OFlags::DIRECTORY.bits()
            | OFlags::NOFOLLOW.bits()
            | OFlags::CLOEXEC.bits(),
    );
    const SOURCE: &[u8] = b"fixture data";
    const EXISTING: &[u8] = b"already here";

    fn object(parent: &File, name: &str, data: &[u8]) -> std::io::Result<File> {
        let mut file: File = openat(
            parent,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            OWNER_FILE,
        )?
        .into();
        file.write_all(data)?;
        fsync(&file)?;
        Ok(file)
    }

    fn read(parent: &File, name: &str) -> std::io::Result<(Vec<u8>, u64, u64)> {
        let mut file: File = openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        let mut bytes = Vec::new();
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > 64 || meta.mode() & 0o7777 != 0o600 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        file.read_to_end(&mut bytes)?;
        Ok((bytes, meta.dev(), meta.ino()))
    }

    fn move_staged(stage: &File, objects: &File, from: &str, to: &str) -> std::io::Result<()> {
        renameat_with(stage, from, objects, to, RenameFlags::NOREPLACE)?;
        fsync(objects)?;
        fsync(stage)?;
        Ok(())
    }

    fn private_dir(path: &Path) -> std::io::Result<File> {
        let owned: File = open(path, OPEN_DIRECTORY, Mode::empty())?.into();
        check_private_dir(&owned)?;
        Ok(owned)
    }

    fn check_private_dir(owned: &File) -> std::io::Result<()> {
        let info = owned.metadata()?;
        if info.uid() != rustix::process::geteuid().as_raw() || info.mode() & 0o7777 != 0o700 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn run(root: &Path) -> std::io::Result<jint> {
        let root = private_dir(root)?;
        let info = root.metadata()?;
        mkdirat(&root, "staging", OWNER_DIRECTORY)?;
        mkdirat(&root, "objects", OWNER_DIRECTORY)?;
        let stage: File = openat(&root, "staging", OPEN_DIRECTORY, Mode::empty())?.into();
        let objects: File = openat(&root, "objects", OPEN_DIRECTORY, Mode::empty())?.into();
        let source_inode = object(&stage, "data", SOURCE)?.metadata()?.ino();
        let existing_inode = object(&objects, "occupied", EXISTING)?.metadata()?.ino();
        fsync(&stage)?;
        fsync(&objects)?;
        let expected_source = (SOURCE.to_vec(), info.dev(), source_inode);
        let expected_existing = (EXISTING.to_vec(), info.dev(), existing_inode);

        let collision = renameat_with(&stage, "data", &objects, "occupied", RenameFlags::NOREPLACE);
        if collision.is_ok()
            || read(&stage, "data")? != expected_source
            || read(&objects, "occupied")? != expected_existing
        {
            return Ok(DISAGREED);
        }
        match collision {
            Err(rustix::io::Errno::EXIST) => {}
            Err(
                rustix::io::Errno::NOSYS
                | rustix::io::Errno::INVAL
                | rustix::io::Errno::OPNOTSUPP
                | rustix::io::Errno::ACCESS
                | rustix::io::Errno::PERM,
            ) => return Ok(UNAVAILABLE),
            _ => return Ok(IO_FIXTURE),
        }

        move_staged(&stage, &objects, "data", "received")?;
        let source_is_absent =
            read(&stage, "data").is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
        if !source_is_absent
            || read(&objects, "received")? != expected_source
            || read(&objects, "occupied")? != expected_existing
        {
            return Ok(DISAGREED);
        }
        Ok(SUPPORTED)
    }

    // Only the two hard-coded synthetic fixture moves. The normal receive
    // directory is not an admissible root of this test entry point.
    fn move_restart_fixture(root: &Path) -> std::io::Result<()> {
        if !root.is_absolute()
            || root.file_name().and_then(|name| name.to_str())
                != Some("opendrop-ci-journal-restart-v1")
        {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let root = private_dir(root)?;
        let inbox: File =
            openat(&root, "opendrop-received-v1", OPEN_DIRECTORY, Mode::empty())?.into();
        let stage: File = openat(&inbox, "staging", OPEN_DIRECTORY, Mode::empty())?.into();
        let objects: File = openat(&inbox, "objects", OPEN_DIRECTORY, Mode::empty())?.into();
        for dir in [&inbox, &stage, &objects] {
            check_private_dir(dir)?;
        }
        for name in [
            "22222222222222222222222222222222",
            "33333333333333333333333333333333",
        ] {
            move_staged(&stage, &objects, name, name)?;
        }
        Ok(())
    }

    #[no_mangle]
    pub extern "system" fn Java_org_opendrop_app_PrivateInboxRestartTest_moveAndSync(
        mut env: JNIEnv<'_>,
        _: JClass<'_>,
        root: JString<'_>,
    ) -> jint {
        let Ok(java) = env.get_string(&root) else {
            return IO_FIXTURE;
        };
        let path: String = java.into();
        move_restart_fixture(Path::new(&path)).map_or(IO_FIXTURE, |()| SUPPORTED)
    }

    fn qualify_owned_native_journal(root: &Path, fresh: bool) -> Result<(), opendrop_core::Error> {
        use crate::android_storage_root::{pin_app_files_root, INBOX_DIRECTORY};
        use crate::owned_inbox::{open_owned_inbox, JOURNAL_FILE};
        use opendrop_core::journal::{AndroidInboxCatalog, Journal};
        use opendrop_core::Error;
        if !root.is_absolute()
            || root.file_name().and_then(|name| name.to_str())
                != Some("opendrop-ci-native-inbox-v1")
        {
            return Err(Error::Unauthorized);
        }
        private_dir(root)?;
        // SQLite NOFOLLOW will also reject Android's platform-managed
        // app-data ancestor alias. Resolve only via the same pinned-root
        // path as the actual writer and normal Files reader.
        let (_root_descriptor, canonical) = pin_app_files_root(root)?;
        let path = canonical.join(INBOX_DIRECTORY).join(JOURNAL_FILE);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if !fresh && meta.is_file() => {}
            Err(e) if fresh && e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Error::InvalidState),
        }
        // Same storage open/lease and actual native Journal used by the
        // dormant application consumer. This fixture has no owner object,
        // grant, trust data or receipt.
        let owned = open_owned_inbox(root, || Ok(()), Journal::open_android_inbox)?;
        owned.revalidate()?;
        owned.journal.visibility()?;
        let contended = open_owned_inbox(root, || Ok(()), |_| Err::<(), _>(Error::InvalidState));
        if !matches!(contended, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock)
        {
            return Err(Error::InvalidState);
        }
        owned.revalidate()?;
        drop(owned);
        if !AndroidInboxCatalog::open_app_journal(&path)?
            .page_after(None)?
            .is_empty()
        {
            return Err(Error::InvalidState);
        }
        Ok(())
    }

    #[no_mangle]
    pub extern "system" fn Java_org_opendrop_app_PrivateInboxRestartTest_qualifyNativeJournal(
        mut env: JNIEnv<'_>,
        _: JClass<'_>,
        root: JString<'_>,
        fresh: jboolean,
    ) -> jint {
        let Ok(java) = env.get_string(&root) else {
            return IO_FIXTURE;
        };
        let path: String = java.into();
        qualify_owned_native_journal(Path::new(&path), fresh == JNI_TRUE)
            .map_or(IO_FIXTURE, |()| SUPPORTED)
    }

    #[no_mangle]
    pub extern "system" fn Java_org_opendrop_app_PrivateInboxMoveTest_probe(
        mut env: JNIEnv<'_>,
        _: JClass<'_>,
        root: JString<'_>,
    ) -> jint {
        let Ok(java) = env.get_string(&root) else {
            return IO_FIXTURE;
        };
        let path: String = java.into();
        run(Path::new(&path)).unwrap_or(IO_FIXTURE)
    }
}
