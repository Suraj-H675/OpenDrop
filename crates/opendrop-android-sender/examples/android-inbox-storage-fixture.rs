//! Local filesystem capability check loaded only by Android instrumentation.
//! This is not an OpenDrop receipt, consent, peer, network or app entry point.
#[cfg(target_os = "android")]
mod android_fixture {
    use jni::{
        objects::{JClass, JString},
        sys::jint,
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

    fn run(root: &Path) -> std::io::Result<jint> {
        let root: File = open(root, OPEN_DIRECTORY, Mode::empty())?.into();
        let info = root.metadata()?;
        if info.uid() != rustix::process::geteuid().as_raw() || info.mode() & 0o7777 != 0o700 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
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

        renameat_with(&stage, "data", &objects, "received", RenameFlags::NOREPLACE)?;
        fsync(&objects)?;
        fsync(&stage)?;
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
