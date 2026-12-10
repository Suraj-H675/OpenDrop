//! Read-only app-private Android receive object observation. The receiver
//! journal decides visibility; directory entries cannot grant it.
use opendrop_core::{journal::FileOffer, wire::MAX_FILE};
use rustix::fs::{fcntl_getfl, openat, Mode, OFlags};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    io,
    os::unix::fs::{FileExt, MetadataExt},
};

const REFERENCE_PREFIX: &str = "android-inbox-v1/";
pub(crate) const INBOX_DIRECTORY: &str = "opendrop-received-v1";

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "invalid OpenDrop receive object",
    )
}

fn check_read_only(file: &File) -> io::Result<()> {
    // Bionic's fcntl is available at the app's native minimum SDK. The
    // Android Java Os.fcntlInt wrapper cannot be used below API 30.
    let flags = fcntl_getfl(file)?;
    if flags & OFlags::ACCMODE != OFlags::RDONLY || flags.contains(OFlags::PATH) {
        return Err(denied());
    }
    Ok(())
}

fn check_directory(dir: &File, private: bool) -> io::Result<()> {
    let meta = dir.metadata()?;
    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o002 != 0 {
        return Err(denied());
    }
    // Android creates Context.filesDir mode 0771. Its app-UID group is
    // the same security principal; still forbid a foreign writable group.
    // Inside that anchor the actual OpenDrop storage must be private 0700.
    let mode = meta.mode();
    if (private && mode & 0o077 != 0)
        || (!private && mode & 0o020 != 0 && (gid != uid || meta.gid() != gid))
    {
        return Err(denied());
    }
    Ok(())
}

fn directory(parent: &File, name: &str) -> io::Result<File> {
    let dir: File = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?
    .into();
    check_directory(&dir, true)?;
    Ok(dir)
}

pub(crate) struct ReceivedStorage {
    objects: File,
}

impl ReceivedStorage {
    /// Receives only an already opened app credential-encrypted files root.
    /// Browsing the provider never creates a receive object or state directory.
    pub(crate) fn open_existing(app_files: &File) -> io::Result<Self> {
        check_directory(app_files, false)?;
        let inbox = directory(app_files, INBOX_DIRECTORY)?;
        let objects = directory(&inbox, "objects")?;
        Ok(Self { objects })
    }

    /// Supply only the recorded app-local reference and exact committed offer.
    /// Reopen the original protected inode, verify actual bytes and start at
    /// offset zero; a read-only descriptor cannot modify the committed source.
    pub(crate) fn inspect_cancellable(
        &self,
        reference: &str,
        offer: &FileOffer,
        mut check: impl FnMut() -> io::Result<()>,
    ) -> io::Result<File> {
        check()?;
        let id = ObjectRef::parse(reference)?;
        let file: File = openat(
            &self.objects,
            id.name,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        check_read_only(&file)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
            || meta.dev() != id.dev
            || meta.ino() != id.inode
            || meta.len() != offer.bytes
            || offer.bytes > MAX_FILE
        {
            return Err(denied());
        }
        let mut bytes = [0; 32 * 1024];
        let mut pos = 0;
        let mut hash = Sha256::new();
        while pos < offer.bytes {
            check()?;
            let limit = (offer.bytes - pos).min(bytes.len() as u64) as usize;
            let used = file.read_at(&mut bytes[..limit], pos)?;
            if used == 0 {
                return Err(denied());
            }
            hash.update(&bytes[..used]);
            pos += used as u64;
        }
        if file.read_at(&mut bytes[..1], pos)? != 0
            || stamp(&meta) != stamp(&file.metadata()?)
            || crate::sender::hex_sha(&hash.finalize()) != offer.sha256.as_str()
        {
            return Err(denied());
        }
        check()?;
        Ok(file)
    }
}

struct ObjectRef<'a> {
    name: &'a str,
    dev: u64,
    inode: u64,
}

impl<'a> ObjectRef<'a> {
    fn parse(s: &'a str) -> io::Result<Self> {
        let mut parts = s
            .strip_prefix(REFERENCE_PREFIX)
            .ok_or_else(denied)?
            .split(':');
        let name = parts
            .next()
            .filter(|key| {
                key.len() == 32
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            .ok_or_else(denied)?;
        let number = |part: Option<&str>| -> io::Result<u64> {
            let raw = part.ok_or_else(denied)?;
            let n = raw.parse::<u64>().map_err(|_| denied())?;
            if n.to_string() != raw {
                return Err(denied());
            }
            Ok(n)
        };
        let dev = number(parts.next())?;
        let inode = number(parts.next())?;
        if inode == 0 || parts.next().is_some() {
            return Err(denied());
        }
        Ok(Self { name, dev, inode })
    }
}

fn stamp(m: &Metadata) -> (u64, u64, i64, i64, i64, i64) {
    (
        m.len(),
        m.ino(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use opendrop_core::identity::{KeyFingerprint, Sha256Digest, TransferId};
    use std::{
        fs,
        io::{Read, Write},
        os::unix::fs::PermissionsExt,
    };

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn setup(bytes: &[u8]) -> (tempfile::TempDir, ReceivedStorage, String, FileOffer) {
        let temp = tempfile::tempdir().unwrap();
        let objects = temp.path().join(INBOX_DIRECTORY).join("objects");
        fs::create_dir_all(&objects).unwrap();
        for dir in [objects.parent().unwrap(), &objects] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = objects.join(ID);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let meta = fs::metadata(path).unwrap();
        let reference = format!("{REFERENCE_PREFIX}{ID}:{}:{}", meta.dev(), meta.ino());
        let offer = FileOffer {
            id: TransferId::parse(&"a".repeat(32)).unwrap(),
            peer: KeyFingerprint::parse(&"b".repeat(64)).unwrap(),
            manifest: Sha256Digest::parse(&"c".repeat(64)).unwrap(),
            name: "example.txt".to_owned(),
            bytes: bytes.len() as u64,
            sha256: Sha256Digest::parse(&crate::sender::hex_sha(&Sha256::digest(bytes))).unwrap(),
        };
        let store = ReceivedStorage::open_existing(&File::open(temp.path()).unwrap()).unwrap();
        (temp, store, reference, offer)
    }

    #[test]
    fn exact_open_is_read_only_and_starts_at_zero() {
        for bytes in [b"".as_slice(), b"readback"] {
            let (_temp, store, reference, offer) = setup(bytes);
            let mut result = store
                .inspect_cancellable(&reference, &offer, || Ok(()))
                .unwrap();
            let mut actual = Vec::new();
            result.read_to_end(&mut actual).unwrap();
            assert_eq!(actual, bytes);
            assert!(result.write_all(b"invalid").is_err());
        }
    }

    #[test]
    fn cannot_hand_off_a_writable_or_path_only_descriptor() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("descriptor-fixture");
        fs::write(&file, b"fixture").unwrap();
        assert!(check_read_only(&File::open(&file).unwrap()).is_ok());
        for flags in [OFlags::WRONLY, OFlags::RDWR, OFlags::PATH] {
            let descriptor: File = rustix::fs::open(&file, flags, Mode::empty())
                .unwrap()
                .into();
            assert_eq!(
                check_read_only(&descriptor).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn stale_digest_alias_and_mid_open_cancellation_are_refused() {
        let (temp, store, reference, offer) = setup(b"original");
        let mut checks = 0;
        assert!(store
            .inspect_cancellable(&reference, &offer, || {
                checks += 1;
                if checks > 1 {
                    Err(denied())
                } else {
                    Ok(())
                }
            })
            .is_err());
        let path = temp.path().join(INBOX_DIRECTORY).join("objects").join(ID);
        fs::write(path, b"changed!").unwrap();
        assert!(store
            .inspect_cancellable(&reference, &offer, || Ok(()))
            .is_err());
        assert!(store
            .inspect_cancellable("android-inbox-v1/../../name", &offer, || Ok(()))
            .is_err());
    }

    #[test]
    fn opening_the_missing_inbox_never_creates_it() {
        let temp = tempfile::tempdir().unwrap();
        assert!(ReceivedStorage::open_existing(&File::open(temp.path()).unwrap()).is_err());
        assert!(!temp.path().join(INBOX_DIRECTORY).exists());
    }

    #[test]
    fn android_files_anchor_does_not_relax_the_private_inbox() {
        let (temp, _, _, _) = setup(b"original");
        let root = File::open(temp.path()).unwrap();
        let chmod =
            |file, mode| fs::set_permissions(file, fs::Permissions::from_mode(mode)).unwrap();
        chmod(temp.path(), 0o771);
        let meta = root.metadata().unwrap();
        let app_group =
            meta.gid() == meta.uid() && meta.gid() == rustix::process::getegid().as_raw();
        assert_eq!(ReceivedStorage::open_existing(&root).is_ok(), app_group);
        chmod(temp.path(), 0o777);
        assert!(ReceivedStorage::open_existing(&root).is_err());
        chmod(temp.path(), 0o700);
        fs::set_permissions(
            temp.path().join(INBOX_DIRECTORY),
            fs::Permissions::from_mode(0o771),
        )
        .unwrap();
        assert!(ReceivedStorage::open_existing(&root).is_err());
    }
}
