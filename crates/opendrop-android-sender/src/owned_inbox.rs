//! Common local Android writer/storage lease. It does not authorize a user,
//! accept an offer, listen, or commit any transfer.
use crate::android_storage_root::{check_directory, pin_app_files_root, INBOX_DIRECTORY};
use opendrop_core::Error;
use rustix::fs::{flock, fsync, mkdirat, openat, statat, AtFlags, FlockOperation, Mode, OFlags};
use std::{fs::File, os::unix::fs::MetadataExt};

type Result<T> = std::result::Result<T, Error>;

fn os(error: rustix::io::Errno) -> Error {
    Error::Io(error.into())
}

pub(crate) fn private_dir(parent: &File, name: &str) -> Result<File> {
    let opened: File = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(os)?
    .into();
    let metadata = opened.metadata()?;
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
        return Err(Error::Unauthorized);
    }
    Ok(opened)
}

pub(crate) fn create_owned_dir(
    parent: &File,
    basename: &str,
    require_live: &mut impl FnMut() -> Result<()>,
) -> Result<File> {
    require_live()?;
    match mkdirat(parent, basename, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(os(error)),
    }
    let directory = private_dir(parent, basename)?;
    // Refuse unexpected existing directories instead of chmod/replacing them.
    if directory.metadata()?.mode() & 0o7777 != 0o700 {
        return Err(Error::Unauthorized);
    }
    Ok(directory)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct InboxLayoutStamp {
    inbox: DirectoryStamp,
    staging: DirectoryStamp,
    objects: DirectoryStamp,
}

impl InboxLayoutStamp {
    fn of(root: &File, inbox: &File, staging: &File, objects: &File) -> Result<Self> {
        let owned = |directory: &File| {
            check_directory(directory, true)?;
            if directory.metadata()?.mode() & 0o7777 != 0o700 {
                return Err(Error::Unauthorized);
            }
            DirectoryStamp::of(directory)
        };
        let stamp = Self {
            inbox: owned(inbox)?,
            staging: owned(staging)?,
            objects: owned(objects)?,
        };
        let root_device = root.metadata()?.dev();
        if [stamp.inbox, stamp.staging, stamp.objects]
            .iter()
            .any(|directory| directory.device != root_device)
        {
            return Err(Error::Unauthorized);
        }
        Ok(stamp)
    }

    fn reopen(root: &File, inbox: &File) -> Result<Self> {
        let staging = private_dir(inbox, "staging")?;
        let objects = private_dir(inbox, "objects")?;
        Self::of(root, inbox, &staging, &objects)
    }
}

fn initialize_owned_children(
    app_files: &File,
    inbox: &File,
    mut require_live: impl FnMut() -> Result<()>,
) -> Result<InboxLayoutStamp> {
    let stage = create_owned_dir(inbox, "staging", &mut require_live)?;
    let objects = create_owned_dir(inbox, "objects", &mut require_live)?;
    let layout = InboxLayoutStamp::of(app_files, inbox, &stage, &objects)?;
    require_live()?;
    fsync(&stage).map_err(os)?;
    fsync(&objects).map_err(os)?;
    fsync(inbox).map_err(os)?;
    fsync(app_files).map_err(os)?;
    Ok(layout)
}

#[cfg(test)]
pub(crate) fn initialize_layout(
    app_files: &File,
    mut require_live: impl FnMut() -> Result<()>,
) -> Result<File> {
    check_directory(app_files, false)?;
    let inbox = create_owned_dir(app_files, INBOX_DIRECTORY, &mut require_live)?;
    let _writer = lock_inbox_writer(&inbox, &mut require_live)?;
    initialize_owned_children(app_files, &inbox, require_live)?;
    Ok(inbox)
}

pub(crate) const WRITER_LOCK: &str = "writer.lock";

pub(crate) fn lock_inbox_writer(
    inbox: &File,
    mut require_live: impl FnMut() -> Result<()>,
) -> Result<File> {
    require_live()?;
    check_directory(inbox, true)?;
    let lock: File = openat(
        inbox,
        WRITER_LOCK,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(os)?
    .into();
    require_owned_lock(inbox, &lock)?;
    // Even another worker within this process must use a separate open.
    // Never wait, unlink the lock, or proceed without exclusive ownership.
    flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(os)?;
    require_owned_lock(inbox, &lock)?;
    require_live()?;
    Ok(lock)
}

fn require_owned_lock(inbox: &File, lock: &File) -> Result<()> {
    let owned = lock.metadata()?;
    let named = statat(inbox, WRITER_LOCK, AtFlags::SYMLINK_NOFOLLOW).map_err(os)?;
    if !owned.is_file()
        || owned.uid() != rustix::process::geteuid().as_raw()
        || owned.mode() & 0o7777 != 0o600
        || owned.nlink() != 1
        || owned.dev() != inbox.metadata()?.dev()
        || (owned.dev(), owned.ino()) != (named.st_dev as u64, named.st_ino as u64)
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

pub(crate) const JOURNAL_FILE: &str = "journal.sqlite";

pub(crate) struct InboxBinding {
    app_path: std::path::PathBuf,
    canonical: std::path::PathBuf,
    root_stamp: DirectoryStamp,
    layout: InboxLayoutStamp,
}

impl InboxBinding {
    fn checked(&self, writer: &File) -> Result<File> {
        let (root, canonical) = pin_app_files_root(&self.app_path)?;
        let inbox = private_dir(&root, INBOX_DIRECTORY)?;
        if canonical != self.canonical
            || DirectoryStamp::of(&root)? != self.root_stamp
            || InboxLayoutStamp::reopen(&root, &inbox)? != self.layout
        {
            return Err(Error::Unauthorized);
        }
        require_owned_lock(&inbox, writer)?;
        Ok(inbox)
    }

    fn journal_identity(&self, inbox: &File) -> Result<Option<DirectoryStamp>> {
        // Do not open another handle to SQLite's live database. Closing
        // a second descriptor on the same inode can release process-wide
        // POSIX locks held by SQLite's Unix VFS. The lease uses a different
        // inode and cannot substitute for those locks.
        let info = match statat(inbox, JOURNAL_FILE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(info) => info,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(os(error)),
        };
        if rustix::fs::FileType::from_raw_mode(info.st_mode) != rustix::fs::FileType::RegularFile
            || info.st_uid != rustix::process::geteuid().as_raw()
            || info.st_mode & 0o7777 != 0o600
            || info.st_nlink != 1
            || info.st_dev as u64 != self.layout.inbox.device
        {
            return Err(Error::Unauthorized);
        }
        Ok(Some(DirectoryStamp {
            device: info.st_dev as u64,
            inode: info.st_ino as u64,
        }))
    }
}

pub(crate) struct OwnedInbox<J> {
    pub(crate) app_files: File,
    pub(crate) binding: InboxBinding,
    pub(crate) journal_identity: DirectoryStamp,
    // The journal must close before the writer lock is released.
    pub(crate) journal: J,
    pub(crate) writer: File,
}

impl<J> OwnedInbox<J> {
    pub(crate) fn revalidate(&self) -> Result<()> {
        verify_owned_journal(&self.binding, &self.writer, self.journal_identity)
    }
}

pub(crate) fn verify_owned_journal(
    binding: &InboxBinding,
    writer: &File,
    identity: DirectoryStamp,
) -> Result<()> {
    let inbox = binding.checked(writer)?;
    if binding.journal_identity(&inbox)? != Some(identity) {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

// Storage only. Its production caller supplies the original owner's
// liveness and Journal::open_android_inbox. Test code can exercise the exact
// path/lock transitions with a disposable journal, without a peer or grant.
pub(crate) fn open_owned_inbox<J>(
    app_files: &std::path::Path,
    mut require_live: impl FnMut() -> Result<()>,
    open_journal: impl FnOnce(&std::path::Path) -> Result<J>,
) -> Result<OwnedInbox<J>> {
    require_live()?;
    let (root, canonical) = pin_app_files_root(app_files)?;
    let inbox = create_owned_dir(&root, INBOX_DIRECTORY, &mut require_live)?;
    // Do not create child dirs or touch SQLite until this owner has the lock.
    let writer = lock_inbox_writer(&inbox, &mut require_live)?;
    let layout = initialize_owned_children(&root, &inbox, &mut require_live)?;
    let binding = InboxBinding {
        app_path: app_files.to_path_buf(),
        canonical,
        root_stamp: DirectoryStamp::of(&root)?,
        layout,
    };

    let before = binding.journal_identity(&binding.checked(&writer)?)?;
    require_live()?;
    let journal_path = binding.canonical.join(INBOX_DIRECTORY).join(JOURNAL_FILE);
    let journal = open_journal(&journal_path)?;
    let current = binding.checked(&writer)?;
    let after = binding
        .journal_identity(&current)?
        .ok_or(Error::Unauthorized)?;
    if before.is_some_and(|identity| identity != after) {
        return Err(Error::Unauthorized);
    }
    fsync(&current).map_err(os)?;
    require_live()?;
    Ok(OwnedInbox {
        app_files: root,
        binding,
        journal_identity: after,
        journal,
        writer,
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct DirectoryStamp {
    pub(crate) device: u64,
    pub(crate) inode: u64,
}

impl DirectoryStamp {
    pub(crate) fn of(dir: &File) -> Result<Self> {
        let m = dir.metadata()?;
        Ok(Self {
            device: m.dev(),
            inode: m.ino(),
        })
    }
}
