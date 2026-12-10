//! Paths originate only in the local picker. Pin the actual object, never a
//! path to be resolved again when it is time to send.
use rustix::fs::{fstatfs, mkdirat, open, openat, Mode, OFlags};
use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::unix::{fs::MetadataExt, io::AsRawFd},
    path::{Component, Path},
};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unsupported local selection",
    )
}

fn parent(path: &Path) -> io::Result<(File, &OsStr)> {
    // Reject '..', symlinks (including ancestors), relative and empty names.
    let (mut parts, name) = (path.components(), path.file_name().ok_or_else(invalid)?);
    if !matches!(parts.next(), Some(Component::RootDir)) {
        return Err(invalid());
    }
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut dir = open("/", flags, Mode::empty())?;
    let mut parts = parts.peekable();
    while let Some(c) = parts.next() {
        let Component::Normal(part) = c else {
            return Err(invalid());
        };
        if parts.peek().is_some() {
            dir = openat(&dir, part, flags, Mode::empty())?;
        }
    }
    Ok((dir.into(), name))
}

// Conservative positive list: not /proc, sysfs, device nodes, FUSE/portal or
// network mounts. Other valid local filesystems may be supported separately.
fn supported_fs(fd: &File) -> io::Result<()> {
    let kind = fstatfs(fd)?.f_type;
    if matches!(
        kind,
        libc::EXT4_SUPER_MAGIC
            | libc::BTRFS_SUPER_MAGIC
            | libc::XFS_SUPER_MAGIC
            | libc::F2FS_SUPER_MAGIC
            | libc::TMPFS_MAGIC
    ) {
        Ok(())
    } else {
        Err(invalid())
    }
}

pub(super) fn fresh_profile(path: &Path) -> io::Result<File> {
    let (dir, name) = parent(path)?;
    supported_fs(&dir)?;
    let meta = dir.metadata()?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(invalid());
    }
    // EEXIST, even for an empty directory, is never evidence of a fresh
    // profile. No files, journal or persisted keys are written in this root.
    mkdirat(&dir, name, Mode::RWXU)?;
    let profile: File = openat(
        &dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into();
    let m = profile.metadata()?;
    if m.uid() != meta.uid() || m.mode() & 0o777 != 0o700 {
        return Err(invalid());
    }
    Ok(profile)
}

pub(super) fn pin_source(path: &Path) -> io::Result<(File, String)> {
    let (dir, name) = parent(path)?;
    let name = name.to_str().ok_or_else(invalid)?;
    opendrop_core::identity::validate_file_name(name).map_err(|_| invalid())?;
    // O_PATH first: even picking a FIFO/device cannot cause a blocking open
    // or activate its driver. Only reopen the checked *pinned inode*, not the
    // picker pathname. No filesystem path supplied by the peer is accepted.
    let pin: File = openat(
        &dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into();
    supported_fs(&pin)?;
    let first = pin.metadata()?;
    if !first.is_file() {
        return Err(invalid());
    }
    let proc_fds = open(
        "/proc/self/fd",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if fstatfs(&proc_fds)?.f_type != libc::PROC_SUPER_MAGIC {
        return Err(invalid());
    }
    let fd: File = openat(
        &proc_fds,
        pin.as_raw_fd().to_string(),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into();
    let now = fd.metadata()?;
    if !now.is_file() || now.dev() != first.dev() || now.ino() != first.ino() {
        return Err(invalid());
    }
    Ok((fd, name.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    #[test]
    fn picker_pins_selected_file_and_refuses_links_escapes_and_special_paths() {
        let root = tempfile::tempdir().unwrap();
        let d = root.path();
        std::fs::write(d.join("chosen"), b"owned").unwrap();
        let (mut file, name) = pin_source(&d.join("chosen")).unwrap();
        std::fs::rename(d.join("chosen"), d.join("old")).unwrap();
        std::fs::write(d.join("chosen"), b"other").unwrap();
        let mut content = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut content).unwrap();
        assert_eq!(
            (name.as_str(), content.as_slice()),
            ("chosen", b"owned".as_slice())
        );
        symlink(d.join("old"), d.join("alias")).unwrap();
        symlink(d, d.join("linked-dir")).unwrap();
        for path in [
            d.join("alias"),
            d.join("linked-dir/chosen"),
            d.join("../escape"),
            d.to_owned(),
            "/proc/version".into(),
            "/dev/null".into(),
            "relative".into(),
        ] {
            assert!(pin_source(&path).is_err(), "{path:?}");
        }
    }
    #[test]
    fn only_exclusively_created_profile_in_owner_controlled_parent_is_eligible() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path();
        let d = parent.join("new");
        let f = fresh_profile(&d).unwrap();
        assert_eq!(f.metadata().unwrap().mode() & 0o777, 0o700);
        assert!(fresh_profile(&d).is_err());
        std::fs::write(d.join("protected"), b"unchanged").unwrap();
        assert!(fresh_profile(&d).is_err());
        symlink(&d, parent.join("linked")).unwrap();
        assert!(fresh_profile(&parent.join("linked")).is_err());
        assert!(fresh_profile(&parent.join("linked/new")).is_err());
        assert_eq!(std::fs::read(d.join("protected")).unwrap(), b"unchanged");
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(fresh_profile(&parent.join("another")).is_err());
    }
}
