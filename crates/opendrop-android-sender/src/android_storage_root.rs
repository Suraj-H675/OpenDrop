//! App-private directory anchors shared by the Android Files reader and
//! dormant inbox writer. No journal mutation, listener or consent entry.
use rustix::fs::{open, Mode, OFlags};
use std::{
    fs::File,
    io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

pub(crate) const INBOX_DIRECTORY: &str = "opendrop-received-v1";

pub(crate) fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "invalid OpenDrop receive object",
    )
}

pub(crate) fn check_directory(dir: &File, private: bool) -> io::Result<()> {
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

fn open_app_files_at(path: &Path) -> io::Result<File> {
    let opened: File = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into();
    check_directory(&opened, false)?;
    Ok(opened)
}

fn canonical_pinned_app_files(path: &Path, pinned: &File) -> io::Result<PathBuf> {
    // NOFOLLOW SQLite rejects even Android's system-owned ancestor alias
    // before reaching the app directory. Resolve *only* Context.filesDir,
    // after pinning its own directory without following the final component.
    // The inbox, journal and object paths are never canonicalized.
    let canonical = std::fs::canonicalize(path)?;
    let original = pinned.metadata()?;
    let resolved = open_app_files_at(&canonical)?.metadata()?;
    if (original.dev(), original.ino()) != (resolved.dev(), resolved.ino()) {
        return Err(denied());
    }
    Ok(canonical)
}

fn plain_absolute_path(path: &Path) -> bool {
    let raw = path.as_os_str().as_bytes();
    // Check the exact spelling passed to open. Path::components() removes
    // some separators and dots; NOFOLLOW must still see the app directory
    // itself as the final component, not a trailing structured suffix.
    raw.first() == Some(&b'/')
        && raw.len() <= 4096
        && raw[1..]
            .split(|byte| *byte == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b".." && !part.contains(&0))
}

pub(crate) fn pin_app_files_root(path: &Path) -> io::Result<(File, PathBuf)> {
    if !plain_absolute_path(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid OpenDrop app files root",
        ));
    }
    let pinned = open_app_files_at(path)?;
    let canonical = canonical_pinned_app_files(path, &pinned)?;
    Ok((pinned, canonical))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn app_root_spelling_must_end_in_one_plain_directory_component() {
        assert!(plain_absolute_path(Path::new("/app/files")));
        for path in [
            "app/files",
            "/",
            "/app//files",
            "/app/files/",
            "/app/files/.",
            "/app/./files",
            "/app/../files",
        ] {
            assert!(!plain_absolute_path(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn platform_parent_alias_resolves_only_to_the_same_pinned_app_files_directory() {
        let temp = tempfile::tempdir().unwrap();
        let platform = temp.path().join("app-data");
        let files = platform.join("files");
        let other = temp.path().join("other");
        fs::create_dir_all(&files).unwrap();
        fs::create_dir(&other).unwrap();
        let alias = temp.path().join("platform-alias");
        std::os::unix::fs::symlink(&platform, &alias).unwrap();
        let original = alias.join("files");
        let (pinned, canonical) = pin_app_files_root(&original).unwrap();
        assert_eq!(canonical, files.canonicalize().unwrap());
        assert!(canonical_pinned_app_files(&other, &pinned).is_err());
        assert!(!files.join(INBOX_DIRECTORY).exists());

        let leaf_alias = temp.path().join("files-alias");
        std::os::unix::fs::symlink(&files, &leaf_alias).unwrap();
        assert!(pin_app_files_root(&leaf_alias).is_err());
        assert!(pin_app_files_root(Path::new("relative")).is_err());
        assert!(pin_app_files_root(Path::new("/")).is_err());
    }
}
