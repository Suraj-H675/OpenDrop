//! Freeze a locally chosen regular file before displaying or transmitting an
//! offer. The UI must supply the descriptor it actually obtained from the
//! owner's selection, not a path provided by a peer. This type never opens a
//! path or grants recipient trust.
use crate::{Result, SendError};
use opendrop_core::{
    identity::{validate_file_name, Sha256Digest},
    wire::MAX_FILE,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    io::{self, Cursor},
    os::unix::fs::{FileExt, MetadataExt},
    sync::atomic::{AtomicBool, Ordering},
};

pub struct SelectedSource {
    name: String,
    digest: Sha256Digest,
    bytes: Box<[u8]>,
}

impl SelectedSource {
    /// Private RAM is bounded by the protocol's single-file limit. Snapshot
    /// once: even an in-place edit after the preview cannot replace the bytes
    /// that will be offered. Positional reads leave the chooser's offset alone.
    pub fn from_owner_selection(file: &File, name: &str, active: &AtomicBool) -> Result<Self> {
        validate_file_name(name)?;
        if !active.load(Ordering::Acquire) {
            return Err(SendError::Cancelled);
        }
        let before = file.metadata()?;
        let size = before.len();
        if !before.is_file() || size > MAX_FILE {
            return Err(SendError::Protocol(
                "select a regular file within the transfer limit",
            ));
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(size as usize)
            .map_err(|_| SendError::Protocol("not enough memory to prepare this file"))?;
        let mut buffer = [0u8; 32 * 1024];
        let mut sha = Sha256::new();
        while bytes.len() < size as usize {
            if !active.load(Ordering::Acquire) {
                return Err(SendError::Cancelled);
            }
            let remaining = (size as usize - bytes.len()).min(buffer.len());
            let count = match file.read_at(&mut buffer[..remaining], bytes.len() as u64) {
                Ok(0) => {
                    return Err(SendError::Protocol(
                        "selected file changed while being prepared",
                    ))
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            sha.update(&buffer[..count]);
            bytes.extend_from_slice(&buffer[..count]);
        }
        // Pseudo-files and some provider handles can report length zero despite
        // having bytes. Refuse rather than misrepresent the item as empty.
        if file.read_at(&mut buffer[..1], size)? != 0 || stamp(&before) != stamp(&file.metadata()?)
        {
            return Err(SendError::Protocol(
                "selected file changed while being prepared",
            ));
        }
        if !active.load(Ordering::Acquire) {
            return Err(SendError::Cancelled);
        }
        Ok(Self {
            name: name.to_owned(),
            digest: Sha256Digest::parse(&crate::sender::hex_sha(&sha.finalize()))?,
            bytes: bytes.into_boxed_slice(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn byte_count(&self) -> u64 {
        self.bytes.len() as u64
    }
    pub fn digest(&self) -> &Sha256Digest {
        &self.digest
    }
    pub(crate) fn into_parts(self) -> (String, u64, Sha256Digest, Cursor<Box<[u8]>>) {
        let size = self.byte_count();
        (self.name, size, self.digest, Cursor::new(self.bytes))
    }
}

fn stamp(m: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    fn offer_keeps_selected_bytes_even_if_original_is_edited_and_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("chosen");
        std::fs::write(&path, b"selected").unwrap();
        let mut f = File::open(&path).unwrap();
        f.seek(SeekFrom::Start(3)).unwrap();
        let source =
            SelectedSource::from_owner_selection(&f, "chosen", &AtomicBool::new(true)).unwrap();
        assert_eq!(f.stream_position().unwrap(), 3);
        assert_eq!(source.name(), "chosen");
        assert_eq!(source.byte_count(), 8);
        assert_eq!(
            source.digest().as_str(),
            format!("{:x}", Sha256::digest(b"selected"))
        );
        std::fs::rename(&path, tmp.path().join("old")).unwrap();
        std::fs::write(tmp.path().join("old"), b"modified").unwrap();
        std::fs::write(&path, b"replaced").unwrap();
        let (_, _, _, mut snap) = source.into_parts();
        let mut b = Vec::new();
        snap.read_to_end(&mut b).unwrap();
        assert_eq!(b, b"selected");
    }

    #[test]
    fn limits_refusals_and_empty_file_are_explicit() {
        let mut f = tempfile::tempfile().unwrap();
        let yes = AtomicBool::new(true);
        assert_eq!(
            SelectedSource::from_owner_selection(&f, "empty", &yes)
                .unwrap()
                .byte_count(),
            0
        );
        assert!(matches!(
            SelectedSource::from_owner_selection(&f, "a", &AtomicBool::new(false)),
            Err(SendError::Cancelled)
        ));
        assert!(SelectedSource::from_owner_selection(&f, "../a", &yes).is_err());
        assert!(SelectedSource::from_owner_selection(
            &File::open(tempfile::tempdir().unwrap().path()).unwrap(),
            "folder",
            &yes
        )
        .is_err());
        f.seek(SeekFrom::Start(MAX_FILE)).unwrap();
        f.write_all(b"x").unwrap();
        assert!(SelectedSource::from_owner_selection(&f, "too-big", &yes).is_err());
    }
}
