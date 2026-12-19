use std::fs;
use std::path::Path;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct FileMetaIdentity {
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
    pub ctime_secs: i64,
    pub ctime_nanos: i64,
    pub len: u64,
    pub mode: u32,
}

/// A timestamp without a usable file ID cannot establish that the same file is still present.
pub fn extract_file_meta_identity(path: &Path, meta: &fs::Metadata) -> Option<FileMetaIdentity> {
    let identity = file_stamp_from_meta(path, meta);
    (identity.ino != 0 && metadata_mtime_tuple(meta).is_some()).then_some(identity)
}

pub fn file_mode_from_meta(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        u32::from(meta.permissions().readonly())
    }
}

pub fn metadata_mtime_tuple(meta: &fs::Metadata) -> Option<(i64, u32, u64)> {
    let mtime = meta.modified().ok()?;
    let dur = mtime.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some((dur.as_secs() as i64, dur.subsec_nanos(), meta.len()))
}

pub fn file_stamp_from_meta(path: &Path, meta: &fs::Metadata) -> FileMetaIdentity {
    let (mtime_secs, mtime_nanos, len) = metadata_mtime_tuple(meta).unwrap_or((0, 0, meta.len()));
    let mode = file_mode_from_meta(meta);
    #[cfg(unix)]
    let (dev, ino, ctime_secs, ctime_nanos) = {
        let _ = path;
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec())
    };
    #[cfg(windows)]
    let (dev, ino, ctime_secs, ctime_nanos) =
        crate::query_file_os_identity(path).unwrap_or((0, 0, 0, 0));
    #[cfg(not(any(unix, windows)))]
    let (dev, ino, ctime_secs, ctime_nanos) = {
        let _ = path;
        (0u64, 0u64, 0i64, 0i64)
    };
    FileMetaIdentity {
        mtime_secs,
        mtime_nanos,
        ctime_secs,
        ctime_nanos,
        dev,
        ino,
        len,
        mode,
    }
}
