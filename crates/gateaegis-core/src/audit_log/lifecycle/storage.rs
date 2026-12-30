use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use super::super::{Head, invalid_data};

pub(super) const BACKUP_CHECKPOINT: &str = ".gateaegis-audit-checkpoint";

pub(in crate::audit_log) fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

// Windows does not expose the Unix directory sync operation through std.
#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
pub(in crate::audit_log) fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(parent(path))?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(super) fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn directory(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_dir() {
        return Err(invalid_data("audit storage requires a direct directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "audit storage directory must be owner-only",
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & REPARSE_POINT != 0 {
            return Err(invalid_data("audit storage directory is a reparse point"));
        }
    }
    path.canonicalize()
}

pub(super) fn separate(a: &Path, b: &Path) -> io::Result<()> {
    if a.starts_with(b) || b.starts_with(a) {
        return Err(invalid_data("audit storage directories must be disjoint"));
    }
    Ok(())
}

pub(super) fn read_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    let file = crate::security_log::open_protected_file(path, options)?;
    let metadata = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.nlink() != 1 {
            return Err(invalid_data("audit storage file must have one link"));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(invalid_data("audit storage file is a reparse point"));
        }
    }
    Ok(file)
}

pub(super) struct Layout {
    pub(super) directory: PathBuf,
    name: String,
}

impl Layout {
    pub(super) fn new(directory: PathBuf, name: &str) -> Self {
        Self {
            directory,
            name: name.to_owned(),
        }
    }

    pub(super) fn active(&self) -> PathBuf {
        self.directory.join(&self.name)
    }

    pub(super) fn marker(&self) -> PathBuf {
        self.directory.join(format!(".{}.audit-managed", self.name))
    }

    pub(super) fn lock(&self, create: bool) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(create);
        let file = crate::security_log::open_protected_file(
            &self.directory.join(format!(".{}.audit-lock", self.name)),
            options,
        )?;
        fs2::FileExt::try_lock_exclusive(&file)?;
        Ok(file)
    }

    fn segment_prefix(&self) -> String {
        format!(".{}.audit-", self.name)
    }

    pub(super) fn segment(&self, end: u64) -> PathBuf {
        self.directory
            .join(format!("{}{end:020}.jsonl", self.segment_prefix()))
    }

    pub(super) fn segments(&self) -> io::Result<BTreeMap<u64, PathBuf>> {
        self.segments_bounded(usize::MAX)
    }

    pub(super) fn segments_bounded(&self, limit: usize) -> io::Result<BTreeMap<u64, PathBuf>> {
        let mut segments = BTreeMap::new();
        for entry in self.directory.read_dir()? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(end) = self.segment_end(&name)? {
                if segments.len() >= limit {
                    return Err(io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        "audit segment inventory limit exceeded",
                    ));
                }
                segments.insert(end, entry.path());
            }
        }
        Ok(segments)
    }

    pub(super) fn segment_end(&self, name: &std::ffi::OsStr) -> io::Result<Option<u64>> {
        let prefix = self.segment_prefix();
        let Some(number) = name
            .to_str()
            .and_then(|name| name.strip_prefix(&prefix))
            .and_then(|name| name.strip_suffix(".jsonl"))
        else {
            return Ok(None);
        };
        let end = number
            .parse::<u64>()
            .map_err(|_| invalid_data("invalid audit segment name"))?;
        if end == 0 || format!("{end:020}") != number {
            return Err(invalid_data("invalid audit segment name"));
        }
        Ok(Some(end))
    }
}

pub(super) fn checkpoint(path: &Path) -> io::Result<Head> {
    let mut value = String::new();
    read_file(path)?.take(96).read_to_string(&mut value)?;
    let head: Head = value.trim_end_matches('\n').parse()?;
    if value != format!("{head}\n") {
        return Err(invalid_data("invalid audit checkpoint file"));
    }
    Ok(head)
}

/// Publish a complete, synced file. Non-replacing writes protect recovery sources
/// and exports even if a destination appears during the operation.
pub(super) fn publish(path: &Path, source: &mut impl Read, replace: bool) -> io::Result<()> {
    publish_prefixed(path, source, replace, ".audit-tmp-")
}

pub(super) fn publish_prefixed(
    path: &Path,
    source: &mut impl Read,
    replace: bool,
    prefix: &str,
) -> io::Result<()> {
    let mut temp = tempfile::Builder::new()
        .prefix(prefix)
        .tempfile_in(parent(path))?;
    io::copy(source, temp.as_file_mut())?;
    temp.as_file_mut().flush()?;
    temp.as_file().sync_all()?;
    let file = if replace {
        persist_replacing(temp, path)
    } else {
        temp.persist_noclobber(path)
    }
    .map_err(|error| error.error)?;
    file.sync_all()?;
    sync_parent(path)
}

fn persist_replacing(
    temp: tempfile::NamedTempFile,
    path: &Path,
) -> Result<File, tempfile::PersistError> {
    // A snapshot reader or scanner can briefly prevent replacement on Windows.
    // Retry the same synced temporary file without unlinking the destination.
    #[cfg(windows)]
    let mut temp = temp;
    #[cfg(windows)]
    for delay_ms in [10, 20, 40, 80] {
        match temp.persist(path) {
            Err(error) if matches!(error.error.raw_os_error(), Some(5 | 32 | 33)) => {
                temp = error.file;
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            result => return result,
        }
    }
    temp.persist(path)
}

pub(super) fn write_checkpoint(path: &Path, head: Head, replace: bool) -> io::Result<()> {
    publish(path, &mut format!("{head}\n").as_bytes(), replace)
}

pub(super) fn equal(a: &Path, b: &Path) -> io::Result<()> {
    let mut a = BufReader::new(read_file(a)?);
    let mut b = BufReader::new(read_file(b)?);
    loop {
        let left = a.fill_buf()?;
        let right = b.fill_buf()?;
        let count = left.len().min(right.len());
        if left[..count] != right[..count] || (count == 0 && left.len() != right.len()) {
            return Err(invalid_data("audit copies disagree"));
        }
        if count == 0 {
            return Ok(());
        }
        a.consume(count);
        b.consume(count);
    }
}

pub(super) fn copy(from: &Path, to: &Path) -> io::Result<()> {
    if !exists(to)? {
        publish(to, &mut read_file(from)?, false)?;
    }
    equal(from, to)
}
