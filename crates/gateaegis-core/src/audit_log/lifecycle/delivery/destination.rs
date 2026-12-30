use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, File, OpenOptions};

use super::super::{Layout, invalid_data, storage};
use super::source::{Segment, Snapshot, verify_copy};
use super::{Code, StorageSettings};

const MARKER: &str = ".gateaegis-audit-destination";
const STAGED: &str = ".gateaegis-audit-incoming";
const LOCK: &str = ".gateaegis-audit-delivery-lock";

pub(super) struct Destination {
    dir: Dir,
    _lock: std::fs::File,
    layout: Layout,
}

impl Destination {
    pub fn open(settings: &StorageSettings, layout: Layout) -> io::Result<Self> {
        let directory = storage::directory(&layout.directory)?;
        let dir = Dir::open_ambient_dir(directory, ambient_authority())?;
        let expected = format!("gateaegis-audit-delivery-v1\n{}\n", settings.stream);
        let mut marker = Vec::new();
        read(&dir, Path::new(MARKER))?
            .take(expected.len() as u64 + 1)
            .read_to_end(&mut marker)?;
        if marker != expected.as_bytes() {
            return Err(invalid_data("invalid audit delivery destination marker"));
        }
        let mut options = private_options();
        options.read(true).write(true).create(true);
        if let Ok(metadata) = dir.symlink_metadata(LOCK) {
            check_file(&metadata)?;
        }
        let lock = dir.open_with(LOCK, &options)?;
        check_file(&lock.metadata()?)?;
        let lock = lock.into_std();
        fs2::FileExt::try_lock_exclusive(&lock)?;
        // The lock covers the single temporary name, including interrupted writes.
        match dir.remove_file(STAGED) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(Self {
            dir,
            _lock: lock,
            layout,
        })
    }

    pub fn reconcile(&self, source: &Snapshot, acknowledged: u64) -> Result<u64, Code> {
        let mut count = 0;
        let mut newest = 0;
        for entry in self.dir.entries().map_err(|_| Code::StorageUnavailable)? {
            let name = entry.map_err(|_| Code::StorageUnavailable)?.file_name();
            let Some(end) = self
                .layout
                .segment_end(&name)
                .map_err(|_| Code::StorageIntegrity)?
            else {
                if name == MARKER || name == LOCK {
                    continue;
                }
                return Err(Code::StorageIntegrity);
            };
            let segment = source.segments.get(&end).ok_or(Code::StorageIntegrity)?;
            self.verify(Path::new(&name), segment)?;
            count += 1;
            newest = newest.max(end);
        }
        if newest < acknowledged || count != source.segments.range(..=newest).count() {
            return Err(Code::StorageIntegrity);
        }
        Ok(newest)
    }

    pub fn publish(&self, from: &Path, segment: &Segment) -> Result<(), Code> {
        let name = self.filename(segment.head.sequence)?;
        let mut options = private_options();
        options.write(true).create_new(true);
        let mut temp = self
            .dir
            .open_with(STAGED, &options)
            .map_err(|_| Code::StorageUnavailable)?;
        let result = self.stage(from, segment, &name, &mut temp);
        drop(temp);
        let cleanup = self.dir.remove_file(STAGED);
        result?;
        cleanup.map_err(|_| Code::StorageUnavailable)?;
        self.verify(&name, segment)?;
        self.sync()
    }

    fn stage(
        &self,
        from: &Path,
        segment: &Segment,
        name: &Path,
        temp: &mut File,
    ) -> Result<(), Code> {
        let mut source = storage::read_file(from)
            .map_err(|_| Code::SpoolIntegrity)?
            .take(segment.len.saturating_add(1));
        io::copy(&mut source, temp).map_err(|_| Code::StorageUnavailable)?;
        temp.flush().map_err(|_| Code::StorageUnavailable)?;
        temp.sync_all().map_err(|_| Code::StorageUnavailable)?;
        self.verify(Path::new(STAGED), segment)?;
        match self.dir.hard_link(STAGED, &self.dir, name) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                self.verify(name, segment)
            }
            Err(_) => Err(Code::StorageUnavailable),
        }
    }

    #[cfg_attr(not(unix), allow(clippy::unused_self, clippy::unnecessary_wraps))]
    pub fn sync(&self) -> Result<(), Code> {
        #[cfg(unix)]
        self.dir
            .open(".")
            .and_then(|dir| dir.sync_all())
            .map_err(|_| Code::StorageUnavailable)?;
        Ok(())
    }

    fn verify(&self, name: &Path, segment: &Segment) -> Result<(), Code> {
        let file = read(&self.dir, name).map_err(|error| classify(error.kind()))?;
        verify_copy(file, segment).map_err(|error| classify(error.kind()))
    }

    fn filename(&self, sequence: u64) -> Result<PathBuf, Code> {
        self.layout
            .segment(sequence)
            .file_name()
            .map(PathBuf::from)
            .ok_or(Code::StorageIntegrity)
    }
}

fn classify(kind: io::ErrorKind) -> Code {
    match kind {
        io::ErrorKind::InvalidData | io::ErrorKind::NotFound => Code::StorageIntegrity,
        _ => Code::StorageUnavailable,
    }
}

fn read(dir: &Dir, name: &Path) -> io::Result<File> {
    check_file(&dir.symlink_metadata(name)?)?;
    let mut options = private_options();
    options.read(true);
    let file = dir.open_with(name, &options)?;
    check_file(&file.metadata()?)?;
    Ok(file)
}

fn private_options() -> OpenOptions {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        use rustix::fs::OFlags;
        opts.mode(0o600)
            .custom_flags(i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits()).unwrap_or(0));
    }
    #[cfg(windows)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        opts.custom_flags(0x0020_0000);
    }
    opts
}

fn check_file(metadata: &cap_std::fs::Metadata) -> io::Result<()> {
    if !metadata.is_file() {
        return Err(invalid_data(
            "audit delivery destination requires regular files",
        ));
    }
    #[cfg(unix)]
    {
        use cap_std::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid_data(
                "audit delivery destination file must be owner-only",
            ));
        }
    }
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt as _;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(invalid_data(
                "audit delivery destination file is a reparse point",
            ));
        }
    }
    Ok(())
}
