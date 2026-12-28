use super::{Result, fs};
use std::{
    fs::{File, Metadata},
    io,
    path::{Component, Path, PathBuf},
};

fn plain_metadata(path: &Path) -> Result<Option<Metadata>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    reject_links(path, &metadata)?;
    Ok(Some(metadata))
}

fn reject_links(path: &Path, metadata: &Metadata) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT also covers junctions and mount points.
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(format!(
                "reparse points are forbidden in tenant paths: {}",
                path.display()
            )
            .into());
        }
    }
    if metadata.is_symlink() {
        return Err(format!(
            "symbolic links are forbidden in tenant paths: {}",
            path.display()
        )
        .into());
    }
    Ok(())
}

pub(super) fn missing(path: &Path) -> Result<bool> {
    Ok(plain_metadata(path)?.is_none())
}

pub(super) fn dir(path: &Path) -> Result<()> {
    if !plain_metadata(path)?.is_some_and(|metadata| metadata.is_dir()) {
        return Err(format!("expected a directory at {}", path.display()).into());
    }
    Ok(())
}

pub(super) fn ensure_dir(path: &Path) -> Result<()> {
    if missing(path)? {
        fs::create_dir(path)?;
    }
    dir(path)
}

fn require_regular_file(path: &Path, metadata: &Metadata) -> Result<()> {
    if !metadata.is_file() {
        return Err(format!("expected a regular file at {}", path.display()).into());
    }
    Ok(())
}

pub(super) fn regular_file(path: &Path) -> Result<bool> {
    let Some(metadata) = plain_metadata(path)? else {
        return Ok(false);
    };
    require_regular_file(path, &metadata)?;
    Ok(true)
}

#[cfg(any(unix, windows))]
fn require_single_link(path: &Path, single_link: bool) -> Result<()> {
    if !single_link {
        return Err(format!(
            "hard links are forbidden in tenant paths: {}",
            path.display()
        )
        .into());
    }
    Ok(())
}

pub(super) fn validate_file_handle(path: &Path, file: &File) -> Result<()> {
    let metadata = file.metadata()?;
    reject_links(path, &metadata)?;
    require_regular_file(path, &metadata)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        require_single_link(path, metadata.nlink() == 1)?;
    }
    #[cfg(windows)]
    {
        use cap_primitives::fs::{_WindowsByHandle, Metadata};
        // Use the handle query from the existing capability filesystem backend.
        require_single_link(
            path,
            Metadata::from_file(file)?.number_of_links() == Some(1),
        )?;
    }
    Ok(())
}

pub(super) fn file(path: &Path) -> Result<bool> {
    let Some(metadata) = plain_metadata(path)? else {
        return Ok(false);
    };
    require_regular_file(path, &metadata)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        require_single_link(path, metadata.nlink() == 1)?;
    }
    #[cfg(windows)]
    validate_file_handle(path, &File::open(path)?)?;
    Ok(true)
}

pub(super) fn tree(root: &Path) -> Result<()> {
    dir(root)?;
    let mut dirs = vec![root.to_owned()];
    while let Some(path) = dirs.pop() {
        for entry in fs::read_dir(path)? {
            let path = entry?.path();
            let metadata = plain_metadata(&path)?.ok_or("tenant path disappeared")?;
            if metadata.is_dir() {
                dirs.push(path);
            } else if !file(&path)? {
                return Err("tenant file disappeared".into());
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn windows_component(name: &str) -> bool {
    !name.contains([':', '<', '>', '"', '|', '?', '*'])
        && !name.chars().any(char::is_control)
        && !name.ends_with([' ', '.'])
        && !reserved(name)
}

fn reserved(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_lowercase();
    matches!(
        stem.as_str(),
        "con" | "prn" | "aux" | "nul" | "conin$" | "conout$"
    ) || ["com", "lpt"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|suffix| {
            matches!(
                suffix,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err("parent traversal is forbidden in tenant paths".into());
    }
    let path = std::path::absolute(path)?;
    #[cfg(windows)]
    {
        use std::path::Prefix;
        let local = matches!(
            path.components().next(),
            Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        );
        if !local || path.components().any(|component| {
            matches!(component, Component::Normal(name) if !windows_component(&name.to_string_lossy()))
        }) {
            return Err("choose a regular path on a local drive".into());
        }
    }
    Ok(path)
}

fn ancestors(path: &Path) -> Result<()> {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component);
        if !matches!(component, Component::Prefix(_)) {
            dir(&prefix)?;
        }
    }
    Ok(())
}

pub(super) fn store(path: &Path, init: bool) -> Result<PathBuf> {
    let path = absolute(path)?;
    if init {
        let parent = path
            .parent()
            .ok_or("choose a new store below a protected parent")?;
        ancestors(parent)?;
        if !missing(&path)? {
            return Err("choose a new tenant store directory".into());
        }
        return Ok(parent
            .canonicalize()?
            .join(path.file_name().ok_or("missing store name")?));
    }
    ancestors(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fs::metadata(&path)?.mode() & 0o077 != 0 {
            return Err("restrict the tenant store to its OS owner (mode 0700)".into());
        }
    }
    Ok(path.canonicalize()?)
}

pub(super) fn input_file(root: &Path, path: &Path, area: &str) -> Result<File> {
    let path = absolute(path)?;
    ancestors(path.parent().ok_or("missing private input directory")?)?;
    if !file(&path)? {
        return Err("private input file does not exist".into());
    }
    let path = path.canonicalize()?;
    if path.starts_with(root) && !path.starts_with(root.join(area)) {
        return Err("private input belongs outside served and site directories".into());
    }
    let file = File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file.metadata()?.mode() & 0o077 != 0 {
            return Err("restrict private input files to their OS owner (mode 0600)".into());
        }
    }
    Ok(file)
}

pub(super) fn publish_path(root: &Path, relative: &str) -> Result<PathBuf> {
    let parts: Vec<_> = relative.split('/').collect();
    if parts.len() > 32
        || !parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 128
                && part
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                && !part.ends_with('.')
                && !reserved(part)
                && part.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_' | b'.')
                })
        })
    {
        return Err(
            "use slash-separated lowercase file names (letters, digits, '-', '_' or '.')".into(),
        );
    }
    dir(root)?;
    let mut destination = root.to_owned();
    for component in &parts[..parts.len() - 1] {
        destination.push(component);
        ensure_dir(&destination)?;
    }
    destination.push(parts[parts.len() - 1]);
    file(&destination)?;
    Ok(destination)
}
