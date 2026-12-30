//! Isolate policy inputs from declarative configuration destinations.

use std::path::{Path, PathBuf};

use crate::Error;
use crate::access_log::is_backup;
use crate::config::{Config, RouteAction};
use crate::security_log::{
    SecurityLogConfig, comparison_path, config_file_destinations, resolved_path,
};

pub(crate) struct PolicyPaths(Vec<PathBuf>);

impl PolicyPaths {
    pub(crate) fn new(paths: &[&Path]) -> std::io::Result<Self> {
        let mut protected = Vec::new();
        for path in paths {
            protected.extend(path_forms(path)?);
        }
        Ok(Self(protected))
    }

    pub(crate) fn validate(&self, config: &Config) -> Result<(), Error> {
        let mut paths = config_file_destinations(config);
        if let Some(audit) = &config.server.audit_log {
            paths.extend([(audit.path.as_path(), 0), (audit.key_file.as_path(), 0)]);
            if let Some(lifecycle) = &audit.lifecycle {
                paths.push((lifecycle.checkpoint_file.as_path(), 0));
                paths.extend(lifecycle.key_history.iter().map(|key| (key.as_path(), 0)));
                // Segments, locks, and atomic checkpoint writes use the surrounding directories.
                paths.extend(
                    [&audit.path, &lifecycle.checkpoint_file]
                        .into_iter()
                        .map(|file| {
                            let parent = file
                                .parent()
                                .filter(|path| !path.as_os_str().is_empty())
                                .unwrap_or_else(|| Path::new("."));
                            (parent, 0)
                        }),
                );
                paths.extend(lifecycle.archive_directory.as_deref().map(|path| (path, 0)));
            }
        }
        let security = config
            .server
            .security_log
            .as_ref()
            .map(SecurityLogConfig::sink);
        if let Some(sink) = &security {
            paths.extend(sink.file_destination());
        }
        for cache in config.caches.values() {
            for path in [
                &cache.disk_dir,
                &cache.distributed_purge_dir,
                &cache.l2_key_file,
            ]
            .into_iter()
            .flatten()
            {
                paths.push((path, 0));
            }
        }
        paths.extend(
            config
                .acme
                .values()
                .map(|provider| (provider.storage_dir.as_path(), 0)),
        );
        paths.extend(
            config
                .routes
                .iter()
                .filter_map(|route| match &route.action {
                    RouteAction::StaticFiles { root, .. } | RouteAction::FastCgi { root, .. } => {
                        Some((root.as_path(), 0))
                    }
                    _ => None,
                }),
        );

        for (path, backups) in paths {
            let forms = path_forms(path).map_err(|_| {
                Error::ConfigValidation(
                    "could not resolve a configuration destination for Aegis Guard".into(),
                )
            })?;
            for destination in forms {
                if self.0.iter().any(|protected| {
                    destination.starts_with(protected)
                        || protected.starts_with(&destination)
                        || is_backup(protected, &destination, backups)
                }) {
                    return Err(Error::ConfigValidation(
                        "configuration destination overlaps a protected Aegis Guard path".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

fn path_forms(path: &Path) -> std::io::Result<[PathBuf; 2]> {
    // Inspect both names. A write can follow an existing symlink, while an
    // atomic replacement or rotation acts on the directory entry itself.
    let mut lexical = PathBuf::new();
    for component in std::path::absolute(path)?.components() {
        if component == std::path::Component::ParentDir {
            lexical.pop();
        } else {
            lexical.push(component);
        }
    }
    Ok([
        comparison_path(lexical),
        comparison_path(resolved_path(path)?),
    ])
}

/// Checks whether a migration output would replace a protected input file or
/// land in a protected directory, including paths with missing ancestors.
/// Both symlink targets and the names an atomic write would replace are checked.
pub fn migration_output_conflicts<'a>(
    output: &Path,
    files: impl IntoIterator<Item = &'a Path>,
    directories: impl IntoIterator<Item = &'a Path>,
) -> bool {
    let destination: Vec<_> = migration_path_forms(output).collect();
    files
        .into_iter()
        .flat_map(migration_path_forms)
        .any(|file| destination.contains(&file))
        || directories
            .into_iter()
            .flat_map(migration_path_forms)
            .any(|dir| destination.iter().any(|path| path.starts_with(&dir)))
}

fn migration_path_forms(path: &Path) -> impl Iterator<Item = PathBuf> {
    // Resolve the parent separately so a symlinked parent does not hide the
    // final name being replaced, even if that name is also a symlink.
    let entry = path
        .parent()
        .zip(path.file_name())
        .and_then(|(parent, name)| {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            resolved_path(parent)
                .ok()
                .map(|parent| comparison_path(parent.join(name)))
        });
    path_forms(path).into_iter().flatten().chain(entry)
}
