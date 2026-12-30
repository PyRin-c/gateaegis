#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write as _;

use super::delivery::{Code, Delivery, Sink, StorageSettings};
use super::*;
use crate::audit_log::{AuditActor, AuditEvent};

struct Fixture {
    root: tempfile::TempDir,
    config: AuditLogConfig,
    archive: PathBuf,
    backup: PathBuf,
    export: PathBuf,
}

fn restricted(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    }
    #[cfg(not(unix))]
    fs::create_dir(&path).unwrap();
    path
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let local = restricted(root.path(), "local");
        let external = restricted(root.path(), "independent");
        let archive = restricted(root.path(), "archive");
        let backup = restricted(root.path(), "backup");
        let export = restricted(root.path(), "export");
        let key = root.path().join("key");
        storage::publish(&key, &mut &[42; 32][..], false).unwrap();
        let config = AuditLogConfig {
            path: local.join("audit.jsonl"),
            key_file: key,
            lifecycle: Some(Box::new(AuditLifecycleConfig {
                max_segment_bytes: MAX_LINE as u64 + SEAL_RESERVE,
                max_age_seconds: 2,
                checkpoint_file: external.join("head"),
                archive_directory: Some(archive.clone()),
                retain_seconds: Some(10),
                key_history: Vec::new(),
            })),
        };
        Self {
            root,
            config,
            archive,
            backup,
            export,
        }
    }

    fn logger(&self) -> AuditLog {
        AuditLog::open(&self.config).unwrap()
    }

    fn options(&self) -> &AuditLifecycleConfig {
        self.config.lifecycle.as_ref().unwrap()
    }
}

fn event(result: &'static str, intent_sequence: Option<u64>) -> AuditEvent {
    AuditEvent {
        actor: AuditActor {
            transport: "loopback",
            peer: None,
            unix_uid: None,
        },
        authentication: "token",
        endpoint: "reload",
        operation: "reload",
        target: "configuration",
        target_id: Some("synthetic".repeat(25)),
        result,
        reason: "fixture",
        generation: 1,
        expected_generation: None,
        intent_sequence,
        http_status: None,
    }
}

fn delivery_settings(f: &Fixture, max_pending_bytes: u64) -> StorageSettings {
    let spool_directory = restricted(f.root.path(), "queue");
    let destination_directory = restricted(f.root.path(), "destination");
    storage::publish(
        &destination_directory.join(".gateaegis-audit-destination"),
        &mut &b"gateaegis-audit-delivery-v1\ntest-stream\n"[..],
        false,
    )
    .unwrap();
    StorageSettings {
        stream: "test-stream".into(),
        spool_directory,
        destination_directory,
        max_pending_bytes,
        max_segments: 100,
        segments_per_poll: 32,
        siem_records_per_poll: 128,
    }
}

#[test]
fn delivery_verifies_live_rotations_and_ignores_uncommitted_tail() {
    let f = Fixture::new();
    initialize(&f.config, None).unwrap();
    let settings = delivery_settings(&f, 128 * 1024);
    let mut delivery = Delivery::open(f.config.clone(), settings, &[], "test").unwrap();
    let log = f.logger();
    log.run_write(|j| j.append(event("denied", None), 100))
        .unwrap();
    let rendezvous = std::sync::Barrier::new(2);
    std::thread::scope(|threads| {
        let rendezvous = &rendezvous;
        let writer = threads.spawn(|| {
            rendezvous.wait();
            for _ in 0..24 {
                log.run_write(|j| {
                    j.seal(100)?;
                    j.append(event("denied", None), 100)
                })
                .unwrap();
            }
        });
        rendezvous.wait();
        for _ in 0..12 {
            let status = delivery.poll(|_, _, _| Ok(())).unwrap();
            assert!(
                matches!(status.source_error, None | Some(Code::SourceBusy)),
                "{status:?}"
            );
            assert_eq!(status.storage_error, None);
            assert_eq!(status.siem_error, None);
        }
        writer.join().unwrap();
    });
    let status = delivery.poll(|_, _, _| Ok(())).unwrap();
    assert_eq!((status.storage_sequence, status.siem_sequence), (48, 48));
    assert_eq!(status.checkpoint_sequence, 49);
    drop(log);
    // A crash can leave bytes beyond the durable checkpoint. These bytes
    // must never be parsed or treated as deliverable during a live poll.
    fs::OpenOptions::new()
        .append(true)
        .open(&f.config.path)
        .unwrap()
        .write_all(b"{incomplete")
        .unwrap();
    let status = delivery.poll(|_, _, _| Ok(())).unwrap();
    assert_eq!(status.source_error, None);
    assert_eq!(status.storage_sequence, 48);
    let original = fs::read(&f.config.path).unwrap();
    fs::write(
        &f.config.path,
        &original[..original.len() - b"{incomplete".len()],
    )
    .unwrap();
    fs::remove_file(Store::new(&f.config).unwrap().local.segment(48)).unwrap();
    let status = delivery.poll(|_, _, _| Ok(())).unwrap();
    assert_eq!(status.source_error, Some(Code::SourceIntegrity));
}

#[test]
fn delivery_checks_live_checkpoints_without_rotation() {
    let f = Fixture::new();
    initialize(&f.config, None).unwrap();
    let mut delivery =
        Delivery::open(f.config.clone(), delivery_settings(&f, 8704), &[], "test").unwrap();
    let writer = f.logger();
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|threads| {
        let producer = threads.spawn(|| {
            std::array::from_fn::<_, 10, _>(|_| {
                barrier.wait();
                let result = writer.run_write(|j| j.append(event("denied", None), 100));
                barrier.wait();
                result
            })
        });
        let reports = std::array::from_fn::<_, 10, _>(|_| {
            barrier.wait();
            let report = delivery.poll(|_, _, _| Ok(())).cloned();
            barrier.wait();
            report
        });
        assert!(
            producer
                .join()
                .unwrap()
                .into_iter()
                .all(|result| result.is_ok())
        );
        for report in reports {
            let status = report.unwrap();
            assert!(matches!(status.source_error, None | Some(Code::SourceBusy)));
            assert_eq!(status.pending_notifications, 0);
            assert_eq!(status.queued_sequence, 0);
        }
    });
    drop(writer);
    assert_eq!(
        delivery.poll(|_, _, _| Ok(())).unwrap().checkpoint_sequence,
        10
    );
    let path = &f.options().checkpoint_file;
    let head = fs::read(path).unwrap();
    fs::write(path, b"malformed checkpoint").unwrap();
    assert_eq!(
        delivery.poll(|_, _, _| Ok(())).unwrap().source_error,
        Some(Code::SourceIntegrity)
    );
    storage::write_checkpoint(path, Head::default(), true).unwrap();
    assert_eq!(
        delivery.poll(|_, _, _| Ok(())).unwrap().source_error,
        Some(Code::SourceIntegrity)
    );
    fs::remove_file(path).unwrap();
    assert_eq!(
        delivery.poll(|_, _, _| Ok(())).unwrap().source_error,
        Some(Code::SourceUnavailable)
    );
    storage::publish(path, &mut head.as_slice(), false).unwrap();
    assert_eq!(delivery.poll(|_, _, _| Ok(())).unwrap().source_error, None);
}

#[test]
fn delivery_clears_spool_full_when_cleanup_makes_room() {
    let f = Fixture::new();
    initialize(&f.config, None).unwrap();
    let writer = f.logger();
    for now in [100, 200] {
        writer
            .run_write(|j| {
                j.append(event("denied", None), now)?;
                j.seal(now)
            })
            .unwrap();
    }
    drop(writer);
    let store = Store::new(&f.config).unwrap();
    let limit = [2, 4]
        .into_iter()
        .map(|end| store.local.segment(end).metadata().unwrap().len())
        .max()
        .unwrap();
    let mut delivery =
        Delivery::open(f.config.clone(), delivery_settings(&f, limit), &[], "test").unwrap();
    for (sequence, unqueued) in [(2, 1), (4, 0)] {
        let report = delivery
            .poll(|sink, _, _| {
                assert!(
                    matches!(sink, Sink::Siem),
                    "healthy catch-up must not raise an incident"
                );
                Ok(())
            })
            .unwrap();
        assert!(!report.degraded());
        assert_eq!(report.spool_error, None);
        assert_eq!(report.pending_bytes, 0);
        assert_eq!(report.pending_notifications, 0);
        assert_eq!(report.unqueued_segments, unqueued);
        assert_eq!(
            (report.storage_sequence, report.siem_sequence),
            (sequence, sequence)
        );
    }
}

#[test]
fn delivery_queue_survives_capacity_and_archive_handoff() {
    let mut f = Fixture::new();
    let next = f.root.path().join("second-key");
    storage::publish(&next, &mut &[44; 32][..], false).unwrap();
    f.config
        .lifecycle
        .as_mut()
        .unwrap()
        .key_history
        .push(next.clone());
    initialize(&f.config, None).unwrap();
    let writer = f.logger();
    writer
        .run_write(|j| {
            j.append(event("denied", None), 100)?;
            j.seal(100)
        })
        .unwrap();
    drop(writer);
    rotate_key(&f.config, &next).unwrap();
    let writer = f.logger();
    writer
        .run_write(|j| {
            j.append(event("denied", None), now_ms())?;
            j.seal(now_ms())
        })
        .unwrap();
    drop(writer);
    let store = Store::new(&f.config).unwrap();
    let first_segment = store.local.segment(2);
    let limit = first_segment
        .metadata()
        .unwrap()
        .len()
        .max(store.local.segment(5).metadata().unwrap().len());
    let mut settings = delivery_settings(&f, limit);
    let offline = f.root.path().join("offline");
    fs::rename(&settings.destination_directory, &offline).unwrap();
    let mut delivery = Delivery::open(f.config.clone(), settings.clone(), &[], "test").unwrap();
    assert!(Delivery::open(f.config.clone(), settings.clone(), &[], "test").is_err());
    let mut attempted = Vec::new();
    let first = delivery
        .poll(|sink, id, _| match sink {
            Sink::Siem => {
                attempted.push(id.to_owned());
                if attempted.len() == 2 {
                    Err(Code::HttpTimeout)
                } else {
                    Ok(())
                }
            }
            Sink::Notification => Err(Code::HttpTimeout),
        })
        .unwrap();
    assert_eq!(first.spool_error, Some(Code::SpoolFull));
    assert_eq!((first.storage_sequence, first.siem_sequence), (0, 0));
    assert_eq!(first.siem_record_sequence, 1);
    assert_eq!(first.pending_segments, 1);
    assert!(!settings.destination_directory.exists());
    drop(delivery);
    let handed_off = f.root.path().join("handoff-queue");
    fs::rename(&settings.spool_directory, &handed_off).unwrap();
    settings.spool_directory = handed_off;
    assert_eq!(archive_at(&f.config, true, u64::MAX).unwrap(), 2);
    assert!(!first_segment.exists());
    fs::rename(&offline, &settings.destination_directory).unwrap();
    let mut delivery = Delivery::open(f.config.clone(), settings.clone(), &[], "test").unwrap();
    let mut retried = Vec::new();
    let resumed = delivery
        .poll(|sink, id, _| {
            if matches!(sink, Sink::Siem) {
                retried.push(id.to_owned());
            }
            Ok(())
        })
        .unwrap();
    assert_eq!((resumed.storage_sequence, resumed.siem_sequence), (2, 2));
    assert_eq!(resumed.spool_error, None);
    assert_eq!(resumed.pending_notifications, 0);
    assert_eq!(retried, attempted[1..]);
    let finished = delivery.poll(|_, _, _| Ok(())).unwrap();
    assert_eq!((finished.storage_sequence, finished.siem_sequence), (5, 5));
    assert_eq!(finished.pending_bytes, 0);
    assert_eq!(finished.notification_error, None);
    let name = first_segment.file_name().unwrap();
    let delivered = settings.destination_directory.join(name);
    storage::equal(&delivered, &f.archive.join(name)).unwrap();
    let head = backup(&f.config, &f.backup).unwrap();
    let backup_segment = f.backup.join(name);
    fs::remove_file(&backup_segment).unwrap();
    storage::copy(&delivered, &backup_segment).unwrap();
    let mut recovered = f.config.clone();
    recovered.path = restricted(f.root.path(), "recovered").join("audit.jsonl");
    recovered.lifecycle.as_mut().unwrap().archive_directory = None;
    recovered.lifecycle.as_mut().unwrap().retain_seconds = None;
    assert_eq!(restore(&recovered, &f.backup).unwrap(), head);
    assert_eq!(verify_lifecycle(&recovered, None, None).unwrap(), head);
}

#[test]
fn size_age_and_restart_preserve_intent_across_segments() {
    let f = Fixture::new();
    initialize(&f.config, None).unwrap();
    let log = f.logger();
    let intent = log
        .run_write(|j| j.append(event("started", None), 100))
        .unwrap();
    for _ in 0..40 {
        log.run_write(|j| j.append(event("denied", None), 100))
            .unwrap();
    }
    log.run_write(|j| j.append(event("succeeded", Some(intent)), 100))
        .unwrap();
    let store = Store::new(&f.config).unwrap();
    let by_size = store.local.segments().unwrap();
    assert!(by_size.len() >= 2);
    for path in by_size.values() {
        assert!(path.metadata().unwrap().len() <= f.options().max_segment_bytes);
    }
    log.run_write(|j| j.maintain(2099)).unwrap();
    assert_eq!(by_size, store.local.segments().unwrap());
    log.run_write(|j| j.maintain(2100)).unwrap();
    drop(log);
    let status = inspect(&f.config).unwrap();
    assert_eq!(status.sealed_segments, by_size.len() + 1);
    assert_eq!(status.incomplete_intents, 0);
    assert_eq!(status.checkpoint_status, "matched");
    let log = f.logger();
    let sequence = log
        .run_write(|j| j.append(event("started", None), 2200))
        .unwrap();
    drop(log);
    assert_eq!(
        inspect(&f.config).unwrap().incomplete_intent_examples,
        [sequence]
    );
    assert!(verify_lifecycle(&f.config, Some(&status.head), None).is_ok());
}

#[test]
fn rejects_missing_reordered_and_truncated_segments_and_tail() {
    let f = Fixture::new();
    initialize(&f.config, None).unwrap();
    let log = f.logger();
    for now in [100, 200, 300] {
        log.run_write(|j| {
            j.append(event("denied", None), now)?;
            j.seal(now)
        })
        .unwrap();
    }
    log.run_write(|j| j.append(event("denied", None), 400))
        .unwrap();
    drop(log);
    let store = Store::new(&f.config).unwrap();
    let paths: Vec<_> = store.local.segments().unwrap().into_values().collect();
    let original = fs::read(&paths[1]).unwrap();
    let moved = f.export.join("moved");
    fs::rename(&paths[1], &moved).unwrap();
    assert!(verify_lifecycle(&f.config, None, None).is_err());
    fs::rename(&moved, &paths[1]).unwrap();
    fs::write(&paths[1], fs::read(&paths[0]).unwrap()).unwrap();
    assert!(AuditLog::open(&f.config).is_err());
    fs::write(&paths[1], &original[..original.len() - 1]).unwrap();
    assert!(AuditLog::open(&f.config).is_err());
    fs::write(&paths[1], original).unwrap();
    verify_lifecycle(&f.config, None, None).unwrap();
    fs::write(&f.config.path, []).unwrap();
    assert_eq!(
        inspect(&f.config).unwrap().checkpoint_status,
        "checkpoint_missing_from_chain"
    );
    assert!(AuditLog::open(&f.config).is_err());
}

#[test]
fn interrupted_seal_and_checkpoint_require_the_correct_recovery() {
    let f = Fixture::new();
    let genesis = initialize(&f.config, None).unwrap();
    let log = f.logger();
    log.run_write(|j| {
        j.append(event("started", None), 100)?;
        let record = to_raw_value(&MaintenanceRecord {
            version: 2,
            kind: "seal",
            timestamp_ms: 2100,
            next_key: None,
        })?;
        j.commit(&record, 2100)
    })
    .unwrap();
    drop(log);
    let status = inspect(&f.config).unwrap();
    assert!(status.active_sealed);
    backup(&f.config, &f.backup).unwrap();
    let log = f.logger();
    assert_eq!(f.config.path.metadata().unwrap().len(), 0);
    drop(log);
    assert_eq!(restore(&f.config, &f.backup).unwrap(), status.head);
    fs::remove_file(&f.config.path).unwrap();
    let log = f.logger();
    log.run_write(|j| j.append(event("denied", None), 2200))
        .unwrap();
    drop(log);
    let latest = verify_lifecycle(&f.config, None, None).unwrap();
    let anchor = &f.options().checkpoint_file;
    storage::write_checkpoint(anchor, status.head.parse().unwrap(), true).unwrap();
    assert!(AuditLog::open(&f.config).is_err());
    let report = inspect(&f.config).unwrap();
    assert_eq!(report.checkpoint_status, "unanchored_tail");
    assert_eq!(report.head, latest);
    assert!(reconcile_checkpoint(&f.config, &genesis, &latest).is_err());
    assert!(reconcile_checkpoint(&f.config, &status.head, &status.head).is_err());
    assert_eq!(
        reconcile_checkpoint(&f.config, &status.head, &latest).unwrap(),
        latest
    );
    assert_eq!(inspect(&f.config).unwrap().incomplete_intents, 1);
    let active = fs::read(&f.config.path).unwrap();
    fs::write(&f.config.path, &active[..active.len() - 1]).unwrap();
    assert!(inspect(&f.config).is_err());
}

#[test]
fn archive_retention_key_history_and_verified_restore() {
    let mut f = Fixture::new();
    let next = f.root.path().join("key-next");
    storage::publish(&next, &mut &[43; 32][..], false).unwrap();
    f.config
        .lifecycle
        .as_mut()
        .unwrap()
        .key_history
        .push(next.clone());
    let genesis = initialize(&f.config, None).unwrap();
    let log = f.logger();
    log.run_write(|j| {
        j.append(event("denied", None), 100)?;
        j.seal(100)
    })
    .unwrap();
    drop(log);
    let before = export_checkpoint(&f.config, &f.export.join("pin")).unwrap();
    assert_ne!(genesis, before);
    assert!(export_checkpoint(&f.config, &f.export.join("pin")).is_err());
    rotate_key(&f.config, &next).unwrap();
    assert!(rotate_key(&f.config, &f.config.key_file).is_err());
    let log = f.logger();
    log.run_write(|j| j.append(event("denied", None), 2000))
        .unwrap();
    drop(log);
    let mut missing_key = f.config.clone();
    missing_key.lifecycle.as_mut().unwrap().key_history.clear();
    assert!(AuditLog::open(&missing_key).is_err());
    assert!(verify_lifecycle(&f.config, None, Some(&f.export.join("pin"))).is_ok());
    let store = Store::new(&f.config).unwrap();
    archive_at(&f.config, true, 10_099).unwrap();
    assert_eq!(store.local.segments().unwrap().len(), 1);
    archive_at(&f.config, false, 99_999).unwrap();
    assert_eq!(store.local.segments().unwrap().len(), 1);
    let anchor = &f.options().checkpoint_file;
    let saved = checkpoint(anchor).unwrap();
    fs::remove_file(anchor).unwrap();
    assert!(archive_at(&f.config, true, 10_100).is_err());
    assert_eq!(store.local.segments().unwrap().len(), 1);
    storage::write_checkpoint(anchor, saved, false).unwrap();
    let archive = store.archive.as_ref().unwrap();
    let part = archive.segments().unwrap().into_values().next().unwrap();
    let bytes = fs::read(&part).unwrap();
    fs::write(&part, b"corrupt").unwrap();
    assert!(archive_at(&f.config, true, 10_100).is_err());
    assert_eq!(store.local.segments().unwrap().len(), 1);
    fs::write(&part, bytes).unwrap();
    archive_at(&f.config, true, 10_100).unwrap();
    assert!(store.local.segments().unwrap().is_empty());
    assert!(part.starts_with(f.archive.canonicalize().unwrap()));
    let tip = backup(&f.config, &f.backup).unwrap();
    let isolated = f.export.join("damaged");
    fs::rename(&f.config.path, &isolated).unwrap();
    assert!(AuditLog::open(&f.config).is_err());
    assert_eq!(restore(&f.config, &f.backup).unwrap(), tip);
    let log = f.logger();
    log.run_write(|j| j.append(event("denied", None), 3000))
        .unwrap();
    drop(log);
    assert!(restore(&f.config, &f.backup).is_err());
    assert_ne!(verify_lifecycle(&f.config, None, None).unwrap(), tip);
}

#[test]
fn interrupted_copy_and_downgrade_do_not_reset_the_journal() {
    let f = Fixture::new();
    let mut legacy = f.config.clone();
    legacy.lifecycle = None;
    let log = AuditLog::open(&legacy).unwrap();
    log.run_write(|j| j.append(event("denied", None), 100))
        .unwrap();
    drop(log);
    assert!(initialize(&f.config, None).is_err());
    let expected = crate::audit_log::verify(&legacy.path, &legacy.key_file, None).unwrap();
    initialize(&f.config, Some(&expected)).unwrap();
    assert!(AuditLog::open(&legacy).is_err());
    let log = f.logger();
    log.run_write(|j| j.seal(150)).unwrap();
    drop(log);
    let store = Store::new(&f.config).unwrap();
    let (end, source) = store.local.segments().unwrap().into_iter().next().unwrap();
    let incomplete = store.independent_layout(&f.backup).unwrap();
    storage::copy(&source, &incomplete.segment(end)).unwrap();
    assert!(restore(&f.config, &f.backup).is_err());
    backup(&f.config, &f.backup).unwrap();
    let mut partial = fs::OpenOptions::new()
        .append(true)
        .open(&f.config.path)
        .unwrap();
    partial.write_all(b"{").unwrap();
    drop(partial);
    assert!(restore(&f.config, &f.backup).is_err());
    assert_eq!(fs::read(&f.config.path).unwrap(), b"{");
}

#[test]
fn checkpoint_failure_latches_writer_and_preserves_the_last_head() {
    let f = Fixture::new();
    initialize(&f.config, None).unwrap();
    let log = f.logger();
    log.run_write(|j| j.append(event("denied", None), 100))
        .unwrap();
    let path = &f.options().checkpoint_file;
    let saved = f.export.join("protected-checkpoint");
    fs::rename(path, &saved).unwrap();
    fs::create_dir(path).unwrap();
    let length = f.config.path.metadata().unwrap().len();
    assert!(
        log.run_write(|j| j.append(event("started", None), 200))
            .is_err()
    );
    assert_eq!(length, f.config.path.metadata().unwrap().len());
    let mut metrics = String::new();
    log.render_lifecycle_metrics(&mut metrics);
    assert!(metrics.contains("gateaegis_audit_unavailable 1"));
    fs::remove_dir(path).unwrap();
    fs::rename(&saved, path).unwrap();
    assert!(
        log.run_write(|j| j.append(event("started", None), 200))
            .is_err()
    );
    drop(log);
    assert!(
        f.logger()
            .run_write(|j| j.append(event("started", None), 200))
            .is_ok()
    );
}

#[test]
fn preflight_leaves_checkpoint_reads_to_the_live_writer() {
    let f = Fixture::new();
    initialize(&f.config, None).unwrap();
    let log = f.logger();
    let path = &f.options().checkpoint_file;
    let saved = f.export.join("head");
    fs::rename(path, &saved).unwrap();
    // A locked journal is checked by its writer. Offline preflight must still
    // report the missing checkpoint.
    f.config.preflight().unwrap();
    fs::rename(&saved, path).unwrap();
    log.run_write(|j| j.append(event("denied", None), 100))
        .unwrap();
    fs::rename(path, &saved).unwrap();
    drop(log);
    assert!(f.config.preflight().is_err());
    fs::rename(&saved, path).unwrap();
    f.config.preflight().unwrap();
}

#[test]
fn restore_to_new_directories_and_resume_an_interrupted_copy() {
    let f = Fixture::new();
    initialize(&f.config, None).unwrap();
    let log = f.logger();
    log.run_write(|j| {
        for now in [100, 200] {
            j.append(event("denied", None), now)?;
            j.seal(now)?;
        }
        j.append(event("denied", None), 300)
    })
    .unwrap();
    drop(log);
    let tip = backup(&f.config, &f.backup).unwrap();
    let original_store = Store::new(&f.config).unwrap();
    let keys: Vec<_> = original_store
        .local
        .segments()
        .unwrap()
        .into_keys()
        .collect();
    for name in ["fresh", "interrupted"] {
        let mut config = f.config.clone();
        config.path = restricted(f.root.path(), name).join("audit.jsonl");
        let store = Store::new(&config).unwrap();
        assert!(!store.local.marker().exists());
        if name == "interrupted" {
            // The first segment and marker survive a collision on the second copy.
            let obstruction = store.local.segment(keys[1]);
            storage::publish(&obstruction, &mut &b"obstruction"[..], false).unwrap();
            assert!(restore(&config, &f.backup).is_err());
            assert!(store.local.marker().exists());
            assert!(store.local.segment(keys[0]).exists());
            assert_eq!(config.path.metadata().unwrap().len(), 0);
            assert!(AuditLog::open(&config).is_err());
            fs::rename(obstruction, f.export.join("quarantined-segment")).unwrap();
        }
        assert_eq!(restore(&config, &f.backup).unwrap(), tip);
        assert_eq!(verify_lifecycle(&config, None, None).unwrap(), tip);
        assert!(AuditLog::open(&config).is_ok());
    }
}

#[test]
fn oversized_legacy_history_is_sealed_as_one_segment() {
    let f = Fixture::new();
    let mut legacy = f.config.clone();
    legacy.lifecycle = None;
    let log = AuditLog::open(&legacy).unwrap();
    log.run_write(|j| {
        for _ in 0..40 {
            j.append(event("denied", None), 100)?;
        }
        Ok(())
    })
    .unwrap();
    drop(log);
    let length = legacy.path.metadata().unwrap().len();
    assert!(length > f.options().max_segment_bytes);
    let tip = crate::audit_log::verify(&legacy.path, &legacy.key_file, None).unwrap();
    initialize(&f.config, Some(&tip)).unwrap();
    let log = f.logger();
    assert_eq!(
        log.run_write(|j| j.append(event("denied", None), 200))
            .unwrap(),
        42
    );
    drop(log);
    let store = Store::new(&f.config).unwrap();
    let segments = store.local.segments().unwrap();
    assert_eq!(segments.len(), 1);
    assert!(segments[&41].metadata().unwrap().len() > length);
    verify_lifecycle(&f.config, Some(&tip), None).unwrap();
}

#[tokio::test]
async fn server_idle_maintenance_rotates_updates_metrics_and_latches_failure() {
    use crate::ServerBuilder;
    use crate::config::{Config, ListenerConfig};
    use std::time::Duration;

    let mut f = Fixture::new();
    f.config.lifecycle.as_mut().unwrap().max_age_seconds = 1;
    initialize(&f.config, None).unwrap();
    let log = f.logger();
    log.run_write(|j| j.append(event("denied", None), 100))
        .unwrap();
    drop(log);
    let mut config = Config {
        listeners: vec![ListenerConfig {
            id: "local".into(),
            bind: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        }],
        ..Default::default()
    };
    config.server.audit_log = Some(f.config.clone());
    let server = ServerBuilder::new(config)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let metrics = server.metrics();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let rendered = metrics.render_prometheus();
            if rendered.contains("gateaegis_audit_rotations_total 1\n")
                && rendered.contains("gateaegis_audit_checkpoint_sequence 2\n")
            {
                assert!(rendered.contains("gateaegis_audit_unavailable 0\n"));
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(Store::new(&f.config).unwrap().local.segment(2).exists());
    let anchor = &f.options().checkpoint_file;
    let saved = f.export.join("head");
    fs::rename(anchor, &saved).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let rendered = metrics.render_prometheus();
            if rendered.contains("gateaegis_audit_log_failures_total 1\n") {
                assert!(rendered.contains("gateaegis_audit_unavailable 1\n"));
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    drop(metrics);
    tokio::time::timeout(Duration::from_secs(10), server.shutdown_gracefully())
        .await
        .unwrap()
        .unwrap();
    fs::rename(&saved, anchor).unwrap();
    assert_eq!(inspect(&f.config).unwrap().sealed_segments, 1);
}

#[tokio::test]
async fn managed_checkpoint_failure_refuses_admin_mutation() {
    use crate::config::{Config, ListenerConfig, UpstreamConfig, UpstreamEndpointConfig};
    use crate::{AdminClient, ServerBuilder, UpstreamMutationOp};
    use gateaegis_platform::AdminEndpoint;

    let f = Fixture::new();
    initialize(&f.config, None).unwrap();
    let token_file = f.root.path().join("admin.token");
    let mut config = Config {
        admin: Some(AdminEndpoint::LoopbackToken {
            bind: "127.0.0.1:0".parse().unwrap(),
            token_file: token_file.clone(),
        }),
        listeners: vec![ListenerConfig {
            id: "local".into(),
            bind: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "backend".into(),
            allow_private_ips: true,
            endpoints: vec![UpstreamEndpointConfig {
                addr: "127.0.0.1:8080".into(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    config.server.audit_log = Some(f.config.clone());
    let server = ServerBuilder::new(config)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let bind = server
        .bound_admin()
        .and_then(|admin| admin.local_addr)
        .unwrap();
    let client = AdminClient::new(AdminEndpoint::LoopbackToken { bind, token_file }).unwrap();
    let anchor = &f.options().checkpoint_file;
    let detached = f.export.join("detached");
    fs::rename(anchor, &detached).unwrap();
    fs::create_dir(anchor).unwrap();
    let result = client
        .mutate_upstream(
            "backend",
            UpstreamMutationOp::Add {
                address: "127.0.0.1:8081".into(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            },
        )
        .await;
    assert!(matches!(result, Err(crate::Error::Admin(message)) if message.ends_with(" 503")));
    assert_eq!(server.list_upstreams()[0].endpoints.len(), 1);
    let metrics = server.metrics().render_prometheus();
    assert!(metrics.contains("gateaegis_audit_unavailable 1"));
    assert!(metrics.contains("gateaegis_audit_log_failures_total 1"));
    server.shutdown_gracefully().await.unwrap();
}
