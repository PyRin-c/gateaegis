//! Short, process-scoped transactions for device enrollment and revocation.
use super::{
    Authority, Password, Result, atomic_write_file, device_authority, fs, load_site,
    outside_public, p12, p12_with_password,
};
use gateaegis_core::Config;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
pub(super) struct Device {
    serial: [u8; 16],
    pub(super) revoked: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    previous: Vec<([u8; 16], i64)>,
}

impl Device {
    pub(super) fn new(serial: [u8; 16]) -> Self {
        Self {
            serial,
            revoked: None,
            previous: Vec::new(),
        }
    }
}

type Devices = BTreeMap<String, Device>;

pub(super) fn exclusive(path: &Path) -> Result<fs::File> {
    lock(path, true)
}

pub(super) fn exclusive_existing(path: &Path) -> Result<fs::File> {
    lock(path, false)
}

fn lock(path: &Path, create: bool) -> Result<fs::File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
        if !create {
            // FILE_FLAG_OPEN_REPARSE_POINT: inspect the entry itself on the lock handle.
            options.custom_flags(0x0020_0000);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        if !create {
            options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed());
        }
    }
    let file = options
        .open(path)
        .map_err(|e| format!("cannot lock {}: {e}", path.display()))?;
    #[cfg(unix)]
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|e| format!("cannot lock {}: {e}", path.display()))?;
    Ok(file)
}

pub(super) struct Registry {
    _guard: fs::File,
    dir: PathBuf,
    records: Devices,
}

// If a write is interrupted between the CRL and the registry, finish the same
// transaction before allowing the next edit. Never rebuild from a stale registry.
#[derive(Serialize, Deserialize)]
struct Pending {
    records: Devices,
    crl: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issuer: Option<Vec<u8>>,
}

impl Pending {
    fn apply(&self, dir: &Path) -> Result<()> {
        if let Some(issuer) = &self.issuer {
            atomic_write_file(&dir.join("devices/issuer.cer"), issuer, true)?;
            atomic_write_file(
                &dir.join("devices.pem"),
                Authority::trust_pem(issuer).as_bytes(),
                true,
            )?;
        }
        atomic_write_file(&dir.join("devices.crl"), self.crl.as_bytes(), true)?;
        atomic_write_file(
            &dir.join("devices/registry.json"),
            &serde_json::to_vec(&self.records)?,
            true,
        )?;
        fs::remove_file(dir.join("devices/registry.pending"))?;
        Ok(())
    }
}

impl Registry {
    pub(super) fn snapshot(dir: &Path) -> Result<Devices> {
        Ok(serde_json::from_slice(&fs::read(
            dir.join("devices/registry.json"),
        )?)?)
    }

    pub(super) fn open(dir: &Path) -> Result<Self> {
        if !load_site(dir)?.mtls {
            return Err("site was created without --mtls".into());
        }
        let guard = exclusive(&dir.join("devices/registry.lock"))?;
        let pending = dir.join("devices/registry.pending");
        if pending.try_exists()? {
            serde_json::from_slice::<Pending>(&fs::read(pending)?)?.apply(dir)?;
        }
        let records = Self::snapshot(dir)?;
        Ok(Self {
            _guard: guard,
            dir: dir.to_owned(),
            records,
        })
    }

    pub(super) fn check(dir: &Path, name: &str, replace: bool) -> Result<Option<Device>> {
        let previous = Self::open(dir)?.records.remove(name);
        match (replace, previous) {
            (true, None) => Err("--replace requires an existing device".into()),
            (false, Some(_)) => Err("device already registered. Use --replace to revoke its old certificate and reissue".into()),
            (_, previous) => Ok(previous),
        }
    }

    pub(super) fn register(
        mut self,
        name: String,
        mut device: Device,
        expected: Option<Device>,
        signer: &Authority,
    ) -> Result<()> {
        if self.records.get(&name) != expected.as_ref() {
            return Err("device registration changed. Start a new request".into());
        }
        if let Some(old) = expected {
            device.previous = old.previous;
            device
                .previous
                .push((old.serial, old.revoked.unwrap_or_else(now)));
            self.records.insert(name, device);
            self.publish(signer, None)
        } else {
            self.records.insert(name, device);
            atomic_write_file(
                &self.dir.join("devices/registry.json"),
                &serde_json::to_vec(&self.records)?,
                true,
            )?;
            Ok(())
        }
    }

    pub(super) fn publish(self, signer: &Authority, issuer: Option<Vec<u8>>) -> Result<()> {
        let revoked: Vec<_> = self
            .records
            .values()
            .flat_map(|d| {
                d.previous
                    .iter()
                    .copied()
                    .chain(d.revoked.map(|t| (d.serial, t)))
            })
            .collect();
        let pending = Pending {
            issuer,
            records: self.records,
            crl: signer.revocations(&revoked)?,
        };
        atomic_write_file(
            &self.dir.join("devices/registry.pending"),
            &serde_json::to_vec(&pending)?,
            true,
        )?;
        pending.apply(&self.dir)
    }
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

pub(super) fn activation(dir: &Path) {
    println!("Updated revocations. 'site serve' applies them automatically.");
    if Config::load_file(&dir.join("gateaegis.toml")).is_ok_and(|cfg| cfg.admin.is_some()) {
        println!("For 'run', reload with --force-ticket-rotation or restart immediately.");
    } else {
        println!("For 'run' without an admin endpoint, restart immediately.");
    }
}

pub(super) enum DevicePassword<'a> {
    FileOrPrompt(Option<&'a Path>),
    Loaded(&'a str),
}

pub(super) fn edit_device(
    dir: &Path,
    pass: &Password,
    name: String,
    issue: Option<(&Path, DevicePassword<'_>, bool)>,
) -> Result<()> {
    let site = load_site(dir)?;
    if !site.mtls {
        return Err("site was created without --mtls".into());
    }
    if dir.join("devices/registry.pending").try_exists()? {
        drop(Registry::open(dir)?);
    }
    let trust = fs::read(dir.join("devices.pem"))?;
    let lock = || -> Result<Registry> {
        let reg = Registry::open(dir)?;
        if site.generation != load_site(dir)?.generation
            || fs::read(dir.join("devices.pem"))? != trust
        {
            return Err("device issuer changed. Start again".into());
        }
        Ok(reg)
    };
    if let Some((path, password, replace)) = issue {
        let cfg = Config::load_file(&dir.join("gateaegis.toml"))?;
        let path = std::path::absolute(path)?;
        let folder = path
            .parent()
            .ok_or("missing export directory")?
            .canonicalize()?;
        outside_public(&cfg, &folder)?;
        if path.try_exists()? {
            return Err("export already exists".into());
        }
        let expected = Registry::check(dir, &name, replace)?;
        let signer = device_authority(dir, pass)?;
        let (data, record) = match password {
            DevicePassword::FileOrPrompt(file) => p12(&signer, &name, file, pass)?,
            DevicePassword::Loaded(password) => p12_with_password(&signer, &name, password, pass)?,
        };
        let mut staged = tempfile::NamedTempFile::new_in(folder)?;
        staged.write_all(&Zeroizing::new(data))?;
        staged.as_file().sync_all()?;
        lock()?.register(name, record, expected, &signer)?;
        staged.persist_noclobber(&path).map_err(|e| {
            format!("device registered but export failed. Retry with --replace: {e}")
        })?;
        println!("Private device identity: {}", path.display());
        if replace {
            activation(dir);
        }
    } else {
        let signer = device_authority(dir, pass)?;
        let mut reg = lock()?;
        let record = reg.records.get_mut(&name).ok_or("unknown device")?;
        record.revoked.get_or_insert_with(now);
        reg.publish(&signer, None)?;
        activation(dir);
    }
    Ok(())
}
