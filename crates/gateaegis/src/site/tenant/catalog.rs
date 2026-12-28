use super::{Result, Role, fs, paths};
use crate::site::{atomic_write_file, registry, write_new};
use gateaegis_tls::fill_os_random;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const ACCESS_DENIED: &str = "tenant access denied";
const DATA_FILE: &str = "catalog.json";
const LOCK_FILE: &str = "catalog.lock";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Phase {
    Active,
    Retiring,
    Retired,
}

impl Phase {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retiring => "retiring",
            Self::Retired => "retired",
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Assignment {
    pub(super) allocation: String,
    pub(super) generation: String,
    pub(super) hosts: Vec<String>,
    pub(super) bind: SocketAddr,
    pub(super) mtls: bool,
    pub(super) phase: Phase,
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Tenant {
    // The last record is the current assignment. Earlier generations are archived in place.
    pub(super) sites: BTreeMap<String, Vec<Assignment>>,
    grants: BTreeMap<String, Grant>,
}

#[derive(Deserialize, Serialize)]
struct Grant {
    role: Role,
    digest: [u8; 32],
}

#[derive(Deserialize, Serialize)]
struct Data {
    version: u8,
    tenants: BTreeMap<String, Tenant>,
}

pub(super) struct Catalog<'a> {
    root: &'a Path,
    _lock: fs::File,
    data: Data,
}

impl<'a> Catalog<'a> {
    pub(super) fn init(path: &Path) -> Result<()> {
        let parent = path.parent().ok_or("missing tenant store parent")?;
        let mut builder = tempfile::Builder::new();
        builder.prefix(".gateaegis-tenant-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let staging = builder.tempdir_in(parent)?;
        for area in ["sites", "credentials", "passwords"] {
            fs::create_dir(staging.path().join(area))?;
        }
        write_new(&staging.path().join(".gitignore"), b"*\n")?;
        write_new(&staging.path().join(LOCK_FILE), b"")?;
        write_new(
            &staging.path().join(DATA_FILE),
            &serde_json::to_vec(&Data {
                version: VERSION,
                tenants: BTreeMap::new(),
            })?,
        )?;
        fs::rename(staging.path(), path)?;
        Ok(())
    }

    pub(super) fn open(root: &'a Path) -> Result<Self> {
        let lock_path = root.join(LOCK_FILE);
        let data_path = root.join(DATA_FILE);
        if !paths::regular_file(&lock_path)
            .map_err(|error| format!("cannot lock {}: {error}", lock_path.display()))?
        {
            return Err("tenant store is not initialized".into());
        }
        // On Windows a separate file open can fail before the lock attempt supplies its context.
        let lock = registry::exclusive_existing(&lock_path)?;
        paths::validate_file_handle(&lock_path, &lock)?;
        if !paths::file(&data_path)? {
            return Err("tenant store is not initialized".into());
        }
        let data: Data = serde_json::from_slice(&fs::read(data_path)?)?;
        if data.version != VERSION {
            return Err("unsupported tenant catalog version".into());
        }
        Ok(Self {
            root,
            _lock: lock,
            data,
        })
    }

    pub(super) fn save(&self) -> Result<()> {
        atomic_write_file(
            &self.root.join(DATA_FILE),
            &serde_json::to_vec(&self.data)?,
            true,
        )?;
        Ok(())
    }

    pub(super) fn register(&mut self, owner: String) -> Result<()> {
        if self.data.tenants.contains_key(&owner) {
            return Err("tenant already registered".into());
        }
        self.data.tenants.insert(owner, Tenant::default());
        self.save()
    }

    pub(super) fn owners(&self) -> impl Iterator<Item = &str> {
        self.data.tenants.keys().map(String::as_str)
    }

    pub(super) fn tenant(&self, owner: &str) -> Result<&Tenant> {
        self.data
            .tenants
            .get(owner)
            .ok_or_else(|| "unknown tenant".into())
    }

    pub(super) fn tenant_mut(&mut self, owner: &str) -> Result<&mut Tenant> {
        self.data
            .tenants
            .get_mut(owner)
            .ok_or_else(|| "unknown tenant".into())
    }

    pub(super) fn authorize(
        &self,
        owner: &str,
        access: &Access,
        required: Role,
    ) -> Result<&Tenant> {
        let tenant = self.tenant(owner).map_err(|_| ACCESS_DENIED)?;
        let grant = tenant.grants.get(&access.id).ok_or(ACCESS_DENIED)?;
        access
            .mac()?
            .verify_slice(&grant.digest)
            .map_err(|_| ACCESS_DENIED)?;
        if required == Role::Operator && grant.role != Role::Operator {
            return Err(ACCESS_DENIED.into());
        }
        Ok(tenant)
    }

    pub(super) fn available(&self, owner: &str, site: &str, hosts: &[String]) -> Result<()> {
        if self
            .tenant(owner)?
            .current(site)
            .is_ok_and(|assignment| assignment.phase != Phase::Retired)
        {
            return Err("site ID is already reserved".into());
        }
        if self
            .data
            .tenants
            .values()
            .flat_map(Tenant::assignments)
            .any(|entry| {
                entry.phase != Phase::Retired && entry.hosts.iter().any(|host| hosts.contains(host))
            })
        {
            return Err("host is already reserved".into());
        }
        Ok(())
    }

    pub(super) fn assign(
        &mut self,
        owner: &str,
        site: String,
        assignment: Assignment,
    ) -> Result<()> {
        self.available(owner, &site, &assignment.hosts)?;
        let tenant = self.tenant_mut(owner)?;
        if tenant
            .assignments()
            .any(|entry| entry.generation == assignment.generation)
        {
            return Err("site generation collision; retry site creation".into());
        }
        if tenant.sites.contains_key(&site)
            || tenant.assignments().any(|entry| {
                entry.phase == Phase::Retired
                    && entry
                        .hosts
                        .iter()
                        .any(|host| assignment.hosts.contains(host))
            })
        {
            // A previous grant for this owner cannot start operating a replacement assignment.
            tenant.grants.clear();
        }
        tenant.sites.entry(site).or_default().push(assignment);
        self.save()
    }

    pub(super) fn grant(&mut self, owner: &str, role: Role) -> Result<(String, PathBuf)> {
        let folder = self.root.join("credentials");
        paths::dir(&folder)?;
        let mut bytes = Zeroizing::new([0_u8; 48]);
        fill_os_random(bytes.as_mut())?;
        let access = Access::decode(&bytes)?;
        let path = folder.join(format!("{}.access", access.id));
        let grants = &mut self.tenant_mut(owner)?.grants;
        if grants.contains_key(&access.id) {
            return Err("grant ID collision; retry grant creation".into());
        }
        let digest = access.mac()?.finalize().into_bytes().into();
        write_new(&path, bytes.as_ref())?;
        grants.insert(access.id.clone(), Grant { role, digest });
        if let Err(error) = self.save() {
            let _ = fs::remove_file(&path);
            return Err(error);
        }
        Ok((access.id, path))
    }

    pub(super) fn revoke_grant(&mut self, owner: &str, id: &str) -> Result<()> {
        if self.tenant_mut(owner)?.grants.remove(id).is_none() {
            return Err("unknown grant".into());
        }
        self.save()
    }
}

impl Tenant {
    fn assignments(&self) -> impl Iterator<Item = &Assignment> {
        self.sites.values().flatten()
    }

    pub(super) fn current(&self, site: &str) -> Result<&Assignment> {
        self.sites
            .get(site)
            .and_then(|entries| entries.last())
            .ok_or_else(|| "unknown site".into())
    }

    pub(super) fn phase(&mut self, site: &str, phase: Phase) -> Result<()> {
        let entry = self
            .sites
            .get_mut(site)
            .and_then(|entries| entries.last_mut())
            .ok_or("unknown site")?;
        entry.phase = phase;
        Ok(())
    }
}

pub(super) struct Access {
    id: String,
    secret: Zeroizing<[u8; 32]>,
}

impl Access {
    fn decode(bytes: &[u8; 48]) -> Result<Self> {
        let (id, secret) = bytes.split_at(16);
        Ok(Self {
            id: hex::encode(id),
            secret: Zeroizing::new(secret.try_into()?),
        })
    }

    pub(super) fn read(root: &Path, path: &Path) -> Result<Self> {
        let mut bytes = Zeroizing::new([0_u8; 48]);
        let mut file = paths::input_file(root, path, "credentials").map_err(|_| ACCESS_DENIED)?;
        file.read_exact(bytes.as_mut()).map_err(|_| ACCESS_DENIED)?;
        if file.read(&mut [0_u8; 1]).map_err(|_| ACCESS_DENIED)? != 0 {
            return Err(ACCESS_DENIED.into());
        }
        Self::decode(&bytes)
    }

    fn mac(&self) -> Result<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secret.as_ref())?;
        mac.update(b"GateAegis tenant access v1");
        mac.update(self.id.as_bytes());
        Ok(mac)
    }
}
