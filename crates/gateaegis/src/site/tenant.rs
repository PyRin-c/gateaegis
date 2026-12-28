//! Customer-scoped site management within an operator-owned local directory.

mod catalog;
mod paths;

use super::{
    Authority, Create, DevicePassword, Password, Result, ServerIssuer, archive_site, configuration,
    edit_device, export_password, fs, new_dir, normalize, provision, read_site, renew, serve,
    status, write_new,
};
use catalog::{Access, Assignment, Catalog, Phase};
use clap::{Args, Subcommand, ValueEnum};
use gateaegis_tls::fill_os_random;
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
};

const MARKER: &str = "tenant.managed";
const MAX_PUBLICATION: u64 = 16 * 1024 * 1024;

pub(super) const HELP: &str = concat!(
    "Manage customer sites using an operator-owned local store. Keep it outside every document ",
    "root and protect the store and its parent from untrusted writes. On Windows, initialize it ",
    "under an administrator-controlled directory with private inherited ACLs. On Unix the store ",
    "uses mode 0700.\n\n",
    "Anyone with OS access to the private store or a shell as the operator can bypass CLI grants. ",
    "The operator runs scoped commands for credential holders. Viewer grants allow list and ",
    "status. Operator grants also allow publishing, renewal, device management and starting serve. ",
    "Revocation blocks subsequent scoped commands. The operator manages site and grant lifecycles ",
    "directly.\n\n",
    "Use tenant serve for managed sites so retirement can wait for the listener to stop. Reusing ",
    "a retired site ID or host within the same customer invalidates its existing grants. Keep CA ",
    "passphrases and grant files private. Use the store's passwords directory or an operator-protected ",
    "directory outside the store for password files. Owners and site IDs use up to 48 lowercase ASCII ",
    "letters, digits and hyphens, starting with a letter or digit."
);

#[derive(Debug, Args)]
pub struct Command {
    /// Path to the operator's private local tenant store.
    #[arg(long)]
    store: PathBuf,
    #[command(subcommand)]
    action: Action,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
enum Role {
    Viewer,
    Operator,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Initialize a new local tenant store (OS operator).
    Init,
    /// Register a customer (OS operator).
    Register {
        #[arg(long, value_parser = identifier)]
        owner: String,
    },
    /// List registered customer IDs (OS operator).
    Owners,
    /// Create a static site with its own CAs (OS operator). Publish files with 'tenant publish'.
    Create(NewSite),
    /// Write a private credential under the store's credentials directory (OS operator).
    Grant {
        #[arg(long, value_parser = identifier)]
        owner: String,
        #[arg(long, value_enum)]
        role: Role,
    },
    /// Revoke the grant ID printed by 'tenant grant' (OS operator).
    RevokeGrant {
        #[arg(long, value_parser = identifier)]
        owner: String,
        #[arg(long)]
        grant: String,
    },
    /// List this customer's site assignments (viewer or operator).
    List(Scope),
    /// Show this customer's current site generation and state (viewer or operator).
    Status(Selection),
    /// Publish a file from stdin, up to 16 MiB (operator).
    Publish {
        #[command(flatten)]
        target: Target,
        /// Relative slash-separated path, for example assets/logo.png.
        #[arg(long)]
        path: String,
    },
    /// Renew the site's TLS certificate (operator).
    Renew {
        #[command(flatten)]
        target: Target,
        /// Skip if more than 30 days remain.
        #[arg(long)]
        if_due: bool,
    },
    /// Issue a private device identity under the site's exports directory (operator).
    Client {
        #[command(flatten)]
        target: Target,
        #[arg(long, value_parser = identifier)]
        name: String,
        /// Private file containing the new device's PKCS#12 password.
        #[arg(long)]
        password_file: PathBuf,
        /// Revoke the current serial and reissue under the same device name.
        #[arg(long)]
        replace: bool,
    },
    /// Revoke a device identity (operator).
    Revoke {
        #[command(flatten)]
        target: Target,
        #[arg(long, value_parser = identifier)]
        name: String,
    },
    /// Serve this generation and apply certificate and CRL updates (operator).
    Serve(Target),
    /// Stop and archive a generation (OS operator). Repeat after serve exits to release its hosts.
    Retire {
        #[arg(long, value_parser = identifier)]
        owner: String,
        #[arg(long, value_parser = identifier)]
        site: String,
        #[arg(long)]
        generation: String,
    },
}

#[derive(Debug, Args)]
struct NewSite {
    #[arg(long, value_parser = identifier)]
    owner: String,
    #[arg(long, value_parser = identifier)]
    site: String,
    #[arg(long)]
    bind: SocketAddr,
    /// DNS names or IP addresses. Repeat or comma-separate. Defaults to the bind IP.
    #[arg(long, value_delimiter = ',')]
    host: Vec<String>,
    /// Require a valid device certificate on every request.
    #[arg(long)]
    mtls: bool,
}

#[derive(Debug, Args)]
struct Scope {
    #[arg(long, value_parser = identifier)]
    owner: String,
    /// Private credential file issued by 'tenant grant'.
    #[arg(long)]
    access_file: PathBuf,
}

#[derive(Debug, Args)]
struct Selection {
    #[command(flatten)]
    scope: Scope,
    #[arg(long, value_parser = identifier)]
    site: String,
}

#[derive(Debug, Args)]
struct Target {
    #[command(flatten)]
    selection: Selection,
    /// Match the current generation from 'tenant status'.
    #[arg(long)]
    generation: String,
}

fn identifier(value: &str) -> std::result::Result<String, &'static str> {
    let mut bytes = value.bytes();
    let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    if value.len() <= 48
        && bytes.next().is_some_and(alphanumeric)
        && bytes.all(|byte| alphanumeric(byte) || byte == b'-')
    {
        Ok(value.to_owned())
    } else {
        Err("use 1..48 lowercase letters, digits or hyphens, starting with a letter or digit")
    }
}

fn nonce() -> Result<String> {
    let mut bytes = [0_u8; 16];
    fill_os_random(&mut bytes)?;
    Ok(hex::encode(bytes))
}

fn owner_dir(root: &Path, owner: &str) -> Result<PathBuf> {
    let sites = root.join("sites");
    paths::dir(&sites)?;
    Ok(sites.join(format!("tenant-{owner}")))
}

fn allocation_dir(root: &Path, owner: &str, assignment: &Assignment) -> Result<PathBuf> {
    let parent = owner_dir(root, owner)?;
    paths::dir(&parent)?;
    if assignment.allocation.len() != 32
        || !assignment.allocation.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err("invalid site allocation".into());
    }
    let dir = parent.join(&assignment.allocation);
    paths::dir(&dir)?;
    Ok(dir)
}

fn options(dir: &Path, owner: &str, bind: SocketAddr, mtls: bool) -> Create {
    Create {
        dir: dir.join("site"),
        ca: None,
        offline_dir: Some(dir.join("offline")),
        root_password_file: None,
        bind,
        host: Vec::new(),
        upstream: None,
        root: Some(dir.join("public")),
        php: None,
        mtls,
        owner: owner.to_owned(),
        admin_port: None,
    }
}

fn create(root: &Path, site: NewSite, pass: &Password) -> Result<()> {
    let NewSite {
        owner,
        site,
        bind,
        host,
        mtls,
    } = site;
    let hosts = normalize(&host, bind)?;
    Authority::validate_hosts(&hosts)?;
    let parent = {
        let catalog = Catalog::open(root)?;
        catalog.available(&owner, &site, &hosts)?;
        let parent = owner_dir(root, &owner)?;
        paths::ensure_dir(&parent)?;
        parent
    };
    check_password(root, pass)?;
    let allocation = nonce()?;
    let dir = parent.join(&allocation);
    let staging = new_dir(&dir)?;
    // The generated config uses absolute paths. Publish this complete allocation via
    // the catalog so an interrupted build never claims a host or blocks a fresh retry.
    fs::create_dir(dir.join("public"))?;
    fs::create_dir(dir.join("exports"))?;
    write_new(&dir.join("serve.lock"), b"")?;
    let (metadata, private_dir, _) = provision(options(&dir, &owner, bind, mtls), pass, hosts)?;
    write_new(&private_dir.join(MARKER), b"")?;
    let generation = metadata.generation;
    Catalog::open(root)?.assign(
        &owner,
        site.clone(),
        Assignment {
            allocation,
            generation: generation.clone(),
            hosts: metadata.hosts,
            bind,
            mtls,
            phase: Phase::Active,
        },
    )?;
    staging.commit();
    println!("{owner}/{site} {generation} active");
    println!(
        "Public root certificate: {}",
        private_dir.join("root.cer").display()
    );
    println!("Public content: {}", dir.join("public").display());
    Ok(())
}

fn checked_site(dir: &Path, owner: &str, assignment: &Assignment) -> Result<PathBuf> {
    let site_dir = dir.join("site");
    paths::tree(&site_dir)?;
    if !paths::file(&site_dir.join(MARKER))? {
        return Err("missing tenant site marker".into());
    }
    let metadata = read_site(&site_dir)?;
    if metadata.owner != owner
        || metadata.generation != assignment.generation
        || metadata.hosts != assignment.hosts
        || metadata.mtls != assignment.mtls
    {
        return Err("site assignment does not match its catalog record".into());
    }
    Ok(site_dir)
}

fn active_site(dir: &Path, owner: &str, assignment: &Assignment) -> Result<PathBuf> {
    paths::dir(&dir.join("public"))?;
    let site_dir = checked_site(dir, owner, assignment)?;
    let opts = options(dir, owner, assignment.bind, assignment.mtls);
    let actual: toml::Value =
        toml::from_str(&fs::read_to_string(site_dir.join("gateaegis.toml"))?)?;
    let expected: toml::Value =
        toml::from_str(&configuration(&opts, &site_dir, &assignment.hosts)?)?;
    if actual != expected || paths::file(&site_dir.join("retired.toml"))? {
        return Err("tenant configuration differs from the active assignment".into());
    }
    Ok(site_dir)
}

pub(super) fn require_standalone(dir: &Path) -> Result<()> {
    if !paths::missing(&dir.join(MARKER))? {
        return Err("use the tenant command for this managed site".into());
    }
    Ok(())
}

fn check_password(root: &Path, pass: &Password) -> Result<()> {
    if let Some(path) = pass.source() {
        paths::input_file(root, path, "passwords")?;
    }
    Ok(())
}

struct Session<'a> {
    root: &'a Path,
    target: Target,
    access: Access,
}

impl<'a> Session<'a> {
    fn start(root: &'a Path, target: Target) -> Result<Self> {
        let access = Access::read(root, &target.selection.scope.access_file)?;
        let session = Self {
            root,
            target,
            access,
        };
        session.open()?;
        Ok(session)
    }

    fn open(&self) -> Result<(Catalog<'a>, Assignment)> {
        let Selection { scope, site } = &self.target.selection;
        let catalog = Catalog::open(self.root)?;
        let assignment = catalog
            .authorize(&scope.owner, &self.access, Role::Operator)?
            .current(site)?;
        if assignment.generation != self.target.generation || assignment.phase != Phase::Active {
            return Err("generation does not match an active site".into());
        }
        let assignment = assignment.clone();
        Ok((catalog, assignment))
    }

    fn apply<T>(&self, op: impl FnOnce(&Path, &Path) -> Result<T>) -> Result<T> {
        // Check again after all potentially interactive input, and keep the assignment
        // pinned until the filesystem change is complete.
        let (_catalog, assignment) = self.open()?;
        let owner = &self.target.selection.scope.owner;
        let dir = allocation_dir(self.root, owner, &assignment)?;
        let site_dir = active_site(&dir, owner, &assignment)?;
        op(&dir, &site_dir)
    }
}

fn listing(root: &Path, scope: &Scope) -> Result<()> {
    let access = Access::read(root, &scope.access_file)?;
    let catalog = Catalog::open(root)?;
    for (id, generations) in &catalog
        .authorize(&scope.owner, &access, Role::Viewer)?
        .sites
    {
        for entry in generations {
            println!(
                "{id} {} {} {}",
                entry.generation,
                entry.phase.label(),
                entry.hosts.join(",")
            );
        }
    }
    Ok(())
}

fn site_status(root: &Path, selection: Selection) -> Result<()> {
    let Selection { scope, site } = selection;
    let access = Access::read(root, &scope.access_file)?;
    let catalog = Catalog::open(root)?;
    let entry = catalog
        .authorize(&scope.owner, &access, Role::Viewer)?
        .current(&site)?;
    println!(
        "{site} {} {} {}",
        entry.generation,
        entry.phase.label(),
        entry.hosts.join(",")
    );
    if entry.phase == Phase::Active {
        let allocation = allocation_dir(root, &scope.owner, entry)?;
        status(&active_site(&allocation, &scope.owner, entry)?)?;
    }
    Ok(())
}

fn lease(dir: &Path) -> Result<Option<File>> {
    let path = dir.join("serve.lock");
    if !paths::file(&path)? {
        return Err("missing tenant serve lock".into());
    }
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    match fs2::FileExt::try_lock_exclusive(&file) {
        Ok(()) => Ok(Some(file)),
        Err(err) if err.raw_os_error() == fs2::lock_contended_error().raw_os_error() => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn retire(root: &Path, owner: &str, site: &str, generation: &str) -> Result<()> {
    let mut catalog = Catalog::open(root)?;
    let assignment = catalog.tenant(owner)?.current(site)?.clone();
    if assignment.generation != generation {
        return Err("owner or generation does not match".into());
    }
    if assignment.phase == Phase::Retired {
        println!("Site already retired.");
        return Ok(());
    }
    let dir = allocation_dir(root, owner, &assignment)?;
    let site_dir = checked_site(&dir, owner, &assignment)?;
    if assignment.phase == Phase::Active {
        // Reserve the names throughout retirement, even if interrupted before archiving.
        catalog.tenant_mut(owner)?.phase(site, Phase::Retiring)?;
        catalog.save()?;
    }
    if !paths::file(&site_dir.join("retired.toml"))? {
        archive_site(&site_dir, owner, generation)?;
    } else if paths::file(&site_dir.join("gateaegis.toml"))? {
        return Err("both active and archived site configurations exist".into());
    }
    let Some(_lease) = lease(&dir)? else {
        println!("Site retirement requested. Repeat this command after serve exits.");
        return Ok(());
    };
    catalog.tenant_mut(owner)?.phase(site, Phase::Retired)?;
    catalog.save()?;
    println!("Site retired. Hosts released and generation archived.");
    Ok(())
}

fn publish(session: &Session<'_>, path: &str) -> Result<()> {
    let mut bytes = Vec::new();
    io::stdin()
        .take(MAX_PUBLICATION + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PUBLICATION {
        return Err("publication exceeds 16 MiB".into());
    }
    session.apply(|dir, _| {
        let destination = paths::publish_path(&dir.join("public"), path)?;
        // Keep incomplete files outside the document root, including after a process crash.
        let mut staged = tempfile::NamedTempFile::new_in(dir)?;
        staged.write_all(&bytes)?;
        staged.as_file().sync_all()?;
        staged.persist(&destination)?;
        println!("Published {path}");
        Ok(())
    })
}

fn device(
    session: &Session<'_>,
    pass: &Password,
    name: String,
    issue: Option<(&Path, bool)>,
) -> Result<()> {
    check_password(session.root, pass)?;
    pass.get()?;
    let issue = issue
        .map(|(path, replace)| -> Result<_> {
            paths::input_file(session.root, path, "passwords")?;
            Ok((export_password(Some(path))?, replace))
        })
        .transpose()?;
    session.apply(|dir, site| {
        if let Some((password, replace)) = issue {
            let exports = dir.join("exports");
            paths::dir(&exports)?;
            let path = exports.join(format!("{name}-{}.p12", nonce()?));
            edit_device(
                site,
                pass,
                name,
                Some((&path, DevicePassword::Loaded(&password), replace)),
            )
        } else {
            edit_device(site, pass, name, None)
        }
    })
}

async fn start_serve(session: &Session<'_>, pass: &Password) -> Result<()> {
    check_password(session.root, pass)?;
    pass.get()?;
    let (site_dir, _lease) = session.apply(|dir, site| {
        paths::tree(&dir.join("public"))?;
        let lease = lease(dir)?.ok_or("this site generation is already serving")?;
        Ok((site.to_owned(), lease))
    })?;
    serve(&site_dir, None, pass).await
}

pub(super) async fn run(command: Command, pass: &Password) -> Result<()> {
    let root = paths::store(&command.store, matches!(command.action, Action::Init))?;
    match command.action {
        Action::Init => Catalog::init(&root),
        Action::Register { owner } => Catalog::open(&root)?.register(owner),
        Action::Owners => {
            for owner in Catalog::open(&root)?.owners() {
                println!("{owner}");
            }
            Ok(())
        }
        Action::Create(site) => create(&root, site, pass),
        Action::Grant { owner, role } => {
            let (id, path) = Catalog::open(&root)?.grant(&owner, role)?;
            println!(
                "Grant ID: {id}\nPrivate credential file: {}",
                path.display()
            );
            Ok(())
        }
        Action::RevokeGrant { owner, grant } => Catalog::open(&root)?.revoke_grant(&owner, &grant),
        Action::List(scope) => listing(&root, &scope),
        Action::Status(selection) => site_status(&root, selection),
        Action::Publish { target, path } => publish(&Session::start(&root, target)?, &path),
        Action::Renew { target, if_due } => {
            let session = Session::start(&root, target)?;
            check_password(&root, pass)?;
            pass.get()?;
            session.apply(|_, site| renew(site, &ServerIssuer::load(site, None, pass)?, if_due))
        }
        Action::Client {
            target,
            name,
            password_file,
            replace,
        } => device(
            &Session::start(&root, target)?,
            pass,
            name,
            Some((&password_file, replace)),
        ),
        Action::Revoke { target, name } => {
            device(&Session::start(&root, target)?, pass, name, None)
        }
        Action::Serve(target) => start_serve(&Session::start(&root, target)?, pass).await,
        Action::Retire {
            owner,
            site,
            generation,
        } => retire(&root, &owner, &site, &generation),
    }
}
