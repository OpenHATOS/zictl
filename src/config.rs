use crate::{api::Api, catalog::validate_id};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub default_profile: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub issuer: String,
    pub org_id: Option<String>,
    pub client_id: Option<String>,
    #[serde(default)]
    pub trusted_audiences: Vec<String>,
    pub token_file: Option<PathBuf>,
}

pub struct Settings {
    pub path: Option<PathBuf>,
    pub config: Config,
    pub name: String,
}

pub fn private_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    Ok(())
}

pub fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("Missing parent directory")?;
    private_dir(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).context("Could not save private file")?;
    Ok(())
}

fn xdg(var: &str, fallback: &str) -> Option<PathBuf> {
    env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(fallback))
        })
        .map(|p| p.join("zictl"))
}

pub fn app_secret_path(name: &str) -> Result<PathBuf> {
    validate_id(name)?;
    let dir = xdg("XDG_STATE_HOME", ".local/state")
        .context("Set XDG_STATE_HOME or HOME")?
        .join("app-secrets");
    private_dir(&dir)?;
    let meta = fs::symlink_metadata(&dir)?;
    ensure!(meta.is_dir(), "Expected a private app-secrets directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "app-secrets must be owner-only"
        );
    }
    Ok(dir.join(format!("{name}.secret")))
}

pub fn state_path(name: &str) -> Result<PathBuf> {
    validate_id(name)?;
    Ok(xdg("XDG_STATE_HOME", ".local/state")
        .context("Set XDG_STATE_HOME or HOME")?
        .join("sessions")
        .join(format!("{name}.json")))
}

pub fn origin(url: &str) -> Result<String> {
    Ok(Api::new(url, None, None)?.issuer)
}

impl Settings {
    pub fn load(profile: Option<&String>) -> Result<Self> {
        let path = xdg("XDG_CONFIG_HOME", ".config").map(|p| p.join("config.toml"));
        let mut config: Config = match &path {
            Some(p) if p.try_exists()? => {
                toml::from_str(&fs::read_to_string(p)?).map_err(|_| {
                    anyhow::anyhow!(
                        "Invalid zictl config.toml. Check profile fields and TOML syntax"
                    )
                })?
            }
            _ => Config::default(),
        };
        for (name, entry) in &mut config.profiles {
            validate_id(name)?;
            entry.issuer = origin(&entry.issuer)?;
            for id in &entry.trusted_audiences {
                validate_id(id)?;
            }
            if let Some(org) = &entry.org_id {
                validate_id(org)?;
            }
            if let Some(id) = &entry.client_id {
                validate_id(id)?;
            }
        }
        if let Some(default) = &config.default_profile {
            ensure!(
                config.profiles.contains_key(default),
                "Default profile does not exist"
            );
        }
        let name = profile
            .or(config.default_profile.as_ref())
            .cloned()
            .unwrap_or_else(|| "default".into());
        validate_id(&name)?;
        Ok(Self { path, config, name })
    }
    pub fn current(&self) -> Option<&Profile> {
        self.config.profiles.get(&self.name)
    }
    pub fn file(&self) -> Result<&Path> {
        self.path.as_deref().context("Set XDG_CONFIG_HOME or HOME")
    }
    pub fn add(&mut self, profile: Profile) -> Result<()> {
        ensure!(
            !self.config.profiles.contains_key(&self.name),
            "Profile already exists. Edit config.toml or select another --profile"
        );
        let path = self.file()?.to_owned();
        if let Some(parent) = path.parent() {
            private_dir(parent)?;
        }
        let lock = fs::File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))?;
        lock.try_lock().context("Config is being changed")?;
        let mut doc = if path.try_exists()? {
            fs::read_to_string(&path)?
                .parse::<toml_edit::DocumentMut>()
                .map_err(|_| anyhow::anyhow!("Invalid config.toml"))?
        } else {
            toml_edit::DocumentMut::new()
        };
        if doc.get("default_profile").is_none() {
            doc["default_profile"] = toml_edit::value(self.name.clone());
        }
        let profiles = doc
            .entry("profiles")
            .or_insert(toml_edit::table())
            .as_table_mut()
            .context("Expected [profiles] table")?;
        ensure!(!profiles.contains_key(&self.name), "Profile already exists");
        let mut t = toml_edit::Table::new();
        t["issuer"] = toml_edit::value(&profile.issuer);
        if let Some(id) = &profile.client_id {
            t["client_id"] = toml_edit::value(id);
        }
        if let Some(org) = &profile.org_id {
            t["org_id"] = toml_edit::value(org);
        }
        if !profile.trusted_audiences.is_empty() {
            let mut audiences = toml_edit::Array::new();
            for id in &profile.trusted_audiences {
                validate_id(id)?;
                audiences.push(id.as_str());
            }
            t["trusted_audiences"] = toml_edit::value(audiences);
        }
        if let Some(path) = &profile.token_file {
            t["token_file"] = toml_edit::value(path.to_str().context("Invalid token path")?);
        }
        profiles.insert(&self.name, toml_edit::Item::Table(t));
        let text = doc.to_string();
        toml::from_str::<Config>(&text)
            .map_err(|_| anyhow::anyhow!("Could not validate new configuration"))?;
        save(&path, text.as_bytes())?;
        self.config.profiles.insert(self.name.clone(), profile);
        Ok(())
    }
    pub fn resolve(
        &self,
        issuer: Option<&String>,
        org: Option<&String>,
        client: Option<&String>,
    ) -> Result<Profile> {
        let current = self.current();
        let explicit = issuer.map(|s| origin(s)).transpose()?;
        if let (Some(p), Some(other)) = (current, &explicit)
            && p.issuer != *other
        {
            bail!(
                "Issuer differs from profile {}. Select a different --profile",
                self.name
            );
        }
        let issuer=explicit.or_else(||current.map(|p|p.issuer.clone())).context("Set --issuer or ZITADEL_ISSUER to your ZITADEL HTTPS origin, or configure a profile")?;
        let org_id = org
            .cloned()
            .or_else(|| current.and_then(|p| p.org_id.clone()));
        let client_id = client
            .cloned()
            .or_else(|| current.and_then(|p| p.client_id.clone()));
        if let Some(id) = &org_id {
            validate_id(id)?;
        }
        if let Some(id) = &client_id {
            validate_id(id)?;
        }
        if let (Some(c), Some(saved)) = (client, current.and_then(|p| p.client_id.as_ref())) {
            ensure!(
                c == saved,
                "Client ID differs from profile. Select another --profile"
            );
        }
        let token_file = current.and_then(|p| p.token_file.clone()).map(|p| {
            self.path
                .as_deref()
                .and_then(Path::parent)
                .map_or(p.clone(), |dir| dir.join(&p))
        });
        Ok(Profile {
            issuer,
            org_id,
            client_id,
            trusted_audiences: current
                .map(|c| c.trusted_audiences.clone())
                .unwrap_or_default(),
            token_file,
        })
    }
}
