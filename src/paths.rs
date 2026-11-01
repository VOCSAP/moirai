use std::path::{Path, PathBuf};

use crate::error::{escape, Code, MoiraError};
use crate::folders::FolderSource;
use crate::hooks;
use crate::identity::{self, Identity};
use crate::path;
use crate::registry::DB_FILE;
use crate::ancestry;

pub const CONFIG_FILE: &str = "config.toml";

/// Where the configuration and the database live. They sit in different known
/// folders (roaming and local application data) unless a test redirects both.
#[derive(Debug, Clone)]
pub struct Dirs {
    pub config_dir: PathBuf,
    pub db_dir: PathBuf,
}

impl Dirs {
    pub fn resolve(folders: &dyn FolderSource) -> Result<Dirs, MoiraError> {
        if let Some(home) = hooks::home() {
            guard_home(&home, folders)?;
            return Ok(Dirs {
                config_dir: home.clone(),
                db_dir: home,
            });
        }
        Ok(Dirs {
            config_dir: folders.app_data()?.join("moira"),
            db_dir: folders.local_app_data()?.join("moira"),
        })
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join(CONFIG_FILE)
    }

    pub fn db_file(&self) -> PathBuf {
        self.db_dir.join(DB_FILE)
    }
}

/// Inside a Claude Code tool call the redirection is only honoured under the
/// process TEMP, where the caller could create such a folder anyway.
fn guard_home(home: &Path, folders: &dyn FolderSource) -> Result<(), MoiraError> {
    if std::env::var_os("CLAUDECODE").is_none() {
        return Ok(());
    }
    let temp = folders.process_temp().ok_or_else(|| {
        MoiraError::new(Code::Config, "a redirected data folder is refused inside a tool call: TEMP is not set")
    })?;
    if is_under(home, &temp)? {
        Ok(())
    } else {
        Err(MoiraError::new(
            Code::Config,
            format!(
                "the redirected data folder {} is refused inside a tool call: it is not under TEMP",
                escape(&home.display().to_string())
            ),
        ))
    }
}

/// Whether `dir`, or its nearest existing ancestor, is `base` or inside it,
/// decided by object identity.
pub(crate) fn is_under(dir: &Path, base: &Path) -> Result<bool, MoiraError> {
    let text = |p: &Path| p.to_str().map(str::to_string);
    let bad = || MoiraError::new(Code::Config, "a folder path is not valid UTF-8");
    let mut cur = Some(path::normalize(&text(dir).ok_or_else(bad)?, Path::new("")).map_err(MoiraError::from)?);
    while let Some(p) = &cur {
        if std::fs::symlink_metadata(p.to_extended()).is_ok() {
            break;
        }
        cur = p.parent();
    }
    let Some(existing) = cur else { return Ok(false) };
    let here = identity::open_following(&existing)?;
    let base = identity::open_following(
        &path::normalize(&text(base).ok_or_else(bad)?, Path::new("")).map_err(MoiraError::from)?,
    )?;
    let ids: Vec<Identity> = std::iter::once(here.identity)
        .chain(ancestry::chain(&here.final_path)?.into_iter().map(|r| r.identity))
        .collect();
    Ok(ids.contains(&base.identity))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_is_under_base_even_when_it_does_not_exist_yet() {
        let base = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let other = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let inside = base.path().join("a").join("b");
        assert!(is_under(&inside, base.path()).unwrap());
        assert!(is_under(base.path(), base.path()).unwrap());
        assert!(!is_under(&other.path().join("a"), base.path()).unwrap());
    }

    struct Roots;

    impl FolderSource for Roots {
        fn profile(&self) -> Result<PathBuf, MoiraError> {
            Ok(PathBuf::from(r"P:\profile"))
        }
        fn app_data(&self) -> Result<PathBuf, MoiraError> {
            Ok(PathBuf::from(r"P:\roaming"))
        }
        fn local_app_data(&self) -> Result<PathBuf, MoiraError> {
            Ok(PathBuf::from(r"P:\local"))
        }
        fn user_temp(&self) -> Result<PathBuf, MoiraError> {
            Ok(PathBuf::from(r"P:\temp"))
        }
        fn process_temp(&self) -> Option<PathBuf> {
            None
        }
    }

    #[test]
    fn configuration_goes_to_roaming_and_database_to_local_application_data() {
        if hooks::home().is_some() {
            return;
        }
        let d = Dirs::resolve(&Roots).unwrap();
        assert_eq!(d.config_dir, PathBuf::from(r"P:\roaming\moira"));
        assert_eq!(d.db_dir, PathBuf::from(r"P:\local\moira"));
    }

    #[test]
    fn config_and_database_files_are_named_inside_their_folders() {
        let d = Dirs {
            config_dir: PathBuf::from(r"C:\c"),
            db_dir: PathBuf::from(r"C:\d"),
        };
        assert_eq!(d.config_file(), PathBuf::from(r"C:\c\config.toml"));
        assert_eq!(d.db_file(), PathBuf::from(r"C:\d\moira.db"));
    }
}
