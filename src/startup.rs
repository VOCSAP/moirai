use crate::config::{self, Config};
use crate::error::{Code, MoiraError};
use crate::folders::FolderSource;
use crate::paths::Dirs;
use crate::registry::Registry;
use crate::state::{self, State};

pub struct Started {
    pub registry: Registry,
    pub config: Config,
}

/// Opens the database and loads the configuration. Folders, state file and an
/// empty database are created only on the very first start, when the
/// configuration folder does not exist at all. An existing folder without a
/// database is never a first start: with a state file or a configuration it is
/// `MOIRA-E-DB` (the database disappeared), empty it is `MOIRA-E-CONFIG`.
/// Starting over is the operator's dedicated reset command, not a side effect.
pub fn start(folders: &dyn FolderSource, dirs: &Dirs, now: i64) -> Result<Started, MoiraError> {
    let st = state::read(&dirs.config_dir)?;
    let mut registry = if dirs.db_file().is_file() {
        Registry::open(&dirs.db_dir)?
    } else if !dirs.config_dir.exists() {
        Registry::create(&dirs.db_dir)?
    } else if st.is_some() || dirs.config_file().is_file() {
        return Err(Registry::open(&dirs.db_dir)
            .err()
            .unwrap_or_else(|| MoiraError::new(Code::Db, "the database disappeared")));
    } else {
        return Err(MoiraError::new(
            Code::Config,
            "the configuration folder exists but holds neither a configuration nor a state file; \
             restore them, or have the operator reinitialize with the dedicated reset command",
        ));
    };
    if st.is_none() {
        state::write(
            &dirs.config_dir,
            &State {
                db_created: true,
                config_seen: registry.config_seen()?,
                locations: registry.locations_seen()?,
                policy: registry.policy_seen()?,
            },
        )?;
    }
    let config = config::load_with(folders, dirs, &mut registry, now)?;
    Ok(Started { registry, config })
}
