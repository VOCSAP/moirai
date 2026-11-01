use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{escape, Code, MoiraError};
use crate::folders::{expand_with, FolderSource, SystemFolders};
use crate::identity::{self, Identity, Resolved};
use crate::input_chain::same_components;
use crate::path::{self, WinPath};
use crate::paths::Dirs;
use crate::registry::Registry;
use crate::state;

const BUILTIN: &str = r#"
schema = 1

[[location]]
path = "%USERPROFILE%"
mode = "protected"
applies = "self"

[[location]]
path = "~/.claude"
mode = "protected"
applies = "self"

[[location]]
path = "%TEMP%/claude"
mode = "protected"
applies = "tree"

[[location]]
path = "%TEMP%"
mode = "touched"
trash = "none"

[[location]]
path = "~/.agent-scratch"
mode = "touched"
trash = "none"

[default]
mode = "created"
trash = "72h"
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Protected,
    Touched,
    Created,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Applies {
    #[serde(rename = "self")]
    SelfOnly,
    #[serde(rename = "tree")]
    Tree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrashPolicy {
    /// Delete directly.
    None,
    /// Keep in the trash for this many seconds.
    Keep(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    BuiltIn,
    File,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    schema: u32,
    #[serde(default)]
    location: Vec<RawLocation>,
    default: Option<RawDefault>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLocation {
    path: String,
    mode: Mode,
    applies: Option<Applies>,
    trash: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefault {
    mode: Mode,
    trash: String,
}

/// A configured place, resolved to two identities: the entry itself (`link`,
/// opened without following) and what it designates (`target`). They are the
/// same object unless the entry is a link.
#[derive(Debug, Clone)]
pub struct Location {
    pub configured: String,
    pub link: Resolved,
    pub target: Resolved,
    pub mode: Mode,
    /// Always `Tree` for `touched` and `created`: they cover their subtree.
    pub applies: Applies,
    /// `Some` exactly for `touched` and `created`.
    pub trash: Option<TrashPolicy>,
    /// The resolved object is not at the path the location text spells.
    pub redirected: bool,
}

impl Location {
    fn has_identity(&self, id: &Identity) -> bool {
        self.link.identity == *id || self.target.identity == *id
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DefaultRule {
    pub mode: Mode,
    pub trash: TrashPolicy,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub locations: Vec<Location>,
    pub default: DefaultRule,
    pub source: Source,
    pub profile: PathBuf,
    /// The process TEMP does not designate the same folder as
    /// `HKCU\Environment\TEMP` (or cannot be resolved): `mktemp` must refuse.
    pub temp_mismatch: bool,
    /// `touched` and `created` locations whose path does not exist.
    pub absent: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    /// The target is itself a protected location.
    pub protected: bool,
    /// A proper ancestor of the target is a protected `tree` location.
    pub tree: bool,
    pub mode: Mode,
    pub trash: TrashPolicy,
}

fn cfg_err(msg: impl Into<String>) -> MoiraError {
    MoiraError::new(Code::Config, msg)
}

fn fnv1a_hex(bytes: &[u8]) -> String {
    let h = bytes
        .iter()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3));
    format!("{h:016x}")
}

const MAX_TRASH_SECS: u64 = 365 * 86_400;

fn parse_trash(s: &str) -> Result<TrashPolicy, MoiraError> {
    if s == "none" {
        return Ok(TrashPolicy::None);
    }
    let cut = s.char_indices().next_back().map_or(0, |(i, _)| i);
    let (digits, unit) = s.split_at(cut);
    let secs_per = match unit {
        "h" => 3600u64,
        "d" => 86_400,
        _ => 0,
    };
    match digits.parse::<u64>() {
        Ok(n) if secs_per > 0 && n > 0 => n
            .checked_mul(secs_per)
            .filter(|secs| *secs <= MAX_TRASH_SECS)
            .map(TrashPolicy::Keep)
            .ok_or_else(|| cfg_err(format!("trash duration {} exceeds 365 days", escape(s)))),
        _ => Err(cfg_err(format!(
            "trash = {} is neither \"none\" nor a duration such as \"72h\" or \"3d\"",
            escape(s)
        ))),
    }
}

pub fn load(dirs: &Dirs, registry: &mut Registry, now: i64) -> Result<Config, MoiraError> {
    load_with(&SystemFolders, dirs, registry, now)
}

pub fn load_with(
    folders: &dyn FolderSource,
    dirs: &Dirs,
    registry: &mut Registry,
    now: i64,
) -> Result<Config, MoiraError> {
    load_inner(folders, dirs, registry, now, false)
}

/// Operator action: loads the configuration and records the identities it
/// resolves to as the accepted ones, after `load` refused them as changed.
pub fn accept_locations(
    folders: &dyn FolderSource,
    dirs: &Dirs,
    registry: &mut Registry,
    now: i64,
) -> Result<Config, MoiraError> {
    load_inner(folders, dirs, registry, now, true)
}

/// An absent file yields the built-in table only while no configuration has
/// ever been accepted, as recorded in the state file or the database;
/// afterwards its absence is `MOIRA-E-CONFIG`, so deleting the file cannot
/// silently drop the operator's protections. Zones without a trash and links
/// are followed by identity: one that now resolves to another object than the
/// one last accepted (a retargeted link, a replaced folder, an edited
/// `HKCU\Environment\TEMP`) is refused until the operator accepts, whatever
/// else changed in the file.
fn load_inner(
    folders: &dyn FolderSource,
    dirs: &Dirs,
    registry: &mut Registry,
    now: i64,
    accept: bool,
) -> Result<Config, MoiraError> {
    let Evaluated {
        config,
        content_fp,
        state: st,
        in_state,
        in_db,
        current,
    } = evaluate(folders, dirs, registry)?;
    if !accept {
        for prior in [in_state.as_deref(), in_db.as_deref()].into_iter().flatten() {
            match locations_change(prior, &current) {
                None => {}
                Some(Change::Retargeted) => {
                    return Err(cfg_err(
                        "locations changed since last accepted; the operator must confirm (`moira config accept`)",
                    ))
                }
                Some(Change::AppearedAsLink) => {
                    return Err(cfg_err(
                        "location appeared as a link; the operator must accept (`moira config accept`)",
                    ))
                }
            }
        }
    }
    let merged = if accept {
        current
    } else {
        merge_entries(&[in_state.as_deref(), in_db.as_deref()], &current)
    };

    if let Some(fp) = &content_fp {
        registry.record_config_seen(fp, now)?;
    }
    registry.record_locations(&merged)?;
    let mut new_state = st.unwrap_or_default();
    new_state.db_created = true;
    if content_fp.is_some() {
        new_state.config_seen = content_fp;
    }
    new_state.locations = Some(merged);
    state::write(&dirs.config_dir, &new_state)?;
    Ok(config)
}

struct Evaluated {
    config: Config,
    content_fp: Option<String>,
    state: Option<state::State>,
    in_state: Option<String>,
    in_db: Option<String>,
    current: String,
}

/// Everything `load` decides from, without writing anything.
fn evaluate(folders: &dyn FolderSource, dirs: &Dirs, registry: &Registry) -> Result<Evaluated, MoiraError> {
    let file = dirs.config_file();
    let st = state::read(&dirs.config_dir)?;
    let seen_state = st.as_ref().and_then(|s| s.config_seen.clone());
    let seen_db = registry.config_seen()?;

    let (config, content_fp) = match std::fs::read(&file) {
        Ok(bytes) => {
            let fp = fnv1a_hex(&bytes);
            let text = String::from_utf8(bytes).map_err(|_| cfg_err("the configuration file is not valid UTF-8"))?;
            (build(&text, Source::File, folders)?, Some(fp))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if seen_state.is_some() || seen_db.is_some() {
                return Err(cfg_err(format!(
                    "the configuration file {} has disappeared after it was loaded; restore it (rm is refused until then)",
                    escape(&file.display().to_string())
                )));
            }
            (build(BUILTIN, Source::BuiltIn, folders)?, None)
        }
        Err(e) => {
            return Err(cfg_err(format!(
                "cannot read the configuration file {}: {e}",
                escape(&file.display().to_string())
            )))
        }
    };

    let current = entries_for(&config.locations, &config.absent);
    let in_state = st.as_ref().and_then(|s| s.locations.clone());
    let in_db = registry.locations_seen()?;
    Ok(Evaluated {
        config,
        content_fp,
        state: st,
        in_state,
        in_db,
        current,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerprintState {
    /// The identities recorded as accepted are the ones the location resolves to.
    Accepted,
    /// It now resolves to another object than the one accepted.
    Changed,
    /// Nothing is recorded for it: not followed, missing from disk, or not yet seen.
    Absent,
}

impl FingerprintState {
    pub fn as_str(self) -> &'static str {
        match self {
            FingerprintState::Accepted => "accepted",
            FingerprintState::Changed => "changed",
            FingerprintState::Absent => "absent",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CheckedLocation {
    pub configured: String,
    /// `None` when the path does not exist.
    pub resolved: Option<String>,
    pub mode: Option<Mode>,
    pub applies: Option<Applies>,
    pub trash: Option<TrashPolicy>,
    pub fingerprint: FingerprintState,
}

#[derive(Debug, Clone)]
pub struct CheckReport {
    pub source: Source,
    pub default: DefaultRule,
    pub temp_mismatch: bool,
    pub locations: Vec<CheckedLocation>,
}

impl CheckReport {
    pub fn any_changed(&self) -> bool {
        self.locations.iter().any(|l| l.fingerprint == FingerprintState::Changed)
    }
}

/// Validates the configuration and reports each location against what was last
/// accepted. Writes neither the database nor the state file.
pub fn check(folders: &dyn FolderSource, dirs: &Dirs, registry: &Registry) -> Result<CheckReport, MoiraError> {
    let ev = evaluate(folders, dirs, registry)?;
    let priors: Vec<&str> = [ev.in_state.as_deref(), ev.in_db.as_deref()].into_iter().flatten().collect();
    let state_of = |configured: &str, value: &str| {
        let key = fnv1a_hex(configured.as_bytes());
        let entry = format!("{key}={value}");
        if priors.iter().any(|p| locations_change(p, &entry).is_some()) {
            FingerprintState::Changed
        } else if priors.iter().any(|p| parse_entries(p).iter().any(|(k, _)| *k == key)) {
            FingerprintState::Accepted
        } else {
            FingerprintState::Absent
        }
    };
    let mut locations: Vec<CheckedLocation> = ev
        .config
        .locations
        .iter()
        .map(|l| {
            let tracked = l.mode != Mode::Protected || l.link.reparse_tag.is_some();
            let value = format!(
                "{}{}{}",
                hex(&l.link.identity.to_bytes()),
                hex(&l.target.identity.to_bytes()),
                if l.redirected { REDIRECTED } else { "" }
            );
            CheckedLocation {
                configured: l.configured.clone(),
                resolved: Some(l.target.final_path.as_str().to_string()),
                mode: Some(l.mode),
                applies: (l.mode == Mode::Protected).then_some(l.applies),
                trash: l.trash,
                fingerprint: if tracked { state_of(&l.configured, &value) } else { FingerprintState::Absent },
            }
        })
        .collect();
    locations.extend(ev.config.absent.iter().map(|text| CheckedLocation {
        configured: text.clone(),
        resolved: None,
        mode: None,
        applies: None,
        trash: None,
        fingerprint: FingerprintState::Absent,
    }));
    Ok(CheckReport {
        source: ev.config.source,
        default: ev.config.default,
        temp_mismatch: ev.config.temp_mismatch,
        locations,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const ABSENT: &str = "absent";
const REDIRECTED: &str = "!";

/// `<key>=<link and target identities>,...` for the locations that are followed:
/// every `touched` and `created` one, resolved or `absent`, and a `protected`
/// one only when its path is a link. A plain protected folder is resolved again
/// at every load, so a changed identity behind it removes no protection. The key
/// is a hash of the location text, so a location is followed across edits of
/// the file.
fn entries_for(locations: &[Location], absent: &[String]) -> String {
    let present = locations
        .iter()
        .filter(|l| l.mode != Mode::Protected || l.link.reparse_tag.is_some())
        .map(|l| {
            format!(
                "{}={}{}{}",
                fnv1a_hex(l.configured.as_bytes()),
                hex(&l.link.identity.to_bytes()),
                hex(&l.target.identity.to_bytes()),
                if l.redirected { REDIRECTED } else { "" }
            )
        });
    let gone = absent.iter().map(|text| format!("{}={ABSENT}", fnv1a_hex(text.as_bytes())));
    present.chain(gone).collect::<Vec<_>>().join(",")
}

fn parse_entries(entries: &str) -> Vec<(&str, &str)> {
    entries.split(',').filter_map(|e| e.split_once('=')).collect()
}

#[derive(Debug, PartialEq, Eq)]
enum Change {
    Retargeted,
    AppearedAsLink,
}

/// Both identities of an entry are 48 hex digits; a link has its own identity,
/// so the halves differ. An object reached through a redirection counts as a
/// link too, whatever its identities say.
fn is_link_entry(value: &str) -> bool {
    value.ends_with(REDIRECTED) || (value.len() == 96 && value[..48] != value[48..])
}

/// A key present in both. A new key, or a key that is absent now, is not a
/// change. An `absent` key that now resolves is a change only when the object
/// is a link: a folder may show up, a link may not.
fn locations_change(prior: &str, current: &str) -> Option<Change> {
    let before: std::collections::HashMap<&str, &str> = parse_entries(prior).into_iter().collect();
    for (k, v) in parse_entries(current) {
        let Some(old) = before.get(k) else { continue };
        if *old == v || v == ABSENT {
            continue;
        }
        if *old == ABSENT {
            if is_link_entry(v) {
                return Some(Change::AppearedAsLink);
            }
            continue;
        }
        return Some(Change::Retargeted);
    }
    None
}

/// Keys of earlier markers survive a load that does not see them: a location
/// that is absent for one call keeps its accepted identity. Only the operator's
/// acceptance drops or replaces keys.
fn merge_entries(priors: &[Option<&str>], current: &str) -> String {
    let mut merged: Vec<(String, String)> = Vec::new();
    for entries in priors.iter().flatten().copied().chain(std::iter::once(current)) {
        for (k, v) in parse_entries(entries) {
            match merged.iter_mut().find(|(mk, _)| mk == k) {
                Some(_) if v == ABSENT => {}
                Some(slot) => slot.1 = v.to_string(),
                None => merged.push((k.to_string(), v.to_string())),
            }
        }
    }
    merged.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")
}

fn build(body: &str, source: Source, folders: &dyn FolderSource) -> Result<Config, MoiraError> {
    let raw: RawConfig = toml::from_str(body).map_err(|e| cfg_err(format!("the configuration is malformed: {e}")))?;
    if raw.schema != 1 {
        return Err(cfg_err(format!("unknown configuration schema {}; this moira reads schema 1", raw.schema)));
    }
    let raw_default = raw.default.ok_or_else(|| cfg_err("the configuration has no [default] section"))?;
    if raw_default.mode == Mode::Protected {
        return Err(cfg_err("[default] mode cannot be \"protected\""));
    }
    let default = DefaultRule {
        mode: raw_default.mode,
        trash: parse_trash(&raw_default.trash)?,
    };

    let profile = folders.profile()?;
    let mut locations: Vec<Location> = Vec::new();
    let mut absent: Vec<String> = Vec::new();
    for rl in &raw.location {
        let (applies, trash) = check_shape(rl)?;
        let Some((link, target, redirected)) = resolve_pair(&rl.path, folders)? else {
            if rl.mode != Mode::Protected {
                absent.push(rl.path.clone());
            }
            continue;
        };
        let loc = Location {
            configured: rl.path.clone(),
            link,
            target,
            redirected,
            mode: rl.mode,
            applies,
            trash,
        };
        for other in &locations {
            if other.has_identity(&loc.link.identity) || other.has_identity(&loc.target.identity) {
                return Err(cfg_err(format!(
                    "locations {} and {} designate the same object",
                    escape(&other.configured),
                    escape(&loc.configured)
                )));
            }
        }
        locations.push(loc);
    }

    Ok(Config {
        locations,
        default,
        source,
        temp_mismatch: temp_mismatch(folders),
        absent,
        profile,
    })
}

fn check_shape(rl: &RawLocation) -> Result<(Applies, Option<TrashPolicy>), MoiraError> {
    let name = escape(&rl.path);
    match rl.mode {
        Mode::Protected => {
            if rl.trash.is_some() {
                return Err(cfg_err(format!("location {name} is protected and cannot have a trash setting")));
            }
            let applies = rl
                .applies
                .ok_or_else(|| cfg_err(format!("protected location {name} must say applies = \"self\" or \"tree\"")))?;
            Ok((applies, None))
        }
        Mode::Touched | Mode::Created => {
            if rl.applies.is_some() {
                return Err(cfg_err(format!("location {name} cannot have `applies`: only protected locations do")));
            }
            let trash = rl
                .trash
                .as_deref()
                .ok_or_else(|| cfg_err(format!("location {name} needs a trash setting (\"none\" or a duration)")))?;
            Ok((Applies::Tree, Some(parse_trash(trash)?)))
        }
    }
}

/// `None` when the path does not exist (the location is ignored); any other
/// failure to resolve it invalidates the configuration. The flag says the
/// object is reached through a redirection the location text does not show: a
/// link in a parent, a `subst` drive, a short name.
fn resolve_pair(
    text: &str,
    folders: &dyn FolderSource,
) -> Result<Option<(Resolved, Resolved, bool)>, MoiraError> {
    let expanded = expand_with(text, &mut |name| match name {
        "~" | "USERPROFILE" => folders.profile(),
        "APPDATA" => folders.app_data(),
        "LOCALAPPDATA" => folders.local_app_data(),
        _ => folders.user_temp(),
    })?;
    let wp: WinPath = path::normalize(&expanded, Path::new("")).map_err(|e| cfg_err(e.to_string()))?;
    match std::fs::symlink_metadata(wp.to_extended()) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(cfg_err(format!("cannot examine location {}: {e}", escape(text)))),
    }
    let wrap = |e: MoiraError| cfg_err(format!("cannot resolve location {}: {e}", escape(text)));
    let link = identity::open(&wp).map_err(wrap)?;
    let target = identity::open_following(&wp).map_err(wrap)?;
    let redirected = !same_components(wp.as_str(), link.final_path.as_str());
    Ok(Some((link, target, redirected)))
}

fn temp_mismatch(folders: &dyn FolderSource) -> bool {
    let resolve = |p: PathBuf| -> Option<Identity> {
        let wp = path::normalize(p.to_str()?, Path::new("")).ok()?;
        identity::open_following(&wp).ok().map(|r| r.identity)
    };
    match (folders.process_temp().and_then(resolve), folders.user_temp().ok().and_then(resolve)) {
        (Some(a), Some(b)) => a != b,
        _ => true,
    }
}

/// Protection is judged over every location; the deletion mode comes from the
/// nearest non-protected location at or above the target, else the default.
/// `chain` is `ancestry::chain` of the target: nearest ancestor first.
pub fn select(config: &Config, chain: &[Resolved], target: &Resolved) -> Selection {
    let protected = config
        .locations
        .iter()
        .any(|l| l.mode == Mode::Protected && l.has_identity(&target.identity));
    let tree = config.locations.iter().any(|l| {
        l.mode == Mode::Protected
            && l.applies == Applies::Tree
            && chain.iter().any(|a| l.has_identity(&a.identity))
    });
    let (mode, trash) = std::iter::once(target)
        .chain(chain)
        .find_map(|r| {
            config
                .locations
                .iter()
                .find(|l| l.mode != Mode::Protected && l.target.identity == r.identity)
        })
        .and_then(|l| l.trash.map(|t| (l.mode, t)))
        .unwrap_or((config.default.mode, config.default.trash));
    Selection {
        protected,
        tree,
        mode,
        trash,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trash_durations_parse_and_garbage_does_not() {
        assert_eq!(parse_trash("none").unwrap(), TrashPolicy::None);
        assert_eq!(parse_trash("72h").unwrap(), TrashPolicy::Keep(72 * 3600));
        assert_eq!(parse_trash("3d").unwrap(), TrashPolicy::Keep(3 * 86_400));
        for bad in ["", "0h", "h", "72", "72m", "-1h", "1.5h", "None", "99999999999999999999h", "18446744073709551615d", "366d", "8761h", "\u{e9}"] {
            assert!(parse_trash(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn trash_duration_is_capped_at_365_days_inclusive() {
        assert_eq!(parse_trash("365d").unwrap(), TrashPolicy::Keep(365 * 86_400));
        assert_eq!(parse_trash("8760h").unwrap(), TrashPolicy::Keep(365 * 86_400));
    }

    #[test]
    fn location_change_is_a_known_key_with_other_identities() {
        let prior = "k1=aa,k2=bb";
        assert_eq!(locations_change(prior, "k1=aa,k2=cc"), Some(Change::Retargeted));
        assert_eq!(locations_change(prior, "k2=cc"), Some(Change::Retargeted));
        assert_eq!(locations_change(prior, "k1=aa,k2=bb"), None);
        assert_eq!(locations_change(prior, "k1=aa"), None, "a missing location is not a change");
        assert_eq!(locations_change(prior, "k1=aa,k2=bb,k3=dd"), None, "a new location is not a change");
        assert_eq!(locations_change("", "k1=aa"), None);
        assert_eq!(locations_change(prior, "k1=absent"), None, "a location gone for a call is not a change");
    }

    #[test]
    fn absent_location_may_appear_as_a_folder_but_not_as_a_link() {
        let folder = format!("{0}{0}", "ab".repeat(24));
        let link = format!("{}{}", "ab".repeat(24), "cd".repeat(24));
        assert_eq!(locations_change("k=absent", &format!("k={folder}")), None);
        assert_eq!(locations_change("k=absent", &format!("k={link}")), Some(Change::AppearedAsLink));
        assert_eq!(locations_change("k=absent", "k=absent"), None);
        assert_eq!(locations_change(&format!("k={folder}"), &format!("k={link}")), Some(Change::Retargeted));
    }

    #[test]
    fn object_reached_through_a_redirection_counts_as_a_link() {
        let folder = format!("{0}{0}", "ab".repeat(24));
        assert!(!is_link_entry(&folder));
        assert!(is_link_entry(&format!("{folder}{REDIRECTED}")));
        assert_eq!(
            locations_change("k=absent", &format!("k={folder}{REDIRECTED}")),
            Some(Change::AppearedAsLink)
        );
        let same = format!("k={folder}{REDIRECTED}");
        assert_eq!(locations_change(&same, &same), None, "an accepted redirection stays accepted");
    }

    #[test]
    fn merge_never_lets_absent_replace_a_known_identity() {
        assert_eq!(merge_entries(&[Some("a=11")], "a=absent"), "a=11");
        assert_eq!(merge_entries(&[Some("a=absent")], "a=11"), "a=11");
        assert_eq!(merge_entries(&[None], "a=absent"), "a=absent");
    }

    #[test]
    fn merge_keeps_keys_the_current_load_did_not_see() {
        assert_eq!(merge_entries(&[Some("a=1,b=2")], "a=1,c=3"), "a=1,b=2,c=3");
        assert_eq!(merge_entries(&[Some("a=1"), Some("b=2")], ""), "a=1,b=2");
        assert_eq!(merge_entries(&[None, None], "a=1"), "a=1");
    }

    #[test]
    fn fingerprint_differs_with_content() {
        assert_ne!(fnv1a_hex(b"a"), fnv1a_hex(b"b"));
        assert_eq!(fnv1a_hex(b"a"), fnv1a_hex(b"a"));
    }

    #[test]
    fn built_in_table_is_the_documented_one() {
        let raw: RawConfig = toml::from_str(BUILTIN).unwrap();
        assert_eq!(raw.schema, 1);
        assert_eq!(raw.location.len(), 5);
        assert_eq!(raw.default.unwrap().trash, "72h");
    }
}
