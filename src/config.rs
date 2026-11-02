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

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Protected => "protected",
            Mode::Touched => "touched",
            Mode::Created => "created",
        }
    }

    pub fn parse(s: &str) -> Option<Mode> {
        [Mode::Protected, Mode::Touched, Mode::Created].into_iter().find(|m| m.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Applies {
    #[serde(rename = "self")]
    SelfOnly,
    #[serde(rename = "tree")]
    Tree,
}

impl Applies {
    pub fn as_str(self) -> &'static str {
        match self {
            Applies::SelfOnly => "self",
            Applies::Tree => "tree",
        }
    }

    pub fn parse(s: &str) -> Option<Applies> {
        [Applies::SelfOnly, Applies::Tree].into_iter().find(|a| a.as_str() == s)
    }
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
    rights: Option<RawRights>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRights {
    duration: Option<String>,
    renew_grant: Option<bool>,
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

/// How long a right lives, and whether an observed write extends the rights
/// the operator handed out with `grant`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RightsPolicy {
    pub duration_secs: i64,
    pub renew_grant: bool,
}

pub const DEFAULT_RIGHT_DURATION: &str = "24h";
const MIN_RIGHT_SECS: u64 = 3_600;
const MAX_RIGHT_SECS: u64 = 30 * 86_400;

impl Default for RightsPolicy {
    fn default() -> RightsPolicy {
        RightsPolicy {
            duration_secs: 86_400,
            renew_grant: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub locations: Vec<Location>,
    pub default: DefaultRule,
    pub rights: RightsPolicy,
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
    let ascii_digits = digits.bytes().all(|b| b.is_ascii_digit());
    match digits.parse::<u64>() {
        Ok(n) if ascii_digits && secs_per > 0 && n > 0 => n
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

fn parse_right_duration(s: &str) -> Result<i64, MoiraError> {
    match parse_trash(s) {
        Ok(TrashPolicy::Keep(n)) if (MIN_RIGHT_SECS..=MAX_RIGHT_SECS).contains(&n) => Ok(n as i64),
        _ => Err(cfg_err(format!(
            "rights duration {} is not a duration between 1h and 30d such as \"72h\" or \"3d\"",
            escape(s)
        ))),
    }
}

fn rights_policy(raw: Option<RawRights>) -> Result<RightsPolicy, MoiraError> {
    let Some(r) = raw else { return Ok(RightsPolicy::default()) };
    Ok(RightsPolicy {
        duration_secs: parse_right_duration(r.duration.as_deref().unwrap_or(DEFAULT_RIGHT_DURATION))?,
        renew_grant: r.renew_grant.unwrap_or(false),
    })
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
        refuse_changed(in_state.as_deref(), in_db.as_deref(), &current)?;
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

/// The same checks as [`load_with`], with nothing recorded: for a caller that
/// must not write the database unless it has something to publish.
pub fn load_read_only(folders: &dyn FolderSource, dirs: &Dirs, registry: &Registry) -> Result<Config, MoiraError> {
    let ev = evaluate(folders, dirs, registry)?;
    refuse_changed(ev.in_state.as_deref(), ev.in_db.as_deref(), &ev.current)?;
    Ok(ev.config)
}

fn refuse_changed(in_state: Option<&str>, in_db: Option<&str>, current: &str) -> Result<(), MoiraError> {
    for prior in [in_state, in_db].into_iter().flatten() {
        match locations_change(prior, current) {
            None => {}
            Some(Change::Retargeted) => return Err(changed_error()),
            Some(Change::AppearedAsLink) => {
                return Err(cfg_err("location appeared as a link; the operator must accept (`moira config accept`)"))
            }
        }
    }
    Ok(())
}

fn disappeared(file: &Path) -> MoiraError {
    cfg_err(format!(
        "the configuration file {} has disappeared after it was loaded; restore it (rm is refused until then)",
        escape(&file.display().to_string())
    ))
}

/// `Some` when the file is absent although a configuration was accepted
/// before: the built-in table must then not stand in for it.
pub fn disappearance(dirs: &Dirs, registry: &Registry) -> Result<Option<MoiraError>, MoiraError> {
    let seen_state = state::read(&dirs.config_dir)?.is_some_and(|s| s.config_seen.is_some());
    Ok((seen_state || registry.config_seen()?.is_some()).then(|| disappeared(&dirs.config_file())))
}

pub fn changed_error() -> MoiraError {
    cfg_err("locations changed since last accepted; the operator must confirm (`moira config accept`)")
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
                return Err(disappeared(&file));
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
    pub rights: RightsPolicy,
    pub temp_mismatch: bool,
    pub locations: Vec<CheckedLocation>,
}

impl CheckReport {
    pub fn any_changed(&self) -> bool {
        self.locations.iter().any(|l| l.fingerprint == FingerprintState::Changed)
    }
}

pub fn mode_name(m: Mode) -> &'static str {
    m.as_str()
}

pub fn trash_name(t: Option<TrashPolicy>) -> String {
    match t {
        None => "-".into(),
        Some(TrashPolicy::None) => "none".into(),
        Some(TrashPolicy::Keep(s)) if s % 86_400 == 0 => format!("{}d", s / 86_400),
        Some(TrashPolicy::Keep(s)) => format!("{}h", s / 3_600),
    }
}

/// What `moira config check` prints on stdout, and what the configuration
/// page shows.
pub fn check_text(report: &CheckReport) -> String {
    let source = match report.source {
        Source::BuiltIn => "built-in",
        Source::File => "file",
    };
    let mut out = format!(
        "source: {source}\ndefault: mode={} trash={}\nrights: duration={} renew_grant={}\ntemp: {}\n",
        mode_name(report.default.mode),
        trash_name(Some(report.default.trash)),
        trash_name(Some(TrashPolicy::Keep(report.rights.duration_secs as u64))),
        report.rights.renew_grant,
        if report.temp_mismatch { "mismatch" } else { "ok" }
    );
    for l in &report.locations {
        out.push_str(&format!(
            "{}\tresolved={}\tmode={}\tapplies={}\ttrash={}\tfingerprint={}\n",
            escape(&l.configured),
            l.resolved.as_deref().map_or("-".to_string(), escape),
            l.mode.map_or("-", mode_name),
            l.applies.map_or("-", Applies::as_str),
            trash_name(l.trash),
            l.fingerprint.as_str()
        ));
    }
    out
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
        rights: ev.config.rights,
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

/// TOML and schema shape: no resolution, no check of the values.
fn parse_raw(body: &str) -> Result<(Vec<RawLocation>, RawDefault, Option<RawRights>), MoiraError> {
    let raw: RawConfig = toml::from_str(body).map_err(|e| cfg_err(format!("the configuration is malformed: {e}")))?;
    if raw.schema != 1 {
        return Err(cfg_err(format!("unknown configuration schema {}; this moira reads schema 1", raw.schema)));
    }
    let default = raw.default.ok_or_else(|| cfg_err("the configuration has no [default] section"))?;
    Ok((raw.location, default, raw.rights))
}

/// The configuration as the file spells it, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub locations: Vec<DocLocation>,
    pub default: DocDefault,
    /// `None` when the file has no `[rights]` table.
    pub rights: Option<DocRights>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocRights {
    pub duration: String,
    pub renew_grant: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocLocation {
    pub path: String,
    pub mode: Mode,
    pub applies: Option<Applies>,
    pub trash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocDefault {
    pub mode: Mode,
    pub trash: String,
}

pub fn parse_document(text: &str) -> Result<Document, MoiraError> {
    let (locations, default, rights) = parse_raw(text)?;
    Ok(Document {
        rights: rights.map(|r| DocRights {
            duration: r.duration.unwrap_or_else(|| DEFAULT_RIGHT_DURATION.to_string()),
            renew_grant: r.renew_grant.unwrap_or(false),
        }),
        locations: locations
            .into_iter()
            .map(|l| DocLocation {
                path: l.path,
                mode: l.mode,
                applies: l.applies,
                trash: l.trash,
            })
            .collect(),
        default: DocDefault {
            mode: default.mode,
            trash: default.trash,
        },
    })
}

pub fn builtin_document() -> Document {
    parse_document(BUILTIN).expect("the built-in table is a valid document")
}

fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if c < ' ' || c == '\u{7f}' => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The canonical text of a document: comments and layout of a file are not
/// kept. LF line endings, no byte order mark.
pub fn emit(doc: &Document) -> String {
    let mut out = String::from(
        "# Written by `moira config ui`; comments in this file are not kept.\nschema = 1\n",
    );
    for l in &doc.locations {
        out.push_str(&format!("\n[[location]]\npath = {}\nmode = \"{}\"\n", toml_string(&l.path), l.mode.as_str()));
        if let Some(a) = l.applies {
            out.push_str(&format!("applies = \"{}\"\n", a.as_str()));
        }
        if let Some(t) = &l.trash {
            out.push_str(&format!("trash = {}\n", toml_string(t)));
        }
    }
    out.push_str(&format!(
        "\n[default]\nmode = \"{}\"\ntrash = {}\n",
        doc.default.mode.as_str(),
        toml_string(&doc.default.trash)
    ));
    if let Some(r) = &doc.rights {
        out.push_str(&format!("\n[rights]\nduration = {}\nrenew_grant = {}\n", toml_string(&r.duration), r.renew_grant));
    }
    out
}

/// Whether `text` would load: exactly what every moira load decides with.
pub fn validate(text: &str, folders: &dyn FolderSource) -> Result<(), MoiraError> {
    build(text, Source::File, folders).map(|_| ())
}

pub fn content_fingerprint(bytes: &[u8]) -> String {
    fnv1a_hex(bytes)
}

fn build(body: &str, source: Source, folders: &dyn FolderSource) -> Result<Config, MoiraError> {
    let (raw_locations, raw_default, raw_rights) = parse_raw(body)?;
    if raw_default.mode == Mode::Protected {
        return Err(cfg_err("[default] mode cannot be \"protected\""));
    }
    let rights = rights_policy(raw_rights)?;
    let default = DefaultRule {
        mode: raw_default.mode,
        trash: parse_trash(&raw_default.trash)?,
    };

    let profile = folders.profile()?;
    let mut locations: Vec<Location> = Vec::new();
    let mut absent: Vec<String> = Vec::new();
    for rl in &raw_locations {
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
        rights,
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

#[derive(Debug, PartialEq, Eq)]
pub enum Saved {
    Written,
    Unchanged,
}

#[derive(Debug)]
pub enum SaveRefusal {
    /// The document or the file on disk cannot be saved over; nothing was written.
    Invalid(MoiraError),
    /// The file on disk is not the one the edit started from.
    Conflict(MoiraError),
    /// The file could not be replaced; the old one is intact.
    Unavailable(MoiraError),
}

const ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

pub fn is_reparse(p: &Path) -> Result<bool, std::io::Error> {
    use std::os::windows::fs::MetadataExt;
    Ok(std::fs::symlink_metadata(p)?.file_attributes() & ATTRIBUTE_REPARSE_POINT != 0)
}

/// The whole save, under the caller's lock: the document goes through the
/// emitter, its own parser and `build` before any byte is written. `base` is
/// the fingerprint of the file the edit started from, empty for no file.
pub fn save_document(
    folders: &dyn FolderSource,
    dirs: &Dirs,
    registry: &Registry,
    doc: &Document,
    base: &str,
) -> Result<(Saved, String), SaveRefusal> {
    save_document_with(folders, dirs, registry, doc, base, &|dir, name, text| crate::atomic::write_file(dir, name, text))
}

pub fn save_document_with(
    folders: &dyn FolderSource,
    dirs: &Dirs,
    registry: &Registry,
    doc: &Document,
    base: &str,
    write: &dyn Fn(&Path, &str, &str) -> Result<(), crate::atomic::WriteFailure>,
) -> Result<(Saved, String), SaveRefusal> {
    let text = emit(doc);
    if parse_document(&text).as_ref().ok() != Some(doc) {
        return Err(SaveRefusal::Invalid(cfg_err("the document does not survive being written; nothing was saved")));
    }
    validate(&text, folders).map_err(SaveRefusal::Invalid)?;

    let file = dirs.config_file();
    for p in [dirs.config_dir.as_path(), file.as_path()] {
        match is_reparse(p) {
            Ok(true) => {
                return Err(SaveRefusal::Invalid(MoiraError::new(
                    Code::Reparse,
                    format!("{} is a link; nothing is followed or replaced", escape(&p.display().to_string())),
                )))
            }
            Ok(false) => {}
            Err(e) if e.kind() == ErrorKind::NotFound && p == file => {}
            Err(e) => {
                return Err(SaveRefusal::Invalid(cfg_err(format!(
                    "cannot examine {}: {e}",
                    escape(&p.display().to_string())
                ))))
            }
        }
    }
    let on_disk = match std::fs::read(&file) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => {
            return Err(SaveRefusal::Invalid(cfg_err(format!(
                "cannot read the configuration file {}: {e}",
                escape(&file.display().to_string())
            ))))
        }
    };
    let disk_fp = on_disk.as_deref().map(fnv1a_hex).unwrap_or_default();
    if disk_fp != base {
        return Err(SaveRefusal::Conflict(cfg_err(
            "the configuration file changed since the page read it; reload before saving",
        )));
    }
    match &on_disk {
        Some(bytes) => {
            let parses = std::str::from_utf8(bytes).ok().and_then(|t| parse_document(t).ok()).is_some();
            if !parses {
                return Err(SaveRefusal::Invalid(cfg_err(
                    "the configuration file on disk cannot be read as a configuration; fix it by hand",
                )));
            }
        }
        None => {
            if let Some(e) = disappearance(dirs, registry).map_err(SaveRefusal::Invalid)? {
                return Err(SaveRefusal::Invalid(e));
            }
        }
    }
    let new_fp = fnv1a_hex(text.as_bytes());
    if on_disk.as_deref() == Some(text.as_bytes()) {
        return Ok((Saved::Unchanged, new_fp));
    }
    write(&dirs.config_dir, crate::paths::CONFIG_FILE, &text).map_err(|f| {
        SaveRefusal::Unavailable(MoiraError::new(
            Code::Io,
            format!(
                "cannot {} the configuration file in {}: {}",
                f.action,
                escape(&dirs.config_dir.display().to_string()),
                f.error
            ),
        ))
    })?;
    Ok((Saved::Written, new_fp))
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
        assert!(raw.rights.is_none());
    }

    fn policy(rights: &str) -> Result<RightsPolicy, MoiraError> {
        let body = format!("schema = 1\n[default]\nmode = \"created\"\ntrash = \"72h\"\n{rights}");
        let (_, _, raw) = parse_raw(&body)?;
        rights_policy(raw)
    }

    fn with_duration(d: &str) -> Result<RightsPolicy, MoiraError> {
        policy(&format!("[rights]\nduration = \"{d}\"\n"))
    }

    #[test]
    fn without_a_rights_table_the_policy_is_a_day_and_grants_are_not_renewed() {
        let defaults = RightsPolicy { duration_secs: 86_400, renew_grant: false };
        assert_eq!(policy("").unwrap(), defaults);
        assert_eq!(policy("[rights]\n").unwrap(), defaults);
        assert_eq!(RightsPolicy::default(), defaults);
        assert_eq!(builtin_document().rights, None);
    }

    #[test]
    fn a_sign_before_the_digits_is_refused_and_leading_zeros_are_read_as_the_number() {
        for bad in ["+24h", "+1d", "+0h"] {
            assert!(parse_trash(bad).is_err(), "{bad}");
            assert!(with_duration(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_trash("0024h").unwrap(), TrashPolicy::Keep(24 * 3_600));
        assert_eq!(with_duration("0024h").unwrap().duration_secs, 24 * 3_600);
        assert_eq!(parse_trash("none").unwrap(), TrashPolicy::None);
    }

    #[test]
    fn right_durations_between_an_hour_and_thirty_days_are_accepted() {
        for (text, secs) in [("72h", 72 * 3_600), ("3d", 3 * 86_400), ("1h", 3_600), ("30d", 30 * 86_400), ("720h", 30 * 86_400)] {
            assert_eq!(with_duration(text).unwrap().duration_secs, secs, "{text}");
        }
    }

    #[test]
    fn right_durations_outside_the_bounds_or_unparsable_invalidate_the_configuration() {
        for text in ["59m", "31d", "721h", "0h", "-1h", "abc", "none", "", "1", "h", "+0h"] {
            let e = with_duration(text).unwrap_err();
            assert_eq!(e.code(), Code::Config, "{text}");
        }
    }

    #[test]
    fn renew_grant_is_a_boolean_and_nothing_else_is_a_rights_key() {
        assert!(policy("[rights]\nrenew_grant = true\n").unwrap().renew_grant);
        assert!(!policy("[rights]\nrenew_grant = false\n").unwrap().renew_grant);
        for bad in ["renew_grant = \"yes\"", "renew_grant = 1", "extra = 1", "duration = 72"] {
            assert!(policy(&format!("[rights]\n{bad}\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_rights_table_survives_the_canonical_rewrite() {
        let text = "schema = 1\n[default]\nmode = \"created\"\ntrash = \"72h\"\n[rights]\nduration = \"3d\"\nrenew_grant = true\n";
        let doc = parse_document(text).unwrap();
        assert_eq!(doc.rights, Some(DocRights { duration: "3d".into(), renew_grant: true }));
        assert_eq!(parse_document(&emit(&doc)).unwrap(), doc);
        assert!(!emit(&builtin_document()).contains("[rights]"));
    }
}
