//! `moira grant`: the operator hands a folder to a scope.

use crate::ancestry;
use crate::cli::{started, Context, Failure};
use crate::confirm::Action;
use crate::error::{escape, Code, MoiraError};
use crate::guards;
use crate::identity::{self, Identity, Kind};
use crate::input_chain;
use crate::path;
use crate::protect::{ProtectSet, Refusal};
use crate::registry::{Journal, Origin, Revocation, Right};
use crate::render;
use crate::scope::{self, Scope};

pub fn run(ctx: &Context, dir: &str, session: Option<&str>, repo: Option<&str>) -> Result<String, Failure> {
    let refuse = |e: MoiraError| Failure::refused(dir, &e);

    let wp = path::normalize(dir, &ctx.cwd).map_err(MoiraError::from).map_err(refuse)?;
    input_chain::check(&wp).map_err(refuse)?;
    let target = identity::open(&wp).map_err(refuse)?;
    if target.reparse_tag.is_some() {
        return Err(refuse(MoiraError::new(
            Code::Reparse,
            format!("{} is a reparse point; grant its real folder", escape(wp.as_str())),
        )));
    }
    if target.kind != Kind::Directory {
        return Err(refuse(MoiraError::new(
            Code::Path,
            format!("{} is not a folder; grant accepts folders only", escape(wp.as_str())),
        )));
    }

    let repo_scope = match repo {
        Some(r) => {
            let rp = path::normalize(r, &ctx.cwd).map_err(MoiraError::from).map_err(refuse)?;
            let root = identity::open(&rp).map_err(refuse)?;
            if root.kind != Kind::Directory {
                return Err(refuse(MoiraError::new(
                    Code::Path,
                    format!("{} is not a folder; --repo takes a folder", escape(rp.as_str())),
                )));
            }
            let at = std::path::Path::new(rp.as_str());
            Some(scope::for_repo(at, &ctx.env, &scope::GitProgram::system).map_err(refuse)?)
        }
        None => None,
    };

    let (mut st, dirs) = started(ctx, dir)?;
    let mut scope = match (session, repo_scope) {
        (Some(id), _) => Scope::for_session(id),
        (None, Some(found)) => Ok(found),
        (None, None) => scope::resolve(&st.registry, &ctx.cwd, &ctx.env),
    }
    .map_err(refuse)?;
    // Recorded before the protections are built, so a first call in a
    // repository already protects its root and its git directory.
    scope::commit(&mut st.registry, &mut scope, ctx.now).map_err(refuse)?;
    st.registry.advance_clock(ctx.now).map_err(refuse)?;

    let chain = ancestry::chain(&target.final_path).map_err(refuse)?;
    let protect = ProtectSet::build(&st.config, &st.registry, &dirs).map_err(refuse)?;
    if ProtectSet::is_git_name(target.final_path.file_name().unwrap_or("")) {
        return Err(refuse(MoiraError::new(
            Code::Protected,
            "a .git folder holds history and is never granted".to_string(),
        )));
    }
    if ProtectSet::has_trash_name(&target.final_path) {
        return Err(refuse(MoiraError::new(
            Code::Protected,
            "a trash folder, and everything in it, is never granted".to_string(),
        )));
    }
    if let Some(r) = protect.check_target(&target, &chain) {
        return Err(refuse(MoiraError::new(Code::Protected, protected_sentence(&r))));
    }

    let ids: Vec<Identity> = std::iter::once(&target).chain(&chain).map(|r| r.identity).collect();
    let target_path = target.final_path.as_str();
    let lifted_by_this = |v: &Revocation| {
        v.scope == scope.key && (v.identity == target.identity || v.path.eq_ignore_ascii_case(target_path))
    };
    let revocations = st.registry.revocations().map_err(refuse)?;
    if let Some(v) = guards::covering_revocation(&revocations, &ids, target_path, &lifted_by_this) {
        return Err(refuse(MoiraError::new(Code::Revoked, revoked_sentence(v, &scope.key, target_path))));
    }

    // Everything that can refuse has been decided: the operator is shown the
    // folder and the scope as they resolved, not as they were typed.
    let lifting = revocations.iter().filter(|v| lifted_by_this(v)).count();
    let secs = st.config.rights.duration_secs;
    let span = if secs % 86_400 == 0 && secs >= 2 * 86_400 {
        format!("{} days", secs / 86_400)
    } else if secs == 3_600 {
        "1 hour".to_string()
    } else {
        format!("{} hours", secs / 3_600)
    };
    let observed = if st.config.rights.renew_grant {
        format!("until {span} after the last write moira observes in it, or {span} from now if none")
    } else {
        format!("until {span} from now, and a write moira observes in it does not extend that")
    };
    let effect = if lifting == 0 {
        format!("lets that scope delete this folder and everything in it with moira {observed}")
    } else {
        format!(
            "lets that scope delete this folder and everything in it with moira {observed}, and lifts {lifting} revocation(s) on it"
        )
    };
    let shown = Action {
        command: "grant".into(),
        target: Some(target_path.to_string()),
        scope: Some(scope.key.clone()),
        effect,
    };
    ctx.confirmer.confirm(&shown).map_err(refuse)?;

    let right = Right {
        identity: target.identity,
        path: target_path.to_string(),
        scope: scope.key.clone(),
        origin: Origin::Grant,
        created_at: ctx.now,
        last_seen_at: ctx.now,
        expires_at: ctx.now + secs,
        moved_in_floor: None,
    };
    let journal = Journal { session: None, origin: Origin::Grant, file: target_path, now: ctx.now };
    let lifted = st.registry.put_right_lifting(&right, &journal).map_err(refuse)?;

    let mut out = format!(
        "granted {} to {} until {}\n",
        escape(target_path),
        escape(&scope.key),
        render::iso_utc(right.expires_at)
    );
    for v in lifted {
        out.push_str(&format!("lifted the revocation of {}\n", escape(&v.path)));
    }
    Ok(out)
}

fn protected_sentence(r: &Refusal) -> String {
    match r {
        Refusal::Protected(kind) => format!("this folder is protected ({kind:?}) and is never granted"),
        Refusal::AncestorOfProtected => "this folder contains a protected object and is never granted".into(),
        Refusal::UnderTree => "this folder is inside a protected tree and is never granted".into(),
    }
}

/// Names the revoked ancestor, and how to lift it when this scope can.
fn revoked_sentence(v: &Revocation, scope: &str, target: &str) -> String {
    let at = escape(&v.path);
    if v.scope == scope && !v.path.eq_ignore_ascii_case(target) {
        format!("{} lies under {at}, which is revoked; grant {at} first to lift the revocation", escape(target))
    } else {
        format!(
            "{} is covered by the revocation of {at} in scope {}; only a grant made in that scope lifts it",
            escape(target),
            escape(&v.scope)
        )
    }
}
