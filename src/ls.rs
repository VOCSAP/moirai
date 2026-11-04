//! `moira ls`: rights and revocations, read only.

use crate::cli::{open_for_reading, Context, Failure};
use crate::error::{escape, MoiraError};
use crate::registry::{Revocation, Right};
use crate::identity::Identity;
use crate::path::WinPath;
use crate::render::{bound_text, iso_utc, json_str, mask_session_scope, size_json, size_text};
use crate::scope;
use crate::size::{measure_all, total, Budget, SizeResult};

const SUBJECT: &str = "ls";

pub fn run(ctx: &Context, all: bool, json: bool, size: bool) -> Result<String, Failure> {
    let refuse = |e: MoiraError| Failure::refused(SUBJECT, &e);
    let dirs = ctx.dirs().map_err(refuse)?;
    let registry = open_for_reading(&dirs).map_err(refuse)?;

    let scope = if all {
        None
    } else {
        Some(scope::resolve(&registry, &ctx.cwd, &ctx.env).map_err(refuse)?)
    };
    let in_scope = |s: &str| scope.as_ref().is_none_or(|sc| sc.key == s);
    // The session id is chosen by the caller, so another session's id is not
    // shown in full: whoever read it could claim that session's rights.
    let own = ctx.env.get("CLAUDE_CODE_SESSION_ID").and_then(scope::parse_uuid);
    let show = |s: &str| mask_session_scope(s, own.as_deref());
    let rights: Vec<Right> = registry.rights().map_err(refuse)?.into_iter().filter(|r| in_scope(&r.scope)).collect();
    let revocations: Vec<Revocation> =
        registry.revocations().map_err(refuse)?.into_iter().filter(|v| in_scope(&v.scope)).collect();
    let clock = registry.check_clock(ctx.now).err();
    let eligible = |r: &Right| ctx.now < r.expires_at;
    let sizes: Option<Vec<SizeResult>> = size.then(|| {
        let targets: Vec<(WinPath, Identity)> =
            rights.iter().map(|r| (WinPath::from_trusted(r.path.clone()), r.identity)).collect();
        measure_all(&targets, &budget(ctx))
    });

    if json {
        let right_items: Vec<String> = rights
            .iter()
            .enumerate()
            .map(|(i, r)| {
                format!(
                    "{{\"path\":{},\"scope\":{},\"origin\":{},\"state\":{},\"created_at\":{},\"last_seen_at\":{},\"expires_at\":{}{}}}",
                    json_str(&r.path),
                    json_str(&show(&r.scope)),
                    json_str(origin_name(r)),
                    json_str(if eligible(r) { "eligible" } else { "expired" }),
                    r.created_at,
                    r.last_seen_at,
                    r.expires_at,
                    sizes.as_ref().map_or(String::new(), |s| size_json(&s[i]))
                )
            })
            .collect();
        let revocation_items: Vec<String> = revocations
            .iter()
            .map(|v| {
                format!(
                    "{{\"path\":{},\"scope\":{},\"reason\":{},\"created_at\":{}}}",
                    json_str(&v.path),
                    json_str(&show(&v.scope)),
                    json_str(&v.reason),
                    v.created_at
                )
            })
            .collect();
        return Ok(format!(
            "{{{}\"scope\":{},\"now\":{},\"clock_ok\":{},\"rights\":[{}],\"revocations\":[{}]}}\n",
            crate::hooks::json_banner(),
            scope.as_ref().map_or("null".to_string(), |s| json_str(&s.key)),
            ctx.now,
            clock.is_none(),
            right_items.join(","),
            revocation_items.join(",")
        ));
    }

    let mut out = crate::hooks::banner().to_string();
    if let Some(sc) = &scope {
        out.push_str(&format!("scope: {}\n", escape(&sc.key)));
        if sc.is_session() && sc.from_record {
            out.push_str(
                "note: this scope belongs to the session; its first moira call found no repository, \
                 and the session keeps this scope\n",
            );
        }
    }
    if let Some(e) = &clock {
        out.push_str(&format!("note: {e}\n"));
    }
    for (i, r) in rights.iter().enumerate() {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}{}\n",
            if eligible(r) { "eligible" } else { "expired" },
            iso_utc(r.expires_at),
            origin_name(r),
            escape(&show(&r.scope)),
            sizes.as_ref().map_or(String::new(), |s| format!("{}\t", size_text(&s[i]))),
            escape(&r.path)
        ));
    }
    if let Some(s) = sizes.as_ref().filter(|s| s.len() > 1) {
        let ids: Vec<Identity> = rights.iter().map(|r| r.identity).collect();
        let (bytes, complete) = total(&ids, s);
        out.push_str(&format!("total\t{}\n", bound_text(bytes, complete)));
    }
    for v in &revocations {
        out.push_str(&format!(
            "revoked\t{}\t{}\t{}\t{}\n",
            iso_utc(v.created_at),
            escape(&v.reason),
            escape(&show(&v.scope)),
            escape(&v.path)
        ));
    }
    Ok(out)
}

fn budget(ctx: &Context) -> Budget {
    let mut b = Budget::default();
    let fault = ctx.fault.as_deref();
    if let Some(n) = crate::fault_arg!(fault, "size_cap:").and_then(|n| n.parse().ok()) {
        b.cap = n;
    }
    b.folder_spent_after_entries = crate::fault_arg!(fault, "size_folder_spent_after:").and_then(|n| n.parse().ok());
    b.total_spent_after_folders = crate::fault_arg!(fault, "size_total_spent_after:").and_then(|n| n.parse().ok());
    b
}

fn origin_name(r: &Right) -> &'static str {
    r.origin.as_str()
}
