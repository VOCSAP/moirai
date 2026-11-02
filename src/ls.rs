//! `moira ls`: rights and revocations, read only.

use crate::cli::{open_for_reading, Context, Failure};
use crate::error::{escape, MoiraError};
use crate::registry::{Revocation, Right};
use crate::render::{iso_utc, json_str, mask_session_scope};
use crate::scope;

const SUBJECT: &str = "ls";

pub fn run(ctx: &Context, all: bool, json: bool) -> Result<String, Failure> {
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

    if json {
        let right_items: Vec<String> = rights
            .iter()
            .map(|r| {
                format!(
                    "{{\"path\":{},\"scope\":{},\"origin\":{},\"state\":{},\"created_at\":{},\"last_seen_at\":{},\"expires_at\":{}}}",
                    json_str(&r.path),
                    json_str(&show(&r.scope)),
                    json_str(origin_name(r)),
                    json_str(if eligible(r) { "eligible" } else { "expired" }),
                    r.created_at,
                    r.last_seen_at,
                    r.expires_at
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
    for r in &rights {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            if eligible(r) { "eligible" } else { "expired" },
            iso_utc(r.expires_at),
            origin_name(r),
            escape(&show(&r.scope)),
            escape(&r.path)
        ));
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

fn origin_name(r: &Right) -> &'static str {
    match r.origin {
        crate::registry::Origin::Mktemp => "mktemp",
        crate::registry::Origin::Grant => "grant",
    }
}
