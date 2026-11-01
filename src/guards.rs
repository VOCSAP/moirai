//! Checks shared by the commands that create rights.

use crate::identity::Identity;
use crate::registry::Revocation;

/// `inner` is `outer` or lies below it. Components compare with full Unicode
/// lower-casing: it can only add refusals next to the volume's own case rules.
pub fn path_within(outer: &str, inner: &str) -> bool {
    let outer: Vec<String> = outer.split('\\').map(str::to_lowercase).collect();
    let inner: Vec<String> = inner.split('\\').map(str::to_lowercase).collect();
    inner.len() >= outer.len() && inner[..outer.len()] == outer[..]
}

/// A revocation, of any scope, on one of `identities` (the object and its
/// ancestors) or on a path at or above `path`. `skip` exempts the revocations
/// the caller is about to lift.
pub fn covering_revocation<'a>(
    revocations: &'a [Revocation],
    identities: &[Identity],
    path: &str,
    skip: &dyn Fn(&Revocation) -> bool,
) -> Option<&'a Revocation> {
    revocations
        .iter()
        .filter(|v| !skip(v))
        .find(|v| identities.contains(&v.identity) || path_within(&v.path, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rev(identity: u8, path: &str) -> Revocation {
        Revocation {
            identity: Identity::new(1, [identity; 16]),
            path: path.to_string(),
            scope: "s".into(),
            reason: "r".into(),
            created_at: 0,
        }
    }

    #[test]
    fn a_path_is_within_itself_and_below_ignoring_case() {
        assert!(path_within(r"C:\a\b", r"C:\A\B"));
        assert!(path_within(r"C:\a\b", r"C:\a\b\c\d"));
    }

    #[test]
    fn a_sibling_with_a_shared_prefix_is_not_within() {
        assert!(!path_within(r"C:\a\b", r"C:\a\bc"));
        assert!(!path_within(r"C:\a\b", r"C:\a"));
        assert!(!path_within(r"C:\a\b", r"D:\a\b"));
    }

    #[test]
    fn a_revocation_matches_by_identity_or_by_path() {
        let revs = [rev(7, r"C:\gone\dir")];
        let none = |_: &Revocation| false;
        assert!(covering_revocation(&revs, &[Identity::new(1, [7; 16])], r"C:\elsewhere", &none).is_some());
        assert!(covering_revocation(&revs, &[Identity::new(1, [8; 16])], r"C:\gone\dir\x", &none).is_some());
        assert!(covering_revocation(&revs, &[Identity::new(1, [8; 16])], r"C:\gone\other", &none).is_none());
    }

    #[test]
    fn a_skipped_revocation_does_not_match() {
        let revs = [rev(7, r"C:\gone\dir")];
        assert!(covering_revocation(&revs, &[Identity::new(1, [7; 16])], r"C:\gone\dir", &|_| true).is_none());
    }
}
