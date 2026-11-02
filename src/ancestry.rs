use std::cell::RefCell;
use std::collections::HashMap;

use crate::error::MoiraError;
use crate::identity::{self, Resolved};
use crate::path::WinPath;

/// Proper ancestors of a final path (see `Resolved::final_path`), nearest
/// first, ending with the drive root. Empty for a drive root. Reparse points
/// among them are reported through `Resolved::reparse_tag`, not refused here.
pub fn chain(final_path: &WinPath) -> Result<Vec<Resolved>, MoiraError> {
    chain_with(final_path, &identity::open)
}

fn chain_with(
    final_path: &WinPath,
    open: &dyn Fn(&WinPath) -> Result<Resolved, MoiraError>,
) -> Result<Vec<Resolved>, MoiraError> {
    let mut out = Vec::new();
    let mut cur = final_path.parent();
    while let Some(p) = cur {
        out.push(open(&p)?);
        cur = p.parent();
    }
    Ok(out)
}

/// Ancestor chains that share the folders they open. It lives for one
/// `ProtectSet::build` and is dropped with it: what authorizes or rechecks a
/// target never reads it and always opens by path.
#[derive(Default)]
pub struct ChainCache {
    opened: RefCell<HashMap<WinPath, Resolved>>,
}

impl ChainCache {
    pub fn chain(&self, final_path: &WinPath) -> Result<Vec<Resolved>, MoiraError> {
        chain_with(final_path, &|p| {
            if let Some(found) = self.opened.borrow().get(p) {
                return Ok(found.clone());
            }
            let found = identity::open(p)?;
            self.opened.borrow_mut().insert(p.clone(), found.clone());
            Ok(found)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn a_cached_chain_opens_each_folder_once_and_matches_the_plain_chain() {
        let dir = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let deep = dir.path().join("a").join("b");
        std::fs::create_dir_all(&deep).unwrap();
        let wp = crate::path::normalize(deep.to_str().unwrap(), std::path::Path::new(r"C:\")).unwrap();
        let target = identity::open(&wp).unwrap();

        let cache = ChainCache::default();
        let first = cache.chain(&target.final_path).unwrap();
        let plain = chain(&target.final_path).unwrap();
        assert_eq!(first.iter().map(|r| r.identity).collect::<Vec<_>>(), plain.iter().map(|r| r.identity).collect::<Vec<_>>());

        let opens = Cell::new(0);
        let second = chain_with(&target.final_path, &|p| {
            opens.set(opens.get() + 1);
            identity::open(p)
        })
        .unwrap();
        assert_eq!(opens.get(), second.len(), "the plain chain opens every folder each time");
        assert_eq!(cache.opened.borrow().len(), first.len(), "the cache holds each folder once");
        cache.chain(&target.final_path).unwrap();
        assert_eq!(cache.opened.borrow().len(), first.len());
    }

    #[test]
    fn a_folder_replaced_after_the_cache_was_filled_is_seen_by_every_open_outside_it() {
        let dir = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let deep = dir.path().join("a").join("b");
        std::fs::create_dir_all(&deep).unwrap();
        let wp = crate::path::normalize(deep.to_str().unwrap(), std::path::Path::new(r"C:\")).unwrap();
        let target = identity::open(&wp).unwrap();
        let cache = ChainCache::default();
        let before = cache.chain(&target.final_path).unwrap()[0].identity;

        let a = dir.path().join("a");
        std::fs::rename(&a, dir.path().join("a.old")).unwrap();
        std::fs::create_dir_all(&a).unwrap();

        let by_path = chain(&target.final_path).unwrap()[0].identity;
        assert_ne!(by_path, before, "an open by path sees the replacement");
        assert_ne!(ChainCache::default().chain(&target.final_path).unwrap()[0].identity, before);
        assert_eq!(cache.chain(&target.final_path).unwrap()[0].identity, before, "the cache itself is not refreshed");
    }
}
