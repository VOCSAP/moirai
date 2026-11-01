use crate::error::MoiraError;
use crate::identity::{self, Resolved};
use crate::path::WinPath;

/// Proper ancestors of a final path (see `Resolved::final_path`), nearest
/// first, ending with the drive root. Empty for a drive root. Reparse points
/// among them are reported through `Resolved::reparse_tag`, not refused here.
pub fn chain(final_path: &WinPath) -> Result<Vec<Resolved>, MoiraError> {
    let mut out = Vec::new();
    let mut cur = final_path.parent();
    while let Some(p) = cur {
        out.push(identity::open(&p)?);
        cur = p.parent();
    }
    Ok(out)
}
