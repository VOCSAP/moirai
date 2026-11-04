//! Text forms shared by the commands.

use crate::path::WinPath;
use crate::size::SizeResult;

/// How a path is printed for a shell: `win` is usable by Git Bash and
/// PowerShell alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathFormat {
    Win,
    Posix,
    Wsl,
}

impl PathFormat {
    pub fn parse(s: &str) -> Option<PathFormat> {
        match s {
            "win" => Some(PathFormat::Win),
            "posix" => Some(PathFormat::Posix),
            "wsl" => Some(PathFormat::Wsl),
            _ => None,
        }
    }
}

pub fn format_path(p: &WinPath, format: PathFormat) -> String {
    let s = p.as_str();
    let letter = p.drive_letter();
    let rest = s[2..].replace('\\', "/");
    match format {
        PathFormat::Win => format!("{letter}:{rest}"),
        PathFormat::Posix => format!("/{}{rest}", letter.to_ascii_lowercase()),
        PathFormat::Wsl => format!("/mnt/{}{rest}", letter.to_ascii_lowercase()),
    }
}

/// `2026-11-02T10:00:00Z`; civil date from days since the epoch.
pub fn iso_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for (i, c) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for (a, b) in h.iter_mut().zip(v) {
            *a = a.wrapping_add(b);
        }
    }
    let mut out = [0u8; 32];
    for (i, x) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// What `ls` shows of a session scope that is not the caller's: enough to tell
/// sessions apart, not enough to claim one.
pub fn mask_session_scope(scope: &str, own_session: Option<&str>) -> String {
    match scope.strip_prefix("session:") {
        Some(id) if Some(id) != own_session => {
            let d = sha256(id.as_bytes());
            format!("session:#{:02x}{:02x}{:02x}{:02x}", d[0], d[1], d[2], d[3])
        }
        _ => scope.to_string(),
    }
}

/// Whole bytes below 1 KiB, one decimal in KiB, MiB or GiB above.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let (mut v, mut u) = (n as f64, 0);
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1} {}", UNITS[u])
}

/// `1.5 MiB`, or `>= 1.5 MiB` for a lower bound.
pub fn bound_text(bytes: u64, complete: bool) -> String {
    if complete {
        human_bytes(bytes)
    } else {
        format!(">= {}", human_bytes(bytes))
    }
}

/// The size, `?` when unknown, then the flags in brackets.
pub fn size_text(r: &SizeResult) -> String {
    let mut s = r.bytes.map_or("?".to_string(), |b| bound_text(b, r.complete));
    if !r.flags.is_empty() {
        let names: Vec<&str> = r.flags.iter().map(|f| f.as_str()).collect();
        s.push_str(&format!(" [{}]", names.join(",")));
    }
    s
}

/// The `size_*` members of a right, with a leading comma.
pub fn size_json(r: &SizeResult) -> String {
    let flags: Vec<String> = r.flags.iter().map(|f| json_str(f.as_str())).collect();
    format!(
        ",\"size_bytes\":{},\"size_complete\":{},\"size_flags\":[{}]",
        r.bytes.map_or("null".to_string(), |b| b.to_string()),
        r.complete,
        flags.join(",")
    )
}

/// A JSON string literal.
pub fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path;
    use std::path::Path;

    fn p(s: &str) -> WinPath {
        path::normalize(s, Path::new(r"C:\")).unwrap()
    }

    #[test]
    fn a_path_is_printed_in_the_three_shell_forms() {
        let w = p(r"C:\Users\x\moira-abc");
        assert_eq!(format_path(&w, PathFormat::Win), "C:/Users/x/moira-abc");
        assert_eq!(format_path(&w, PathFormat::Posix), "/c/Users/x/moira-abc");
        assert_eq!(format_path(&w, PathFormat::Wsl), "/mnt/c/Users/x/moira-abc");
    }

    #[test]
    fn a_drive_root_keeps_its_separator() {
        let w = p(r"D:\");
        assert_eq!(format_path(&w, PathFormat::Win), "D:/");
        assert_eq!(format_path(&w, PathFormat::Posix), "/d/");
    }

    #[test]
    fn dates_are_civil_utc() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(iso_utc(1_793_613_845), "2026-11-02T10:04:05Z");
        assert_eq!(iso_utc(951_782_400), "2000-02-29T00:00:00Z");
    }

    fn hex(d: [u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha256_matches_the_published_vectors() {
        assert_eq!(hex(sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            hex(sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn only_other_sessions_are_masked_and_the_mask_is_stable() {
        let own = "11111111-1111-4111-8111-111111111111";
        let other = "22222222-2222-4222-8222-222222222222";
        assert_eq!(mask_session_scope(&format!("session:{own}"), Some(own)), format!("session:{own}"));
        let masked = mask_session_scope(&format!("session:{other}"), Some(own));
        assert_eq!(masked, mask_session_scope(&format!("session:{other}"), None));
        assert!(masked.starts_with("session:#") && masked.len() == "session:#".len() + 8, "{masked}");
        assert!(!masked.contains(other));
        assert_eq!(mask_session_scope("repo:abcd", Some(own)), "repo:abcd");
    }

    #[test]
    fn sizes_are_shown_in_binary_units_with_one_decimal() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1_023), "1023 B");
        assert_eq!(human_bytes(1_024), "1.0 KiB");
        assert_eq!(human_bytes(3_500), "3.4 KiB");
        assert_eq!(human_bytes(5 << 20), "5.0 MiB");
        assert_eq!(human_bytes((5 << 30) + 1), "5.0 GiB");
        assert_eq!(human_bytes(u64::MAX), "17179869184.0 GiB");
        assert_eq!(bound_text(1_024, false), ">= 1.0 KiB");
    }

    #[test]
    fn json_strings_escape_quotes_backslashes_and_controls() {
        assert_eq!(json_str("a\"b\\c\u{c}"), "\"a\\\"b\\\\c\\u000c\"");
    }
}
