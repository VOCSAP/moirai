//! Who is calling: a Claude Code tool call or the operator at a terminal.
//! The decision is a pure function of an environment, a process chain and the
//! locations of the terminal hosts, all handed in by the caller, so tests never
//! depend on the session they run in.
//!
//! The operator is recognised by a positive list: the chain of parent processes
//! must contain a known terminal host, identified by the full path of its image,
//! and no Claude Code process anywhere above or below it. Anything else (an
//! empty chain, a dead parent, an unreadable image, a chain ending at a service)
//! is a tool call.

use std::collections::{HashMap, HashSet};

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    RegGetValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, FOLDERID_ProgramFiles};

use crate::folders::known_folder;

/// Claude Code sets these in every tool call it spawns.
const MARKERS: [&str; 4] = ["CLAUDECODE", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_PID"];

/// Image names of the hosts an operator's terminal runs under, as shown in a refusal.
pub const OPERATOR_HOSTS: [&str; 4] = ["explorer.exe", "WindowsTerminal.exe", "mintty.exe", "Code.exe"];

const CLAUDE_EXE: &str = "claude.exe";
/// An npm installation of Claude Code runs under Node; no operator host does.
const NODE_EXE: &str = "node.exe";
const MAX_DEPTH: usize = 64;

/// Windows variable names ignore case; names are stored upper-cased.
#[derive(Debug, Clone, Default)]
pub struct Env(HashMap<String, String>);

impl Env {
    pub fn from_process() -> Env {
        Env::from_pairs(
            std::env::vars_os().map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned())),
        )
    }

    pub fn from_pairs<K: Into<String>, V: Into<String>>(pairs: impl IntoIterator<Item = (K, V)>) -> Env {
        Env(pairs.into_iter().map(|(k, v)| (k.into().to_ascii_uppercase(), v.into())).collect())
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(&name.to_ascii_uppercase()).map(String::as_str)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.0.contains_key(&name.to_ascii_uppercase())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub parent: u32,
    /// File name only, as the process snapshot reports it.
    pub exe: String,
    /// Full path of the executable image; `None` when it cannot be read.
    pub image: Option<String>,
}

/// Where the terminal hosts live. Each location comes from a system call or the
/// registry, never from the caller's environment.
#[derive(Debug, Clone, Default)]
pub struct HostPaths {
    pub windows_dir: Option<String>,
    /// `HKLM\SOFTWARE\GitForWindows\InstallPath`.
    pub git_install: Option<String>,
    pub program_files: Option<String>,
    pub local_app_data: Option<String>,
}

impl HostPaths {
    pub fn from_system() -> HostPaths {
        let windows_dir = windows_directory();
        let folder = |id| known_folder(id, "known folder").ok().map(|p| p.display().to_string());
        HostPaths {
            windows_dir,
            git_install: git_install_dir(),
            program_files: folder(&FOLDERID_ProgramFiles),
            local_app_data: folder(&FOLDERID_LocalAppData),
        }
    }
}

pub(crate) fn windows_directory() -> Option<String> {
    let mut buf = [0u16; 520];
    let n = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]))
}

/// Where Git for Windows is installed, machine-wide first, else per user.
pub(crate) fn git_install_dir() -> Option<String> {
    registry_string(HKEY_LOCAL_MACHINE, "SOFTWARE\\GitForWindows", "InstallPath")
        .or_else(|| registry_string(HKEY_CURRENT_USER, "SOFTWARE\\GitForWindows", "InstallPath"))
}

fn registry_string(root: HKEY, key: &str, value: &str) -> Option<String> {
    let key: Vec<u16> = key.encode_utf16().chain(Some(0)).collect();
    let value: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    let mut bytes: u32 = 0;
    let rc = unsafe {
        RegGetValueW(
            root,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut bytes,
        )
    };
    if rc != 0 {
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2) + 1];
    let mut size = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            root,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut _,
            &mut size,
        )
    };
    if rc != 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..len]).ok()
}

fn norm(path: &str) -> String {
    path.replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

/// An image is a host only at its fixed install location, whatever its name:
/// a copy of `cmd.exe` named `mintty.exe` elsewhere is not one.
pub fn is_operator_host_image(image: &str, hosts: &HostPaths) -> bool {
    let img = norm(image);
    let at = |dir: &Option<String>, rel: &str| {
        dir.as_deref().is_some_and(|d| img == format!("{}\\{}", norm(d), rel.to_lowercase()))
    };
    let terminal = hosts.program_files.as_deref().is_some_and(|pf| {
        let prefix = format!("{}\\windowsapps\\microsoft.windowsterminal_", norm(pf));
        img.strip_prefix(&prefix)
            .and_then(|rest| rest.split_once('\\'))
            .is_some_and(|(package, tail)| !package.is_empty() && tail == "windowsterminal.exe")
    });
    at(&hosts.windows_dir, "explorer.exe")
        || at(&hosts.git_install, "usr\\bin\\mintty.exe")
        || at(&hosts.program_files, "Microsoft VS Code\\Code.exe")
        || at(&hosts.local_app_data, "Programs\\Microsoft VS Code\\Code.exe")
        || terminal
}

/// Presence alone counts, empty value included: an agent clearing a value is
/// not the operator.
pub fn is_tool_call(env: &Env) -> bool {
    MARKERS.iter().any(|name| env.contains(name))
}

/// `ancestors` are the parents of the calling process, nearest first. True only
/// when an operator host is among them and Claude Code is nowhere in the chain,
/// above the host as well as below it. A chain that ends above the host (a
/// parent that is gone) is not a refusal.
pub fn chain_reaches_operator_host(env: &Env, ancestors: &[ProcInfo], hosts: &HostPaths) -> bool {
    let claude_pid = env.get("CLAUDE_PID").and_then(|v| v.trim().parse::<u32>().ok());
    let claude_image = env.get("CLAUDE_CODE_EXECPATH").map(norm);
    let mut host = false;
    for p in ancestors {
        let is_claude = Some(p.pid) == claude_pid
            || p.exe.eq_ignore_ascii_case(CLAUDE_EXE)
            || p.exe.eq_ignore_ascii_case(NODE_EXE)
            || (claude_image.is_some() && p.image.as_deref().map(norm) == claude_image);
        if is_claude {
            return false;
        }
        host = host || p.image.as_deref().is_some_and(|i| is_operator_host_image(i, hosts));
    }
    host
}

/// The environment first; the process chain is read only when it says nothing.
/// A chain that cannot be read, or that has no operator host, is a tool call.
pub fn is_tool_call_in(
    env: &Env,
    ancestors: &dyn Fn() -> Option<Vec<ProcInfo>>,
    hosts: &dyn Fn() -> HostPaths,
) -> bool {
    if is_tool_call(env) {
        return true;
    }
    match ancestors() {
        Some(chain) => !chain_reaches_operator_host(env, &chain, &hosts()),
        None => true,
    }
}

/// Parents of the current process, nearest first, from a process snapshot.
pub fn process_chain() -> Option<Vec<ProcInfo>> {
    let table = snapshot()?;
    walk(unsafe { GetCurrentProcessId() }, &table, &creation_time, &image_of)
}

/// The chain stops at a parent that is gone, cannot be examined, or whose pid
/// was reused by a process younger than its child.
fn walk(
    start: u32,
    table: &HashMap<u32, ProcInfo>,
    time_of: &dyn Fn(u32) -> Option<u64>,
    image_of: &dyn Fn(u32) -> Option<String>,
) -> Option<Vec<ProcInfo>> {
    let mut child = start;
    let mut child_time = time_of(child)?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    while out.len() < MAX_DEPTH {
        let Some(parent) = table.get(&child).map(|p| p.parent) else { break };
        let Some(info) = table.get(&parent) else { break };
        let Some(parent_time) = time_of(parent) else { break };
        if parent_time > child_time || !seen.insert(parent) {
            break;
        }
        out.push(ProcInfo {
            image: image_of(parent),
            ..info.clone()
        });
        child = parent;
        child_time = parent_time;
    }
    Some(out)
}

fn creation_time(pid: u32) -> Option<u64> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut a, mut b, mut c) = (zero, zero, zero, zero);
    let ok = unsafe { GetProcessTimes(h, &mut created, &mut a, &mut b, &mut c) } != 0;
    unsafe { CloseHandle(h) };
    ok.then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

fn image_of(pid: u32) -> Option<String> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0;
    unsafe { CloseHandle(h) };
    ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

fn snapshot() -> Option<HashMap<u32, ProcInfo>> {
    let h = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut table = HashMap::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(h, &mut entry) } != 0;
    while ok {
        let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
        table.insert(
            entry.th32ProcessID,
            ProcInfo {
                pid: entry.th32ProcessID,
                parent: entry.th32ParentProcessID,
                exe: String::from_utf16_lossy(&entry.szExeFile[..len]),
                image: None,
            },
        );
        ok = unsafe { Process32NextW(h, &mut entry) } != 0;
    }
    unsafe { CloseHandle(h) };
    Some(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Env {
        Env::from_pairs(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())))
    }

    fn hosts() -> HostPaths {
        HostPaths {
            windows_dir: Some(r"C:\Windows".into()),
            git_install: Some(r"C:\Program Files\Git".into()),
            program_files: Some(r"C:\Program Files".into()),
            local_app_data: Some(r"C:\Users\u\AppData\Local".into()),
        }
    }

    const EXPLORER: &str = r"C:\Windows\explorer.exe";
    const MINTTY: &str = r"C:\Program Files\Git\usr\bin\mintty.exe";
    const TERMINAL: &str = r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe";
    const CODE: &str = r"C:\Program Files\Microsoft VS Code\Code.exe";
    const CODE_USER: &str = r"C:\Users\u\AppData\Local\Programs\Microsoft VS Code\Code.exe";

    fn proc(pid: u32, image: &str) -> ProcInfo {
        ProcInfo {
            pid,
            parent: 0,
            exe: image.rsplit('\\').next().unwrap().to_string(),
            image: Some(image.to_string()),
        }
    }

    fn chain(images: &[&str]) -> Vec<ProcInfo> {
        images.iter().enumerate().map(|(i, n)| proc(100 + i as u32, n)).collect()
    }

    fn operator(env: &Env, images: &[&str]) -> bool {
        chain_reaches_operator_host(env, &chain(images), &hosts())
    }

    #[test]
    fn each_of_the_four_variables_alone_marks_a_tool_call() {
        for name in ["CLAUDECODE", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_PID"] {
            assert!(is_tool_call(&env(&[(name, "1")])), "{name}");
        }
    }

    #[test]
    fn an_empty_value_still_marks_a_tool_call() {
        assert!(is_tool_call(&env(&[("CLAUDECODE", "")])));
    }

    #[test]
    fn variable_names_ignore_case() {
        assert!(is_tool_call(&env(&[("claudecode", "1")])));
    }

    #[test]
    fn an_environment_without_the_variables_is_not_a_tool_call() {
        assert!(!is_tool_call(&env(&[("PATH", "x"), ("CLAUDE_OTHER", "1")])));
        assert!(!is_tool_call(&Env::default()));
    }

    #[test]
    fn a_chain_with_each_host_at_its_install_location_is_the_operator() {
        for host in [EXPLORER, MINTTY, TERMINAL, CODE, CODE_USER] {
            assert!(operator(&Env::default(), &[r"C:\Windows\System32\cmd.exe", host]), "{host}");
        }
    }

    #[test]
    fn host_locations_compare_without_case() {
        assert!(operator(&Env::default(), &[r"c:\WINDOWS\EXPLORER.EXE"]));
        assert!(operator(&Env::default(), &[r"C:\PROGRAM FILES\git\USR\BIN\Mintty.exe"]));
    }

    #[test]
    fn a_copy_of_another_program_named_like_a_host_is_not_a_host() {
        for fake in [
            r"D:\evil\mintty.exe",
            r"C:\Windows\evil\explorer.exe",
            r"C:\Users\u\Downloads\explorer.exe",
            r"C:\Program Files\Git\usr\bin\evil\mintty.exe",
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminalEvil\WindowsTerminal.exe",
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1\x\WindowsTerminal.exe",
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_\WindowsTerminal.exe",
            r"C:\Temp\Microsoft VS Code\Code.exe",
        ] {
            assert!(!operator(&Env::default(), &[fake]), "{fake}");
        }
    }

    #[test]
    fn a_host_whose_location_is_unknown_is_not_a_host() {
        let none = HostPaths::default();
        assert!(!chain_reaches_operator_host(&Env::default(), &chain(&[EXPLORER, MINTTY, CODE]), &none));
    }

    #[test]
    fn an_unreadable_image_is_an_unknown_host() {
        let mut c = chain(&[EXPLORER]);
        c[0].image = None;
        assert!(!chain_reaches_operator_host(&Env::default(), &c, &hosts()));
    }

    #[test]
    fn an_empty_chain_is_not_the_operator() {
        assert!(!operator(&Env::default(), &[]));
    }

    #[test]
    fn a_chain_cut_before_any_host_is_not_the_operator() {
        assert!(!operator(&Env::default(), &[r"C:\Windows\System32\cmd.exe"]));
        assert!(!operator(&Env::default(), &[r"C:\x\bash.exe", r"C:\x\bash.exe"]));
    }

    #[test]
    fn a_chain_ending_at_a_service_host_is_not_the_operator() {
        let c = [r"C:\x\moira-caller.exe", r"C:\Windows\System32\wbem\WmiPrvSE.exe", r"C:\Windows\System32\svchost.exe"];
        assert!(!operator(&Env::default(), &c));
    }

    #[test]
    fn claude_below_the_host_is_not_the_operator() {
        assert!(!operator(&Env::default(), &[r"C:\x\bash.exe", r"C:\x\Claude.EXE", EXPLORER]));
    }

    #[test]
    fn claude_above_the_host_is_not_the_operator() {
        let c = [r"C:\Windows\System32\cmd.exe", MINTTY, r"C:\x\bash.exe", r"C:\x\claude.exe", EXPLORER];
        assert!(!operator(&Env::default(), &c));
    }

    #[test]
    fn node_anywhere_in_the_chain_is_not_the_operator() {
        let node = r"C:\Program Files\nodejs\NODE.EXE";
        assert!(!operator(&Env::default(), &[r"C:\x\bash.exe", node, EXPLORER]));
        assert!(!operator(&Env::default(), &[r"C:\x\bash.exe", MINTTY, node]));
    }

    #[test]
    fn a_parent_missing_above_the_host_ends_the_chain_without_a_refusal() {
        assert!(operator(&Env::default(), &[r"C:\Windows\System32\cmd.exe", MINTTY]));
    }

    #[test]
    fn the_process_named_by_claude_pid_anywhere_in_the_chain_is_not_the_operator() {
        let c = chain(&[r"C:\x\bash.exe", EXPLORER, r"C:\x\agent.exe"]);
        assert!(!chain_reaches_operator_host(&env(&[("CLAUDE_PID", "102")]), &c, &hosts()));
        assert!(!chain_reaches_operator_host(&env(&[("CLAUDE_PID", "100")]), &c, &hosts()));
        assert!(chain_reaches_operator_host(&env(&[("CLAUDE_PID", "999")]), &c, &hosts()));
        assert!(chain_reaches_operator_host(&env(&[("CLAUDE_PID", "not a number")]), &c, &hosts()));
    }

    #[test]
    fn the_image_named_by_claude_code_execpath_anywhere_in_the_chain_is_not_the_operator() {
        let c = [r"C:\x\bash.exe", EXPLORER, r"C:\tools\agent\launcher.exe"];
        assert!(!operator(&env(&[("CLAUDE_CODE_EXECPATH", r"c:\TOOLS\agent\launcher.exe")]), &c));
        assert!(operator(&env(&[("CLAUDE_CODE_EXECPATH", r"C:\tools\other.exe")]), &c));
    }

    #[test]
    fn the_chain_is_not_read_when_the_environment_already_answers() {
        let called = std::cell::Cell::new(false);
        let probe = || {
            called.set(true);
            Some(vec![])
        };
        assert!(is_tool_call_in(&env(&[("CLAUDECODE", "1")]), &probe, &hosts));
        assert!(!called.get());
    }

    #[test]
    fn a_clean_environment_with_a_claude_ancestor_is_a_tool_call() {
        let probe = || Some(chain(&[r"C:\x\claude.exe", EXPLORER]));
        assert!(is_tool_call_in(&Env::default(), &probe, &hosts));
    }

    #[test]
    fn a_clean_environment_with_a_chain_to_a_host_is_the_operator() {
        let probe = || Some(chain(&[r"C:\x\pwsh.exe", TERMINAL]));
        assert!(!is_tool_call_in(&Env::default(), &probe, &hosts));
    }

    #[test]
    fn a_clean_environment_with_an_empty_or_unreadable_chain_is_a_tool_call() {
        assert!(is_tool_call_in(&Env::default(), &|| Some(vec![]), &hosts));
        assert!(is_tool_call_in(&Env::default(), &|| None, &hosts));
    }

    fn table() -> HashMap<u32, ProcInfo> {
        let p = |pid, parent| ProcInfo {
            pid,
            parent,
            exe: format!("p{pid}.exe"),
            image: None,
        };
        [(1, p(1, 2)), (2, p(2, 3)), (3, p(3, 0))].into_iter().collect()
    }

    #[test]
    fn the_walk_follows_parents_older_than_their_children() {
        let times = |pid: u32| Some(1000 - u64::from(pid) * 100);
        let chain = walk(1, &table(), &times, &|pid| Some(format!(r"C:\p{pid}.exe"))).unwrap();
        assert_eq!(chain.iter().map(|p| p.pid).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(chain[0].image.as_deref(), Some(r"C:\p2.exe"));
    }

    #[test]
    fn the_walk_stops_at_a_parent_younger_than_its_child() {
        // pid 2 was created after pid 1: its number was reused, it is not the parent.
        let times = |pid: u32| Some(match pid {
            1 => 500,
            2 => 501,
            _ => 100,
        });
        assert!(walk(1, &table(), &times, &|_| None).unwrap().is_empty());
        let equal = |pid: u32| Some(if pid == 3 { 600 } else { 500 });
        assert_eq!(walk(1, &table(), &equal, &|_| None).unwrap().len(), 1);
    }

    #[test]
    fn the_walk_stops_at_a_parent_it_cannot_examine() {
        let times = |pid: u32| (pid != 2).then_some(1000 - u64::from(pid));
        assert!(walk(1, &table(), &times, &|_| None).unwrap().is_empty());
    }

    #[test]
    fn the_real_chain_starts_at_the_parent_ends_without_a_loop_and_reads_images() {
        let chain = process_chain().expect("process snapshot");
        assert!(!chain.is_empty());
        let mut pids: Vec<u32> = chain.iter().map(|p| p.pid).collect();
        let n = pids.len();
        pids.sort_unstable();
        pids.dedup();
        assert_eq!(pids.len(), n);
        let me = unsafe { GetCurrentProcessId() };
        assert!(chain.iter().all(|p| p.pid != me));
        assert!(chain[0].image.as_deref().is_some_and(|i| i.to_lowercase().ends_with(&chain[0].exe.to_lowercase())));
    }

    #[test]
    fn the_windows_folder_is_read_from_the_system() {
        let dir = windows_directory().expect("windows directory");
        assert!(std::path::Path::new(&dir).join("explorer.exe").is_file());
    }
}
