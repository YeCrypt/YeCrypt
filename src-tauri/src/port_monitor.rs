//! Port Monitor: which programs on this PC accept connections, and whether the network can reach
//! them. It reads the IP Helper tables (TCP listeners, UDP sockets) with the owning process, which
//! needs no administrator rights. Without them some system processes hide their path; the port
//! and PID are still shown.
//!
//! A baseline (protocol, port, program name) can be saved so a port that opens later is marked as
//! new. It is a snapshot, not a firewall or an antivirus.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::error::{Result, YeCryptError};
use crate::ActiveVaultPaths;

const BASELINE_FILE: &str = "port_baseline.json";

/// Ports that are a common way in when the network can reach them.
const RISKY: &[(u16, &str)] = &[
    (21, "FTP sends passwords in the clear"),
    (23, "Telnet sends everything in the clear"),
    (135, "Windows RPC, a frequent attack target"),
    (139, "NetBIOS file sharing"),
    (445, "SMB file sharing, used by worms such as WannaCry"),
    (1433, "SQL Server database"),
    (3306, "MySQL database"),
    (3389, "Remote Desktop, a frequent brute-force target"),
    (5432, "PostgreSQL database"),
    (5900, "VNC remote control"),
    (5901, "VNC remote control"),
    (5985, "WinRM remote management"),
    (5986, "WinRM remote management"),
    (6379, "Redis, often left without a password"),
    (9200, "Elasticsearch, often left open"),
    (11211, "Memcached, abused for amplification attacks"),
    (27017, "MongoDB, often left without a password"),
];

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PortEntry {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    /// "local" (loopback only), "all" (every network interface) or "network" (one interface).
    pub exposure: String,
    pub pid: u32,
    pub process: String,
    pub path: Option<String>,
    pub is_yecrypt: bool,
    pub risk: Option<String>,
    pub is_new: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortReport {
    pub entries: Vec<PortEntry>,
    pub scanned_at: String,
    pub baseline_at: Option<String>,
    pub exposed_count: usize,
    pub risky_count: usize,
    pub new_count: usize,
    pub hidden_paths: usize,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Baseline {
    saved_at: String,
    keys: BTreeSet<String>,
}

/// One socket as read from the tables, before the process is looked up.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RawSocket {
    protocol: &'static str,
    addr: IpAddr,
    port: u16,
    pid: u32,
}

fn exposure_of(addr: &IpAddr) -> &'static str {
    if addr.is_loopback() {
        "local"
    } else if addr.is_unspecified() {
        "all"
    } else {
        "network"
    }
}

fn risk_of(port: u16, exposure: &str) -> Option<String> {
    if exposure == "local" {
        return None;
    }
    RISKY.iter().find(|(p, _)| *p == port).map(|(_, why)| (*why).to_string())
}

/// Baseline key: the PID changes on every restart, the program name does not.
fn key_of(e: &PortEntry) -> String {
    format!("{}:{}:{}", e.protocol, e.port, e.process.to_lowercase())
}

fn baseline_path(dir: &Path) -> PathBuf {
    dir.join(BASELINE_FILE)
}

fn load_baseline(dir: &Path) -> Option<Baseline> {
    fs::read(baseline_path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

// ───────────────────────────── table parsing ─────────────────────────────

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()))
}

/// Ports are stored in network byte order in the low 16 bits.
fn port_of(dw: u32) -> u16 {
    u16::from_be((dw & 0xffff) as u16)
}

/// Parses a table buffer: a u32 count, then `count` rows of `row` bytes. `read` turns one row into
/// (address, port, pid).
fn parse_table(buf: &[u8], row: usize, protocol: &'static str, read: impl Fn(&[u8]) -> Option<(IpAddr, u16, u32)>) -> Vec<RawSocket> {
    let Some(n) = u32_at(buf, 0) else { return Vec::new() };
    (0..n as usize)
        .filter_map(|i| buf.get(4 + i * row..4 + (i + 1) * row))
        .filter_map(|r| read(r))
        .map(|(addr, port, pid)| RawSocket { protocol, addr, port, pid })
        .collect()
}

fn read_v4(r: &[u8], addr_off: usize, port_off: usize, pid_off: usize) -> Option<(IpAddr, u16, u32)> {
    let a = u32_at(r, addr_off)?;
    Some((IpAddr::V4(Ipv4Addr::from(a.to_le_bytes())), port_of(u32_at(r, port_off)?), u32_at(r, pid_off)?))
}

fn read_v6(r: &[u8], port_off: usize, pid_off: usize) -> Option<(IpAddr, u16, u32)> {
    let a: [u8; 16] = r.get(0..16)?.try_into().ok()?;
    Some((IpAddr::V6(Ipv6Addr::from(a)), port_of(u32_at(r, port_off)?), u32_at(r, pid_off)?))
}

/// Asks for the table size, then fills it; retries if the table grew in between.
#[cfg(windows)]
fn fetch(call: impl Fn(Option<*mut core::ffi::c_void>, *mut u32) -> u32) -> Result<Vec<u8>> {
    let mut size = 0u32;
    call(None, &mut size);
    for _ in 0..4 {
        let mut buf = vec![0u8; size as usize + 4096];
        let mut len = buf.len() as u32;
        match call(Some(buf.as_mut_ptr().cast()), &mut len) {
            0 => {
                buf.truncate(len as usize);
                return Ok(buf);
            }
            122 => size = len, // ERROR_INSUFFICIENT_BUFFER
            code => return Err(YeCryptError::InvalidFormat(format!("Could not read the port table (error {code})."))),
        }
    }
    Err(YeCryptError::InvalidFormat("The port table kept changing; try again.".into()))
}

#[cfg(windows)]
fn read_sockets() -> Result<Vec<RawSocket>> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let v4 = AF_INET.0 as u32;
    let v6 = AF_INET6.0 as u32;
    let mut out = Vec::new();
    // MIB_TCPROW_OWNER_PID: state, local addr, local port, remote addr, remote port, pid (24 bytes).
    let b = fetch(|p, s| unsafe { GetExtendedTcpTable(p, s, false, v4, TCP_TABLE_OWNER_PID_LISTENER, 0) })?;
    out.extend(parse_table(&b, 24, "TCP", |r| read_v4(r, 4, 8, 20)));
    // MIB_TCP6ROW_OWNER_PID: local addr[16], scope, local port, remote addr[16], scope, port, state, pid (56).
    let b = fetch(|p, s| unsafe { GetExtendedTcpTable(p, s, false, v6, TCP_TABLE_OWNER_PID_LISTENER, 0) })?;
    out.extend(parse_table(&b, 56, "TCP", |r| read_v6(r, 20, 52)));
    // MIB_UDPROW_OWNER_PID: local addr, local port, pid (12).
    let b = fetch(|p, s| unsafe { GetExtendedUdpTable(p, s, false, v4, UDP_TABLE_OWNER_PID, 0) })?;
    out.extend(parse_table(&b, 12, "UDP", |r| read_v4(r, 0, 4, 8)));
    // MIB_UDP6ROW_OWNER_PID: local addr[16], scope, local port, pid (28).
    let b = fetch(|p, s| unsafe { GetExtendedUdpTable(p, s, false, v6, UDP_TABLE_OWNER_PID, 0) })?;
    out.extend(parse_table(&b, 28, "UDP", |r| read_v6(r, 20, 24)));
    Ok(out)
}

#[cfg(not(windows))]
fn read_sockets() -> Result<Vec<RawSocket>> {
    Err(YeCryptError::InvalidFormat("The Port Monitor supports Windows only.".into()))
}

#[cfg(windows)]
fn process_path(pid: u32) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
        let _ = CloseHandle(h);
        ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

#[cfg(not(windows))]
fn process_path(_pid: u32) -> Option<String> {
    None
}

/// Executable name of every running process. Unlike the full path, the name is readable for
/// services too without administrator rights.
#[cfg(windows)]
fn process_names() -> HashMap<u32, String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    let mut out = HashMap::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return out };
        let mut e = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut ok = Process32FirstW(snap, &mut e).is_ok();
        while ok {
            let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
            out.insert(e.th32ProcessID, String::from_utf16_lossy(&e.szExeFile[..len]));
            ok = Process32NextW(snap, &mut e).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    out
}

#[cfg(not(windows))]
fn process_names() -> HashMap<u32, String> {
    HashMap::new()
}

fn process_name(pid: u32, path: Option<&str>, names: &HashMap<u32, String>) -> String {
    match (pid, path) {
        (0, _) => "System Idle".into(),
        (4, _) => "System".into(),
        (_, Some(p)) => Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.into()),
        _ => names.get(&pid).cloned().unwrap_or_else(|| format!("PID {pid}")),
    }
}

/// Turns raw sockets into entries: one row per protocol/address/port/process, YeCrypt's own
/// programs marked, risky exposed ports explained, and new ports flagged against the baseline.
fn build(
    raw: Vec<RawSocket>,
    lookup: impl Fn(u32) -> Option<String>,
    names: &HashMap<u32, String>,
    own_pids: &[u32],
    baseline: Option<&Baseline>,
) -> Vec<PortEntry> {
    let mut seen = BTreeSet::new();
    let mut paths: HashMap<u32, Option<String>> = HashMap::new();
    let mut entries = Vec::new();
    for s in raw {
        if !seen.insert((s.protocol, s.addr, s.port, s.pid)) {
            continue;
        }
        let path = paths.entry(s.pid).or_insert_with(|| lookup(s.pid)).clone();
        let process = process_name(s.pid, path.as_deref(), names);
        let lower = process.to_lowercase();
        let exposure = exposure_of(&s.addr);
        let mut e = PortEntry {
            protocol: s.protocol.into(),
            address: s.addr.to_string(),
            port: s.port,
            exposure: exposure.into(),
            pid: s.pid,
            is_yecrypt: own_pids.contains(&s.pid) || lower.starts_with("yecrypt") || lower.starts_with("yec-bridge") || lower == "yec.exe",
            process,
            path,
            risk: risk_of(s.port, exposure),
            is_new: false,
        };
        if let Some(b) = baseline {
            e.is_new = !b.keys.contains(&key_of(&e));
        }
        entries.push(e);
    }
    // Exposed first, then by port.
    let rank = |e: &PortEntry| match e.exposure.as_str() {
        "all" => 0,
        "network" => 1,
        _ => 2,
    };
    entries.sort_by(|a, b| (rank(a), a.port, &a.protocol).cmp(&(rank(b), b.port, &b.protocol)));
    entries
}

pub fn scan(dir: &Path) -> Result<PortReport> {
    let baseline = load_baseline(dir);
    let entries = build(read_sockets()?, process_path, &process_names(), &[std::process::id()], baseline.as_ref());
    Ok(PortReport {
        exposed_count: entries.iter().filter(|e| e.exposure != "local").count(),
        risky_count: entries.iter().filter(|e| e.risk.is_some()).count(),
        new_count: entries.iter().filter(|e| e.is_new).count(),
        hidden_paths: entries.iter().filter(|e| e.path.is_none() && e.pid > 4).count(),
        scanned_at: chrono::Utc::now().to_rfc3339(),
        baseline_at: baseline.map(|b| b.saved_at),
        entries,
    })
}

/// Saves the ports open right now as the expected ones.
pub fn save_baseline(dir: &Path) -> Result<PortReport> {
    let entries = build(read_sockets()?, process_path, &process_names(), &[std::process::id()], None);
    let b = Baseline { saved_at: chrono::Utc::now().to_rfc3339(), keys: entries.iter().map(key_of).collect() };
    fs::create_dir_all(dir)?;
    fs::write(baseline_path(dir), serde_json::to_vec_pretty(&b).map_err(|e| YeCryptError::Serialization(e.to_string()))?)?;
    scan(dir)
}

// ───────────────────────────── active connections ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawConn {
    local: IpAddr,
    local_port: u16,
    remote: IpAddr,
    remote_port: u16,
    state: u32,
    pid: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnEntry {
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    /// "loopback", "private" (LAN, link-local) or "public" (the internet).
    pub remote_kind: String,
    pub pid: u32,
    pub process: String,
    pub path: Option<String>,
    pub is_yecrypt: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnReport {
    pub entries: Vec<ConnEntry>,
    pub scanned_at: String,
    pub public_count: usize,
    pub program_count: usize,
}

fn state_name(s: u32) -> &'static str {
    match s {
        1 => "Closed",
        2 => "Listening",
        3 => "Connecting",
        4 => "Connecting",
        5 => "Established",
        6 | 7 => "Closing",
        8 => "Close wait",
        9 | 10 => "Closing",
        11 => "Time wait",
        _ => "Unknown",
    }
}

fn remote_kind(addr: &IpAddr) -> &'static str {
    match addr {
        IpAddr::V4(a) if a.is_loopback() => "loopback",
        IpAddr::V4(a) if a.is_private() || a.is_link_local() || a.is_unspecified() => "private",
        IpAddr::V6(a) if a.is_loopback() || a.is_unspecified() => "loopback",
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return remote_kind(&IpAddr::V4(v4));
            }
            let first = a.segments()[0];
            // fc00::/7 unique local, fe80::/10 link-local
            if first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80 {
                "private"
            } else {
                "public"
            }
        }
        _ => "public",
    }
}

fn conn_v4(r: &[u8]) -> Option<RawConn> {
    Some(RawConn {
        state: u32_at(r, 0)?,
        local: IpAddr::V4(Ipv4Addr::from(u32_at(r, 4)?.to_le_bytes())),
        local_port: port_of(u32_at(r, 8)?),
        remote: IpAddr::V4(Ipv4Addr::from(u32_at(r, 12)?.to_le_bytes())),
        remote_port: port_of(u32_at(r, 16)?),
        pid: u32_at(r, 20)?,
    })
}

fn conn_v6(r: &[u8]) -> Option<RawConn> {
    let la: [u8; 16] = r.get(0..16)?.try_into().ok()?;
    let ra: [u8; 16] = r.get(24..40)?.try_into().ok()?;
    Some(RawConn {
        local: IpAddr::V6(Ipv6Addr::from(la)),
        local_port: port_of(u32_at(r, 20)?),
        remote: IpAddr::V6(Ipv6Addr::from(ra)),
        remote_port: port_of(u32_at(r, 44)?),
        state: u32_at(r, 48)?,
        pid: u32_at(r, 52)?,
    })
}

fn parse_conns(buf: &[u8], row: usize, read: impl Fn(&[u8]) -> Option<RawConn>) -> Vec<RawConn> {
    let Some(n) = u32_at(buf, 0) else { return Vec::new() };
    (0..n as usize).filter_map(|i| buf.get(4 + i * row..4 + (i + 1) * row)).filter_map(read).collect()
}

#[cfg(windows)]
fn read_connections() -> Result<Vec<RawConn>> {
    use windows::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_OWNER_PID_CONNECTIONS};
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    let mut out = Vec::new();
    let b = fetch(|p, s| unsafe { GetExtendedTcpTable(p, s, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) })?;
    out.extend(parse_conns(&b, 24, conn_v4));
    let b = fetch(|p, s| unsafe { GetExtendedTcpTable(p, s, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) })?;
    out.extend(parse_conns(&b, 56, conn_v6));
    Ok(out)
}

#[cfg(not(windows))]
fn read_connections() -> Result<Vec<RawConn>> {
    Err(YeCryptError::InvalidFormat("The Port Monitor supports Windows only.".into()))
}

/// Connections owned by a program, internet first. Sockets that only wait to close (owned by the
/// idle process) are left out.
fn build_conns(raw: Vec<RawConn>, lookup: impl Fn(u32) -> Option<String>, names: &HashMap<u32, String>, own_pids: &[u32]) -> Vec<ConnEntry> {
    let mut paths: HashMap<u32, Option<String>> = HashMap::new();
    let mut out: Vec<ConnEntry> = raw
        .into_iter()
        .filter(|c| c.pid != 0 && c.state != 11)
        .map(|c| {
            let path = paths.entry(c.pid).or_insert_with(|| lookup(c.pid)).clone();
            let process = process_name(c.pid, path.as_deref(), names);
            let lower = process.to_lowercase();
            ConnEntry {
                local_address: c.local.to_string(),
                local_port: c.local_port,
                remote_address: c.remote.to_string(),
                remote_port: c.remote_port,
                state: state_name(c.state).into(),
                remote_kind: remote_kind(&c.remote).into(),
                pid: c.pid,
                is_yecrypt: own_pids.contains(&c.pid) || lower.starts_with("yecrypt") || lower.starts_with("yec-bridge") || lower == "yec.exe",
                process,
                path,
            }
        })
        .collect();
    let rank = |e: &ConnEntry| match e.remote_kind.as_str() {
        "public" => 0,
        "private" => 1,
        _ => 2,
    };
    out.sort_by(|a, b| (rank(a), a.process.to_lowercase(), a.remote_port).cmp(&(rank(b), b.process.to_lowercase(), b.remote_port)));
    out
}

pub fn scan_conns() -> Result<ConnReport> {
    let entries = build_conns(read_connections()?, process_path, &process_names(), &[std::process::id()]);
    let programs: BTreeSet<u32> = entries.iter().map(|e| e.pid).collect();
    Ok(ConnReport {
        public_count: entries.iter().filter(|e| e.remote_kind == "public").count(),
        program_count: programs.len(),
        scanned_at: chrono::Utc::now().to_rfc3339(),
        entries,
    })
}

// ───────────────────────────── signatures ─────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureInfo {
    pub path: String,
    /// "signed", "unsigned", "invalid" (tampered or untrusted) or "unknown".
    pub status: String,
    pub signer: Option<String>,
}

fn sig_cache() -> &'static std::sync::Mutex<HashMap<String, SignatureInfo>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<HashMap<String, SignatureInfo>>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn map_status(s: &str) -> &'static str {
    match s {
        "Valid" => "signed",
        "NotSigned" => "unsigned",
        "HashMismatch" | "NotTrusted" => "invalid",
        _ => "unknown",
    }
}

/// Authenticode status of each file, embedded or catalog signatures (most of Windows is signed
/// through catalogs). One PowerShell run for all paths; the paths travel in an environment
/// variable as JSON, never inside the script.
#[cfg(windows)]
fn read_signatures(paths: &[String]) -> Result<Vec<SignatureInfo>> {
    use std::os::windows::process::CommandExt;
    const SCRIPT: &str = "$ErrorActionPreference='SilentlyContinue';\
        $l=$env:YEC_SIG_PATHS | ConvertFrom-Json; $r=@(); foreach($p in $l){ \
        $s=Get-AuthenticodeSignature -LiteralPath $p; \
        $n=$null; if($s.SignerCertificate){$n=$s.SignerCertificate.GetNameInfo('SimpleName',$false)}; \
        $r+=[pscustomobject]@{path=[string]$p;status=[string]$s.Status;signer=$n} }; \
        ConvertTo-Json -InputObject $r -Compress";
    let json = serde_json::to_string(paths).map_err(|e| YeCryptError::Serialization(e.to_string()))?;
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env("YEC_SIG_PATHS", json)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()?;
    #[derive(Deserialize)]
    struct Row {
        path: String,
        status: String,
        signer: Option<String>,
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let rows: Vec<Row> = serde_json::from_str(text.trim()).unwrap_or_default();
    Ok(rows
        .into_iter()
        .map(|r| SignatureInfo { status: map_status(&r.status).into(), signer: r.signer.filter(|s| !s.is_empty()), path: r.path })
        .collect())
}

#[cfg(not(windows))]
fn read_signatures(_paths: &[String]) -> Result<Vec<SignatureInfo>> {
    Ok(Vec::new())
}

pub fn signatures(paths: Vec<String>) -> Result<Vec<SignatureInfo>> {
    let mut unique: Vec<String> = paths.into_iter().filter(|p| !p.is_empty()).collect::<BTreeSet<_>>().into_iter().collect();
    unique.truncate(300);
    let missing: Vec<String> = {
        let c = sig_cache().lock().map_err(|_| YeCryptError::InvalidFormat("Signature cache poisoned".into()))?;
        unique.iter().filter(|p| !c.contains_key(*p)).cloned().collect()
    };
    if !missing.is_empty() {
        let found = read_signatures(&missing)?;
        let mut c = sig_cache().lock().map_err(|_| YeCryptError::InvalidFormat("Signature cache poisoned".into()))?;
        for p in &missing {
            let info = found
                .iter()
                .find(|f| f.path.eq_ignore_ascii_case(p))
                .cloned()
                .unwrap_or(SignatureInfo { path: p.clone(), status: "unknown".into(), signer: None });
            c.insert(p.clone(), info);
        }
    }
    let c = sig_cache().lock().map_err(|_| YeCryptError::InvalidFormat("Signature cache poisoned".into()))?;
    Ok(unique.iter().filter_map(|p| c.get(p).cloned()).collect())
}

// ───────────────────────────── ending a process ─────────────────────────────

/// Processes whose end crashes or destabilises Windows, or ends this app.
const PROTECTED: &[&str] = &[
    "system", "system idle", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
    "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe", "memory compression", "explorer.exe",
    "msmpeng.exe", "yecrypt.exe",
];

fn refuse_reason(pid: u32, name: &str, own_pid: u32) -> Option<String> {
    if pid <= 4 || pid == own_pid {
        return Some("This process cannot be ended from here.".into());
    }
    if PROTECTED.contains(&name.to_lowercase().as_str()) {
        return Some(format!("{name} is part of Windows (or of YeCrypt); ending it could crash the system, so it is not allowed here."));
    }
    None
}

/// Ends `pid`, but only if it still runs `expected` (a PID can be reused by another program
/// between the scan and the click) and it is not a protected process.
pub fn end_process(pid: u32, expected: &str) -> Result<()> {
    let names = process_names();
    let current = process_name(pid, process_path(pid).as_deref(), &names);
    if !current.eq_ignore_ascii_case(expected) {
        return Err(YeCryptError::InvalidPath(format!("PID {pid} is now {current}, not {expected}. Scan again.")));
    }
    if let Some(why) = refuse_reason(pid, &current, std::process::id()) {
        return Err(YeCryptError::InvalidPath(why));
    }
    terminate(pid)
}

#[cfg(windows)]
fn terminate(pid: u32) -> Result<()> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, false, pid)
            .map_err(|_| YeCryptError::InvalidPath("Windows refused to end it (it may need administrator rights).".into()))?;
        let r = TerminateProcess(h, 1);
        let _ = CloseHandle(h);
        r.map_err(|e| YeCryptError::InvalidPath(format!("Could not end the process: {e}")))
    }
}

#[cfg(not(windows))]
fn terminate(_pid: u32) -> Result<()> {
    Err(YeCryptError::InvalidPath("Windows only.".into()))
}

// ───────────────────────────── report export ─────────────────────────────

/// Everything the report shows, read fresh so the file matches the moment it is saved.
struct ReportData {
    ports: PortReport,
    conns: ConnReport,
    sigs: HashMap<String, SignatureInfo>,
    computer: String,
}

fn gather_report(dir: &Path) -> Result<ReportData> {
    let ports = scan(dir)?;
    let conns = scan_conns()?;
    let paths: Vec<String> = ports.entries.iter().filter_map(|e| e.path.clone()).chain(conns.entries.iter().filter_map(|e| e.path.clone())).collect();
    let sigs = signatures(paths).unwrap_or_default().into_iter().map(|s| (s.path.clone(), s)).collect();
    Ok(ReportData { ports, conns, sigs, computer: std::env::var("COMPUTERNAME").unwrap_or_default() })
}

fn sig_text(sigs: &HashMap<String, SignatureInfo>, path: &Option<String>) -> String {
    match path.as_ref().and_then(|p| sigs.get(p)) {
        Some(s) if s.status == "signed" => format!("Signed: {}", s.signer.as_deref().unwrap_or("unknown publisher")),
        Some(s) if s.status == "unsigned" => "Unsigned".into(),
        Some(s) if s.status == "invalid" => "Bad signature".into(),
        _ => String::new(),
    }
}

fn exposure_text(e: &str) -> &'static str {
    match e {
        "all" => "All networks",
        "network" => "One network",
        _ => "This PC only",
    }
}

fn remote_text(k: &str) -> &'static str {
    match k {
        "public" => "Internet",
        "private" => "Local network",
        _ => "This PC",
    }
}

/// Escapes text for HTML element content and quoted attributes.
fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// One CSV field; a leading = + - @ is neutralised so a spreadsheet does not run it as a formula.
fn csv(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_string() };
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn render_csv(d: &ReportData) -> String {
    let mut o = String::from("section,protocol,local_address,local_port,remote_address,remote_port,state,exposure,process,pid,path,signature,risk,new,yecrypt\n");
    for e in &d.ports.entries {
        let row = [
            "listening".into(), e.protocol.clone(), e.address.clone(), e.port.to_string(), String::new(), String::new(), "Listening".into(),
            exposure_text(&e.exposure).into(), e.process.clone(), e.pid.to_string(), e.path.clone().unwrap_or_default(),
            sig_text(&d.sigs, &e.path), e.risk.clone().unwrap_or_default(), e.is_new.to_string(), e.is_yecrypt.to_string(),
        ];
        o.push_str(&row.iter().map(|f| csv(f)).collect::<Vec<_>>().join(","));
        o.push('\n');
    }
    for e in &d.conns.entries {
        let row = [
            "connection".into(), "TCP".into(), e.local_address.clone(), e.local_port.to_string(), e.remote_address.clone(), e.remote_port.to_string(),
            e.state.clone(), remote_text(&e.remote_kind).into(), e.process.clone(), e.pid.to_string(), e.path.clone().unwrap_or_default(),
            sig_text(&d.sigs, &e.path), String::new(), String::new(), e.is_yecrypt.to_string(),
        ];
        o.push_str(&row.iter().map(|f| csv(f)).collect::<Vec<_>>().join(","));
        o.push('\n');
    }
    o
}

fn render_json(d: &ReportData) -> Result<String> {
    let v = serde_json::json!({
        "generator": "YeCrypt Port Monitor",
        "computer": d.computer,
        "generatedAt": d.ports.scanned_at,
        "baselineAt": d.ports.baseline_at,
        "summary": {
            "openPorts": d.ports.entries.len(),
            "reachableFromNetwork": d.ports.exposed_count,
            "risky": d.ports.risky_count,
            "newSinceBaseline": d.ports.new_count,
            "connections": d.conns.entries.len(),
            "toTheInternet": d.conns.public_count,
            "programs": d.conns.program_count,
        },
        "listening": d.ports.entries,
        "connections": d.conns.entries,
        "signatures": d.sigs.values().collect::<Vec<_>>(),
    });
    serde_json::to_string_pretty(&v).map_err(|e| YeCryptError::Serialization(e.to_string()))
}

/// RFC 3339 → local "dd/mm/yyyy hh:mm"; unchanged if it does not parse.
fn local_time(s: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M").to_string())
        .unwrap_or_else(|_| s.to_string())
}

fn render_html(d: &ReportData) -> String {
    let p = &d.ports;
    let c = &d.conns;
    let tile = |label: &str, n: usize, cls: &str| format!(r#"<div class="tile"><span>{}</span><b class="{}">{}</b></div>"#, esc(label), if n > 0 { cls } else { "" }, n);
    let mut ports_rows = String::new();
    for e in &p.entries {
        ports_rows.push_str(&format!(
            r#"<tr class="{cls}"><td class="mono">{port} <small>{proto}</small></td><td class="mono">{addr}</td><td><span class="chip {ex}">{ext}</span></td><td><b>{proc}</b> <small>PID {pid}</small>{tags}<div class="mono small">{path}</div></td><td>{sig}</td><td>{risk}</td></tr>"#,
            cls = if e.risk.is_some() { "risky" } else { "" },
            port = e.port,
            proto = esc(&e.protocol),
            addr = esc(&e.address),
            ex = esc(&e.exposure),
            ext = exposure_text(&e.exposure),
            proc = esc(&e.process),
            pid = e.pid,
            tags = format!("{}{}", if e.is_new { r#" <span class="chip new">New</span>"# } else { "" }, if e.is_yecrypt { r#" <span class="chip own">YeCrypt</span>"# } else { "" }),
            path = esc(e.path.as_deref().unwrap_or("")),
            sig = esc(&sig_text(&d.sigs, &e.path)),
            risk = esc(e.risk.as_deref().unwrap_or("")),
        ));
    }
    let mut conn_rows = String::new();
    for e in &c.entries {
        conn_rows.push_str(&format!(
            r#"<tr><td class="mono">{ra}:{rp}</td><td><span class="chip {rk}">{rkt}</span></td><td>{state}</td><td><b>{proc}</b> <small>PID {pid}</small><div class="mono small">{path}</div></td><td>{sig}</td></tr>"#,
            ra = esc(&e.remote_address),
            rp = e.remote_port,
            rk = esc(&e.remote_kind),
            rkt = remote_text(&e.remote_kind),
            state = esc(&e.state),
            proc = esc(&e.process),
            pid = e.pid,
            path = esc(e.path.as_deref().unwrap_or("")),
            sig = esc(&sig_text(&d.sigs, &e.path)),
        ));
    }
    let baseline = match &p.baseline_at {
        Some(b) => format!("Compared with the ports marked as expected on {}.", esc(&local_time(b))),
        None => "No baseline was saved, so no port is marked as new.".into(),
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Port Monitor report</title>
<style>
body{{background:#050507;color:#e4e4e7;font:14px/1.5 system-ui,Segoe UI,sans-serif;margin:0;padding:32px}}
main{{max-width:1200px;margin:auto}} h1{{margin:0;font-size:24px}} h2{{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:#d4d4d8;margin:0 0 12px}}
p.sub{{color:#a1a1aa;margin:4px 0 24px}} section{{background:#09090d;border:1px solid #27272a;border-radius:16px;padding:20px;margin-bottom:20px}}
.tiles{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}} .tile{{background:#000;border:1px solid #27272a;border-radius:12px;padding:12px 16px}}
.tile span{{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:#71717a}} .tile b{{font:700 24px ui-monospace,Consolas,monospace}}
.warn{{color:#fcd34d}} .bad{{color:#fda4af}} .info{{color:#67e8f9}}
table{{width:100%;border-collapse:collapse;font-size:12px}} th{{text-align:left;color:#71717a;font-weight:500;padding:6px 8px;border-bottom:1px solid #27272a}}
td{{padding:8px;border-bottom:1px solid #18181b;vertical-align:top}} tr.risky td{{background:rgba(244,63,94,.06)}} tr.risky td:last-child{{color:#fda4af}}
.mono{{font-family:ui-monospace,Consolas,monospace}} .small{{font-size:11px;color:#71717a;word-break:break-all}} small{{color:#71717a}}
.chip{{display:inline-block;white-space:nowrap;border-radius:6px;padding:1px 8px;font-size:11px;background:#27272a;color:#a1a1aa}}
.chip.all,.chip.public{{background:rgba(245,158,11,.15);color:#fcd34d}} .chip.network,.chip.private{{background:rgba(14,165,233,.15);color:#7dd3fc}}
.chip.new{{background:rgba(6,182,212,.15);color:#67e8f9}} .chip.own{{background:rgba(99,102,241,.15);color:#a5b4fc}}
footer{{color:#71717a;font-size:11px}}
</style></head><body><main>
<h1>Port Monitor report</h1>
<p class="sub">{computer}Generated {at}. {baseline}</p>
<section><h2>Summary</h2><div class="tiles">{t1}{t2}{t3}{t4}</div><div class="tiles" style="margin-top:12px">{t5}{t6}{t7}<div></div></div></section>
<section><h2>Listening ports ({np})</h2><table><tr><th>Port</th><th>Address</th><th>Reach</th><th>Program</th><th>Signature</th><th>Risk</th></tr>{ports_rows}</table></section>
<section><h2>Active connections ({nc})</h2><table><tr><th>Remote</th><th>Where</th><th>State</th><th>Program</th><th>Signature</th></tr>{conn_rows}</table></section>
<footer>Made by YeCrypt on this PC. Addresses were not looked up online. An unsigned program is not proof of malware; a risky port is only a problem if the firewall lets the network reach it.</footer>
</main></body></html>"#,
        computer = if d.computer.is_empty() { String::new() } else { format!("{} · ", esc(&d.computer)) },
        at = esc(&local_time(&p.scanned_at)),
        baseline = baseline,
        t1 = tile("Open ports", p.entries.len(), ""),
        t2 = tile("Reachable from network", p.exposed_count, "warn"),
        t3 = tile("Risky", p.risky_count, "bad"),
        t4 = tile("New since baseline", p.new_count, "info"),
        t5 = tile("Connections", c.entries.len(), ""),
        t6 = tile("To the internet", c.public_count, "warn"),
        t7 = tile("Programs", c.program_count, ""),
        np = p.entries.len(),
        nc = c.entries.len(),
    )
}

/// Writes the report; the format follows the extension (.html, .json or .csv).
pub fn export_report(dir: &Path, dest: &Path) -> Result<()> {
    let ext = dest.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    if !matches!(ext.as_str(), "html" | "htm" | "json" | "csv") {
        return Err(YeCryptError::InvalidPath("Choose a .html, .json or .csv file.".into()));
    }
    let d = gather_report(dir)?;
    let body = match ext.as_str() {
        "json" => render_json(&d)?,
        "csv" => format!("\u{feff}{}", render_csv(&d)), // BOM so Excel reads UTF-8
        _ => render_html(&d),
    };
    fs::write(dest, body)?;
    Ok(())
}

#[tauri::command]
pub async fn export_port_report(paths: State<'_, ActiveVaultPaths>, dest_path: String) -> Result<()> {
    let dir = paths.app_data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || export_report(&dir, Path::new(&dest_path)))
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

#[tauri::command]
pub async fn scan_connections() -> Result<ConnReport> {
    tauri::async_runtime::spawn_blocking(scan_conns)
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

#[tauri::command]
pub async fn check_signatures(paths: Vec<String>) -> Result<Vec<SignatureInfo>> {
    tauri::async_runtime::spawn_blocking(move || signatures(paths))
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

#[tauri::command]
pub async fn end_port_process(pid: u32, expected_name: String) -> Result<()> {
    tauri::async_runtime::spawn_blocking(move || end_process(pid, &expected_name))
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

#[tauri::command]
pub async fn scan_ports(paths: State<'_, ActiveVaultPaths>) -> Result<PortReport> {
    let dir = paths.app_data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || scan(&dir))
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

#[tauri::command]
pub async fn save_port_baseline(paths: State<'_, ActiveVaultPaths>) -> Result<PortReport> {
    let dir = paths.app_data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || save_baseline(&dir))
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

// ───────────────────── Windows Firewall quick-block ─────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRuleInfo {
    pub name: String,
    pub program: String,
    pub direction: String,
}

#[cfg(target_os = "windows")]
fn run_netsh(args: &[&str]) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new("netsh");
    cmd.args(args).creation_flags(CREATE_NO_WINDOW);
    cmd.output()
}

#[cfg(target_os = "windows")]
fn run_netsh_elevated(script_cmds: &[String]) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let joined = script_cmds.join(" && ");
    let escaped = joined.replace('\'', "''");
    let ps = format!(
        "Start-Process -FilePath 'cmd.exe' -ArgumentList '/c {escaped}' -Verb RunAs -WindowStyle Hidden -Wait"
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| YeCryptError::InvalidPath(format!("Could not request elevation: {e}")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(YeCryptError::InvalidPath(
            "Windows Firewall change was cancelled or requires Administrator permission.".into(),
        ))
    }
}

fn firewall_rule_name(program_path: &str, process_name: &str, dir: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in program_path.to_ascii_lowercase().as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    let clean: String = process_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(20)
        .collect();
    let label = if clean.is_empty() { "app" } else { clean.as_str() };
    format!("YeCrypt-Block-{label}-{:08X}-{dir}", (h & 0xffff_ffff) as u32)
}

#[cfg(target_os = "windows")]
fn list_yecrypt_firewall_rules() -> Result<Vec<FirewallRuleInfo>> {
    let out = run_netsh(&["advfirewall", "firewall", "show", "rule", "name=all", "verbose"])
        .map_err(|e| YeCryptError::InvalidPath(format!("netsh failed: {e}")))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut rules = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_prog = String::new();
    let mut cur_dir = String::new();

    let flush = |name: &mut Option<String>, prog: &mut String, dir: &mut String, out_v: &mut Vec<FirewallRuleInfo>| {
        if let Some(n) = name.take() {
            if n.starts_with("YeCrypt-Block-") && !prog.is_empty() {
                out_v.push(FirewallRuleInfo {
                    name: n,
                    program: prog.clone(),
                    direction: dir.clone(),
                });
            }
        }
        prog.clear();
        dir.clear();
    };

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            flush(&mut cur_name, &mut cur_prog, &mut cur_dir, &mut rules);
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "rule name" || key == "nome da regra" {
                flush(&mut cur_name, &mut cur_prog, &mut cur_dir, &mut rules);
                cur_name = Some(val);
            } else if key == "program" || key == "programa" {
                cur_prog = val;
            } else if key == "direction" || key == "direção" || key == "direcao" {
                cur_dir = val;
            }
        }
    }
    flush(&mut cur_name, &mut cur_prog, &mut cur_dir, &mut rules);
    Ok(rules)
}

#[cfg(not(target_os = "windows"))]
fn list_yecrypt_firewall_rules() -> Result<Vec<FirewallRuleInfo>> {
    Ok(Vec::new())
}

#[cfg(target_os = "windows")]
fn block_program_in_firewall(program_path: &str, process_name: &str) -> Result<Vec<FirewallRuleInfo>> {
    let trimmed = program_path.trim();
    if trimmed.is_empty() || !Path::new(trimmed).exists() {
        return Err(YeCryptError::InvalidPath(
            "Executable path is unavailable for this process.".into(),
        ));
    }
    let name = Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(process_name);
    if let Some(why) = refuse_reason(0, name, std::process::id()) {
        return Err(YeCryptError::InvalidPath(why));
    }

    let in_name = firewall_rule_name(trimmed, name, "in");
    let out_name = firewall_rule_name(trimmed, name, "out");
    let direct_in = run_netsh(&[
        "advfirewall", "firewall", "add", "rule",
        &format!("name={in_name}"),
        "dir=in", "action=block",
        &format!("program={trimmed}"),
        "enable=yes",
    ]);
    let ok_direct = direct_in.as_ref().map(|o| o.status.success()).unwrap_or(false);
    if ok_direct {
        let _ = run_netsh(&[
            "advfirewall", "firewall", "add", "rule",
            &format!("name={out_name}"),
            "dir=out", "action=block",
            &format!("program={trimmed}"),
            "enable=yes",
        ]);
    } else {
        let cmds = vec![
            format!("netsh advfirewall firewall add rule name=\"{in_name}\" dir=in action=block program=\"{trimmed}\" enable=yes"),
            format!("netsh advfirewall firewall add rule name=\"{out_name}\" dir=out action=block program=\"{trimmed}\" enable=yes"),
        ];
        run_netsh_elevated(&cmds)?;
    }
    list_yecrypt_firewall_rules()
}

#[cfg(not(target_os = "windows"))]
fn block_program_in_firewall(_program_path: &str, _process_name: &str) -> Result<Vec<FirewallRuleInfo>> {
    Err(YeCryptError::InvalidPath("Windows Firewall is Windows-only.".into()))
}

#[cfg(target_os = "windows")]
fn unblock_program_in_firewall(program_path: &str) -> Result<Vec<FirewallRuleInfo>> {
    let trimmed = program_path.trim();
    let name = Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("app");
    let in_name = firewall_rule_name(trimmed, name, "in");
    let out_name = firewall_rule_name(trimmed, name, "out");

    let direct_in = run_netsh(&[
        "advfirewall", "firewall", "delete", "rule",
        &format!("name={in_name}"),
    ]);
    let ok_direct = direct_in.as_ref().map(|o| o.status.success()).unwrap_or(false);
    if ok_direct {
        let _ = run_netsh(&[
            "advfirewall", "firewall", "delete", "rule",
            &format!("name={out_name}"),
        ]);
    } else {
        let cmds = vec![
            format!("netsh advfirewall firewall delete rule name=\"{in_name}\""),
            format!("netsh advfirewall firewall delete rule name=\"{out_name}\""),
        ];
        run_netsh_elevated(&cmds)?;
    }
    list_yecrypt_firewall_rules()
}

#[cfg(not(target_os = "windows"))]
fn unblock_program_in_firewall(_program_path: &str) -> Result<Vec<FirewallRuleInfo>> {
    Ok(Vec::new())
}

#[tauri::command]
pub async fn list_firewall_blocks() -> Result<Vec<FirewallRuleInfo>> {
    tauri::async_runtime::spawn_blocking(list_yecrypt_firewall_rules)
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

#[tauri::command]
pub async fn block_process_firewall(program_path: String, process_name: String) -> Result<Vec<FirewallRuleInfo>> {
    tauri::async_runtime::spawn_blocking(move || block_program_in_firewall(&program_path, &process_name))
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

#[tauri::command]
pub async fn unblock_process_firewall(program_path: String) -> Result<Vec<FirewallRuleInfo>> {
    tauri::async_runtime::spawn_blocking(move || unblock_program_in_firewall(&program_path))
        .await
        .map_err(|e| YeCryptError::InvalidFormat(e.to_string()))?
}

// ───────────────────── background real-time watcher ─────────────────────

const WATCHER_CFG_FILE: &str = "port_monitor.json";
const MAX_ALERTS: usize = 50;
const UNUSUAL_REMOTE_PORTS: &[u16] = &[22, 23, 445, 3306, 3389, 5432, 5900, 6379, 27017];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortMonitorConfig {
    pub enabled: bool,
    pub interval_secs: u64,
    pub alert_unsigned_listening: bool,
    pub alert_unusual_connections: bool,
}

impl Default for PortMonitorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: 15,
            alert_unsigned_listening: true,
            alert_unusual_connections: true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortAlert {
    pub id: String,
    pub timestamp: String,
    pub kind: String,
    pub process: String,
    pub pid: u32,
    pub path: Option<String>,
    pub address: String,
    pub port: u16,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortMonitorStatus {
    pub enabled: bool,
    pub interval_secs: u64,
    pub alert_unsigned_listening: bool,
    pub alert_unusual_connections: bool,
    pub alerts: Vec<PortAlert>,
}

pub struct PortWatcherState {
    dir: PathBuf,
    cfg: Mutex<PortMonitorConfig>,
    alerts: Mutex<Vec<PortAlert>>,
    seen: Mutex<HashSet<String>>,
}

impl PortWatcherState {
    pub fn load(dir: PathBuf) -> Self {
        let cfg = std::fs::read_to_string(dir.join(WATCHER_CFG_FILE))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        Self {
            dir,
            cfg: Mutex::new(cfg),
            alerts: Mutex::new(Vec::new()),
            seen: Mutex::new(HashSet::new()),
        }
    }

    fn save_cfg(&self, cfg: &PortMonitorConfig) -> Result<()> {
        let json = serde_json::to_string_pretty(cfg)
            .map_err(|e| YeCryptError::Serialization(e.to_string()))?;
        std::fs::write(self.dir.join(WATCHER_CFG_FILE), json)?;
        Ok(())
    }

    pub fn status(&self) -> PortMonitorStatus {
        let cfg = self.cfg.lock().map(|c| c.clone()).unwrap_or_default();
        let alerts = self.alerts.lock().map(|a| a.clone()).unwrap_or_default();
        PortMonitorStatus {
            enabled: cfg.enabled,
            interval_secs: cfg.interval_secs,
            alert_unsigned_listening: cfg.alert_unsigned_listening,
            alert_unusual_connections: cfg.alert_unusual_connections,
            alerts,
        }
    }

    fn push_alert(&self, key: String, alert: PortAlert) -> bool {
        {
            let Ok(mut s) = self.seen.lock() else {
                return false;
            };
            if s.len() > 500 {
                s.clear();
            }
            if !s.insert(key) {
                return false;
            }
        }
        if let Ok(mut list) = self.alerts.lock() {
            list.insert(0, alert);
            if list.len() > MAX_ALERTS {
                list.truncate(MAX_ALERTS);
            }
        }
        true
    }
}

pub fn spawn_watcher(app: tauri::AppHandle) {
    use tauri::{Emitter, Manager};
    std::thread::spawn(move || {
        let mut last_run = std::time::Instant::now();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let Some(state) = app.try_state::<PortWatcherState>() else {
                continue;
            };
            let cfg = state.cfg.lock().map(|c| c.clone()).unwrap_or_default();
            if !cfg.enabled {
                continue;
            }
            let interval = cfg.interval_secs.clamp(5, 300);
            if last_run.elapsed().as_secs() < interval {
                continue;
            }
            last_run = std::time::Instant::now();

            let mut candidate_paths: Vec<String> = Vec::new();
            let listening = if cfg.alert_unsigned_listening {
                scan(&state.dir).map(|r| r.entries).unwrap_or_default()
            } else {
                Vec::new()
            };
            let conns = if cfg.alert_unusual_connections {
                scan_conns().map(|r| r.entries).unwrap_or_default()
            } else {
                Vec::new()
            };

            for e in &listening {
                if e.exposure != "local" && !e.is_yecrypt {
                    if let Some(p) = &e.path {
                        candidate_paths.push(p.clone());
                    }
                }
            }
            for c in &conns {
                if c.remote_kind == "public" && !c.is_yecrypt {
                    if let Some(p) = &c.path {
                        candidate_paths.push(p.clone());
                    }
                }
            }
            candidate_paths.sort();
            candidate_paths.dedup();

            let sig_map: HashMap<String, String> = signatures(candidate_paths)
                .unwrap_or_default()
                .into_iter()
                .map(|s| (s.path, s.status))
                .collect();

            let now = chrono::Utc::now().to_rfc3339();
            let mut emitted = false;

            for e in listening {
                if e.exposure == "local" || e.is_yecrypt {
                    continue;
                }
                let Some(ref p) = e.path else { continue };
                let status = sig_map.get(p).map(String::as_str).unwrap_or("unknown");
                if status == "unsigned" || status == "invalid" {
                    let key = format!("listen:{}:{}:{}", e.process, e.port, e.protocol);
                    let alert = PortAlert {
                        id: format!("pa-{}-{}", chrono::Utc::now().timestamp_millis(), e.port),
                        timestamp: now.clone(),
                        kind: "unsigned_listening".into(),
                        process: e.process.clone(),
                        pid: e.pid,
                        path: e.path.clone(),
                        address: e.address.clone(),
                        port: e.port,
                        detail: format!(
                            "Unsigned process {} ({}) opened {} port {} ({})",
                            e.process, status, e.protocol, e.port, e.exposure
                        ),
                    };
                    if state.push_alert(key.clone(), alert) {
                        emitted = true;
                        crate::notify::notify(
                            &app,
                            crate::notify::Category::PortAlert,
                            &key,
                            "YeCrypt: Port Monitor alert",
                            "An unsigned process opened a network listening port. Open Port Monitor to review.",
                        );
                    }
                }
            }

            for c in conns {
                if c.remote_kind != "public" || c.is_yecrypt {
                    continue;
                }
                let status = c
                    .path
                    .as_ref()
                    .and_then(|p| sig_map.get(p))
                    .map(String::as_str)
                    .unwrap_or("unknown");
                let risky_port = UNUSUAL_REMOTE_PORTS.contains(&c.remote_port);
                if status == "unsigned" || status == "invalid" || risky_port {
                    let key = format!("conn:{}:{}:{}", c.process, c.remote_address, c.remote_port);
                    let reason = if status == "unsigned" || status == "invalid" {
                        format!("unsigned ({status})")
                    } else {
                        "sensitive remote port".into()
                    };
                    let alert = PortAlert {
                        id: format!("pa-{}-{}", chrono::Utc::now().timestamp_millis(), c.remote_port),
                        timestamp: now.clone(),
                        kind: "unusual_connection".into(),
                        process: c.process.clone(),
                        pid: c.pid,
                        path: c.path.clone(),
                        address: c.remote_address.clone(),
                        port: c.remote_port,
                        detail: format!(
                            "{} ({}) connected to {}:{}",
                            c.process, reason, c.remote_address, c.remote_port
                        ),
                    };
                    if state.push_alert(key.clone(), alert) {
                        emitted = true;
                        crate::notify::notify(
                            &app,
                            crate::notify::Category::PortAlert,
                            &key,
                            "YeCrypt: Unusual connection",
                            "An unsigned or unusual public network connection was detected. Open Port Monitor to review.",
                        );
                    }
                }
            }

            if emitted {
                let _ = app.emit("port-monitor://alert", ());
            }
        }
    });
}

#[tauri::command]
pub fn get_port_monitor_status(state: State<'_, PortWatcherState>) -> PortMonitorStatus {
    state.status()
}

#[tauri::command]
pub fn set_port_monitor_config(
    state: State<'_, PortWatcherState>,
    enabled: bool,
    interval_secs: u64,
    alert_unsigned_listening: bool,
    alert_unusual_connections: bool,
) -> Result<PortMonitorStatus> {
    let cfg = PortMonitorConfig {
        enabled,
        interval_secs: interval_secs.clamp(5, 300),
        alert_unsigned_listening,
        alert_unusual_connections,
    };
    state.save_cfg(&cfg)?;
    if let Ok(mut g) = state.cfg.lock() {
        *g = cfg;
    }
    Ok(state.status())
}

#[tauri::command]
pub fn dismiss_port_alert(state: State<'_, PortWatcherState>, id: String) -> PortMonitorStatus {
    if let Ok(mut list) = state.alerts.lock() {
        list.retain(|a| a.id != id);
    }
    state.status()
}

#[tauri::command]
pub fn clear_port_alerts(state: State<'_, PortWatcherState>) -> PortMonitorStatus {
    if let Ok(mut list) = state.alerts.lock() {
        list.clear();
    }
    state.status()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(protocol: &'static str, addr: &str, port: u16, pid: u32) -> RawSocket {
        RawSocket { protocol, addr: addr.parse().unwrap(), port, pid }
    }

    #[test]
    fn ports_are_read_in_network_byte_order() {
        assert_eq!(port_of(0x5000), 80);
        assert_eq!(port_of(0xbb01), 443);
        let mut row = vec![0u8; 12];
        row[0..4].copy_from_slice(&[127, 0, 0, 1]);
        row[4..8].copy_from_slice(&0x3d0du32.to_le_bytes()); // 3389
        row[8..12].copy_from_slice(&77u32.to_le_bytes());
        let mut buf = 1u32.to_le_bytes().to_vec();
        buf.extend_from_slice(&row);
        let s = parse_table(&buf, 12, "UDP", |r| read_v4(r, 0, 4, 8));
        assert_eq!(s, vec![raw("UDP", "127.0.0.1", 3389, 77)]);
        assert!(parse_table(&[1, 0], 12, "UDP", |r| read_v4(r, 0, 4, 8)).is_empty(), "short buffer");
    }

    #[test]
    fn exposure_risk_and_ownership() {
        let lookup = |pid: u32| match pid {
            10 => Some(r"C:\Windows\System32\svchost.exe".to_string()),
            20 => Some(r"C:\Program Files\YeCrypt\yecrypt.exe".to_string()),
            _ => None,
        };
        let e = build(
            vec![
                raw("TCP", "127.0.0.1", 3389, 10),
                raw("TCP", "0.0.0.0", 3389, 10),
                raw("TCP", "0.0.0.0", 3389, 10),
                raw("TCP", "192.168.0.5", 8080, 20),
                raw("UDP", "::", 5353, 99),
            ],
            lookup,
            &HashMap::from([(99u32, "svchost.exe".to_string())]),
            &[],
            None,
        );
        assert_eq!(e.len(), 4, "duplicate dropped");
        assert_eq!((e[0].exposure.as_str(), e[0].port), ("all", 3389));
        assert!(e[0].risk.is_some());
        let local = e.iter().find(|x| x.exposure == "local").unwrap();
        assert!(local.risk.is_none(), "loopback is not risky");
        assert!(e.iter().find(|x| x.port == 8080).unwrap().is_yecrypt);
        assert_eq!(e.iter().find(|x| x.port == 5353).unwrap().process, "svchost.exe", "name from the snapshot");
    }

    #[test]
    fn baseline_marks_only_new_ports() {
        let lookup = |_| Some(r"C:\a\app.exe".to_string());
        let first = build(vec![raw("TCP", "0.0.0.0", 443, 1)], lookup, &HashMap::new(), &[], None);
        let b = Baseline { saved_at: "x".into(), keys: first.iter().map(key_of).collect() };
        // Same program after a restart (new PID) is not new; another port is.
        let next = build(vec![raw("TCP", "0.0.0.0", 443, 2), raw("TCP", "0.0.0.0", 4444, 2)], lookup, &HashMap::new(), &[], Some(&b));
        assert!(!next.iter().find(|x| x.port == 443).unwrap().is_new);
        assert!(next.iter().find(|x| x.port == 4444).unwrap().is_new);
    }

    #[test]
    fn connections_are_parsed_and_classified() {
        let mut r = vec![0u8; 24];
        r[0..4].copy_from_slice(&5u32.to_le_bytes());
        r[4..8].copy_from_slice(&[192, 168, 0, 10]);
        r[8..12].copy_from_slice(&0x3412u32.to_le_bytes());
        r[12..16].copy_from_slice(&[8, 8, 8, 8]);
        r[16..20].copy_from_slice(&0xbb01u32.to_le_bytes());
        r[20..24].copy_from_slice(&42u32.to_le_bytes());
        let c = conn_v4(&r).unwrap();
        assert_eq!((c.remote_port, c.pid, c.state), (443, 42, 5));
        assert_eq!(remote_kind(&c.remote), "public");
        assert_eq!(remote_kind(&"10.1.2.3".parse().unwrap()), "private");
        assert_eq!(remote_kind(&"fe80::1".parse().unwrap()), "private");
        assert_eq!(remote_kind(&"::ffff:127.0.0.1".parse().unwrap()), "loopback");
        assert_eq!(remote_kind(&"2606:4700::1111".parse().unwrap()), "public");
        let tw = RawConn { state: 11, ..c.clone() };
        let e = build_conns(vec![c, tw], |_| None, &HashMap::from([(42u32, "app.exe".to_string())]), &[]);
        assert_eq!(e.len(), 1, "time-wait dropped");
        assert_eq!((e[0].process.as_str(), e[0].state.as_str()), ("app.exe", "Established"));
    }

    #[test]
    fn windows_and_this_app_cannot_be_ended() {
        assert!(refuse_reason(4, "System", 999).is_some());
        assert!(refuse_reason(999, "anything.exe", 999).is_some(), "own pid");
        assert!(refuse_reason(1234, "LSASS.EXE", 999).is_some());
        assert!(refuse_reason(1234, "svchost.exe", 999).is_some());
        assert!(refuse_reason(1234, "Spotify.exe", 999).is_none());
        assert!(end_process(u32::MAX - 7, "nothing.exe").is_err(), "a PID that runs something else is refused");
        assert_eq!(map_status("Valid"), "signed");
        assert_eq!(map_status("NotSigned"), "unsigned");
        assert_eq!(map_status("HashMismatch"), "invalid");
    }

    fn sample() -> ReportData {
        let e = build(
            vec![raw("TCP", "0.0.0.0", 3389, 7)],
            |_| Some(r#"C:\x\<script>alert(1)</script>.exe"#.to_string()),
            &HashMap::new(),
            &[],
            None,
        );
        ReportData {
            ports: PortReport { entries: e, scanned_at: "t".into(), baseline_at: None, exposed_count: 1, risky_count: 1, new_count: 0, hidden_paths: 0 },
            conns: ConnReport { entries: vec![], scanned_at: "t".into(), public_count: 0, program_count: 0 },
            sigs: HashMap::new(),
            computer: "PC".into(),
        }
    }

    #[test]
    fn reports_escape_what_programs_control() {
        let d = sample();
        let html = render_html(&d);
        assert!(!html.contains("<script>"), "program names are escaped");
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("Remote Desktop"));
        assert_eq!(csv("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"", "formula neutralised");
        assert_eq!(csv("a\"b"), "\"a\"\"b\"");
        assert!(render_csv(&d).lines().count() == 2);
        assert!(render_json(&d).unwrap().contains("\"risky\": 1"));
        let bad = std::env::temp_dir().join("yec-port-report.exe");
        assert!(export_report(&std::env::temp_dir(), &bad).is_err(), "only report extensions");
    }

    #[cfg(windows)]
    #[test]
    fn signatures_of_real_files() {
        let sys = r"C:\Windows\System32\notepad.exe".to_string();
        let r = signatures(vec![sys.clone(), sys.clone()]).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].status, "signed", "{:?}", r[0]);
        assert!(r[0].signer.as_deref().unwrap_or("").contains("Microsoft"), "{:?}", r[0]);
        let c = scan_conns().unwrap();
        println!("connections: {} ({} public, {} programs)", c.entries.len(), c.public_count, c.program_count);
    }

    #[cfg(windows)]
    #[test]
    fn reading_the_real_tables_works() {
        let s = read_sockets().unwrap();
        assert!(s.iter().all(|x| x.protocol == "TCP" || x.protocol == "UDP"));
        let e = build(s, process_path, &process_names(), &[], None);
        for x in e.iter().filter(|x| x.exposure != "local").take(12) {
            println!("{} {}:{} {} pid={} risk={}", x.protocol, x.address, x.port, x.process, x.pid, x.risk.is_some());
        }
    }
}
