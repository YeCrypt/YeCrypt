//! Port Monitor: which programs on this PC accept connections, and whether the network can reach
//! them. It reads the IP Helper tables (TCP listeners, UDP sockets) with the owning process, which
//! needs no administrator rights. Without them some system processes hide their path; the port
//! and PID are still shown.
//!
//! A baseline (protocol, port, program name) can be saved so a port that opens later is marked as
//! new. It is a snapshot, not a firewall or an antivirus.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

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
