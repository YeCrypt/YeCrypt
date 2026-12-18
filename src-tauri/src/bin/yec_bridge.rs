//! Native messaging host for the YeCrypt browser extension.
//!
//! The browser starts this program and talks to it over stdin/stdout, one length-prefixed JSON
//! message at a time. It holds no secrets: each request is passed on to the running YeCrypt app over
//! the loopback interface, together with the token the app wrote for this session and the extension
//! ID the browser reported. If the app is closed, locked or has the feature off, it says so.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{json, Value};

const MAX_MESSAGE: usize = 1024 * 1024;
const APP_IDENTIFIER: &str = "com.yecrypt.app";

fn data_dir() -> Option<PathBuf> {
    if let Ok(d) = std::env::var("YEC_DATA_DIR") {
        return Some(PathBuf::from(d));
    }
    std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join(APP_IDENTIFIER))
}

fn failure(msg: &str) -> Value {
    json!({ "ok": false, "error": msg })
}

fn forward(origin: &str, msg: &Value) -> Value {
    let Some(dir) = data_dir() else { return failure("Could not find the YeCrypt data folder.") };
    let Ok(info) = std::fs::read_to_string(dir.join("bridge.json")) else {
        return failure("YeCrypt is not running.");
    };
    let Ok(info) = serde_json::from_str::<Value>(&info) else { return failure("YeCrypt is not running.") };
    let (Some(port), Some(token)) = (
        info.get("port").and_then(Value::as_u64),
        info.get("token").and_then(Value::as_str),
    ) else {
        return failure("YeCrypt is not running.");
    };

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port as u16));
    let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return failure("YeCrypt is not running.");
    };
    // The app may wait for a person to answer.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    // Only these fields are passed on, whatever else the page-side code sent.
    let text = |k: &str| msg.get(k).and_then(Value::as_str);
    let flag = |k: &str| msg.get(k).and_then(Value::as_bool).unwrap_or(false);
    let req = json!({
        "token": token,
        "origin": origin,
        "op": text("op").unwrap_or(""),
        "url": text("url").unwrap_or(""),
        "entryId": text("entryId"),
        "otpId": text("otpId"),
        "keyId": text("keyId"),
        "keyPass": text("keyPass"),
        "masterPass": text("masterPass"),
        "grant": text("grant"),
        "auto": flag("auto"),
        "weakOk": flag("weakOk"),
        "otpOnly": flag("otpOnly"),
        "insecureOk": flag("insecureOk"),
    });
    let mut out = req.to_string();
    out.push('\n');
    if (&stream).write_all(out.as_bytes()).is_err() {
        return failure("Could not reach YeCrypt.");
    }
    let mut line = String::new();
    if BufReader::new(&stream).read_line(&mut line).is_err() || line.is_empty() {
        return failure("YeCrypt did not answer.");
    }
    serde_json::from_str(&line).unwrap_or_else(|_| failure("Unreadable answer from YeCrypt."))
}

fn main() {
    // Chromium passes the extension origin; Firefox passes the manifest path and the extension ID.
    let args: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with("--")).collect();
    let origin = args
        .iter()
        .find(|a| a.starts_with("chrome-extension://"))
        .or(args.last())
        .cloned()
        .unwrap_or_default();

    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    loop {
        let mut len = [0u8; 4];
        if stdin.read_exact(&mut len).is_err() {
            return;
        }
        let n = u32::from_ne_bytes(len) as usize;
        if n == 0 || n > MAX_MESSAGE {
            return;
        }
        let mut body = vec![0u8; n];
        if stdin.read_exact(&mut body).is_err() {
            return;
        }
        let reply = match serde_json::from_slice::<Value>(&body) {
            Ok(msg) => forward(&origin, &msg),
            Err(_) => failure("Bad message."),
        };
        let bytes = reply.to_string().into_bytes();
        if stdout.write_all(&(bytes.len() as u32).to_ne_bytes()).is_err()
            || stdout.write_all(&bytes).is_err()
            || stdout.flush().is_err()
        {
            return;
        }
    }
}
