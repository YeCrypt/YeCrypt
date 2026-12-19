//! Native messaging host for the YeCrypt browser extension.
//!
//! The browser starts this program and talks to it over stdin/stdout, one length-prefixed JSON
//! message at a time. It stays alive as long as the extension keeps the port open, and it opens the
//! vault files itself (see `bridge_core`): the YeCrypt window does not need to be open, and locking
//! it does not lock the extension. Its session (passphrases, unlocked vault) lives only in this
//! process and ends on its idle timeout, on a lock request, or when the browser closes.

use std::io::{Read, Write};
use std::path::PathBuf;

use serde_json::{json, Value};
use yecrypt_lib::bridge_core::Host;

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

/// Only these fields are used, whatever else the page-side code sent.
fn clean(msg: &Value) -> Value {
    let text = |k: &str| msg.get(k).and_then(Value::as_str);
    let flag = |k: &str| msg.get(k).and_then(Value::as_bool).unwrap_or(false);
    let mut req = json!({
        "op": text("op").unwrap_or(""),
        "url": text("url").unwrap_or(""),
        "entryId": text("entryId"),
        "otpId": text("otpId"),
        "keyId": text("keyId"),
        "keyPass": text("keyPass"),
        "masterPass": text("masterPass"),
        "service": text("service"),
        "username": text("username"),
        "password": text("password"),
        "overwrite": flag("overwrite"),
        "auto": flag("auto"),
        "weakOk": flag("weakOk"),
        "otpOnly": flag("otpOnly"),
        "insecureOk": flag("insecureOk"),
    });
    for k in ["rpId", "challenge", "userHandle", "rpName"] {
        if let (Some(v), Some(o)) = (text(k), req.as_object_mut()) {
            o.insert(k.into(), json!(v));
        }
    }
    for k in ["allow", "exclude"] {
        let list: Vec<&str> = msg.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        if let Some(o) = req.as_object_mut() {
            o.insert(k.into(), json!(list));
        }
    }
    if let (Some(m), Some(o)) = (msg.get("sessionMinutes").and_then(Value::as_u64), req.as_object_mut()) {
        o.insert("sessionMinutes".into(), json!(m));
    }
    req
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

    let host = data_dir().map(Host::new);

    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    loop {
        let mut len = [0u8; 4];
        if stdin.read_exact(&mut len).is_err() {
            break;
        }
        let n = u32::from_ne_bytes(len) as usize;
        if n == 0 || n > MAX_MESSAGE {
            break;
        }
        let mut body = vec![0u8; n];
        if stdin.read_exact(&mut body).is_err() {
            break;
        }
        let reply = match (&host, serde_json::from_slice::<Value>(&body)) {
            (Some(h), Ok(msg)) => {
                let mut r = h.handle(&origin, &clean(&msg));
                // Lets the extension match the answer to its question.
                if let (Some(id), Some(o)) = (msg.get("rid").cloned(), r.as_object_mut()) {
                    o.insert("rid".into(), id);
                }
                r
            }
            (None, _) => failure("Could not find the YeCrypt data folder."),
            (_, Err(_)) => failure("Bad message."),
        };
        let bytes = reply.to_string().into_bytes();
        if stdout.write_all(&(bytes.len() as u32).to_ne_bytes()).is_err()
            || stdout.write_all(&bytes).is_err()
            || stdout.flush().is_err()
        {
            break;
        }
    }
    // The browser went away: end the session so nothing stays unlocked in memory.
    if let Some(h) = host {
        h.close();
    }
}
