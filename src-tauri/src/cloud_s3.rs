//! S3-compatible object storage (AWS S3, Cloudflare R2, MinIO, Backblaze B2, ...).
//!
//! Requests are signed with AWS Signature Version 4, implemented here on top of SHA-256 so no
//! SDK is needed. Objects are addressed path-style: `{endpoint}/{bucket}/{prefix}{name}`.

use std::time::Duration;

use reqwest::blocking::Client;
use sha2::{Digest, Sha256};

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Key prefix ("folder"), either empty or ending in `/`.
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Object {
    pub key: String,
    pub size: u64,
    pub last_modified: String,
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    outer.finalize().into()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// RFC 3986 encoding as SigV4 wants it; `/` is kept when encoding a path.
fn uri_encode(input: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b'/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn canonical_query(query: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Builds the `Authorization` header. `headers` must be lowercase names with trimmed values.
#[allow(clippy::too_many_arguments)]
pub fn authorization(
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    method: &str,
    path: &str,
    query: &[(String, String)],
    headers: &[(String, String)],
    payload_hash: &str,
    amz_date: &str,
) -> String {
    let mut sorted = headers.to_vec();
    sorted.sort();
    let canonical_headers: String = sorted.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = sorted.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    let uri = if path.is_empty() { "/".to_string() } else { uri_encode(path, true) };
    let canonical = format!(
        "{method}\n{uri}\n{}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        canonical_query(query)
    );

    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

impl S3Config {
    pub fn from_settings(
        access_key: &str,
        secret_key: &str,
        settings: &std::collections::HashMap<String, String>,
    ) -> Result<Self> {
        let get = |k: &str| settings.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
        let (bucket, region) = (get("bucket"), get("region"));
        let mut endpoint = get("endpoint");
        if bucket.is_empty() {
            return Err(YeCryptError::InvalidKey("Enter the bucket name.".into()));
        }
        if access_key.trim().is_empty() || secret_key.trim().is_empty() {
            return Err(YeCryptError::InvalidKey("Enter the access key ID and secret access key.".into()));
        }
        if endpoint.is_empty() {
            if region.is_empty() {
                return Err(YeCryptError::InvalidKey("Enter a region or a custom endpoint.".into()));
            }
            endpoint = format!("https://s3.{region}.amazonaws.com");
        }
        if !endpoint.starts_with("https://") && !endpoint.starts_with("http://") {
            endpoint = format!("https://{endpoint}");
        }
        let endpoint = endpoint.trim_end_matches('/').to_string();
        let mut prefix = get("prefix").trim_matches('/').to_string();
        if !prefix.is_empty() {
            prefix.push('/');
        }
        Ok(Self {
            endpoint,
            region: if region.is_empty() { "auto".into() } else { region },
            bucket,
            prefix,
            access_key: access_key.trim().to_string(),
            secret_key: secret_key.trim().to_string(),
        })
    }

    /// `host[:port]` exactly as it will appear in the Host header.
    fn host(&self) -> String {
        let no_scheme = self
            .endpoint
            .strip_prefix("https://")
            .map(|h| (h, ":443"))
            .or_else(|| self.endpoint.strip_prefix("http://").map(|h| (h, ":80")))
            .unwrap_or((&self.endpoint, ""));
        no_scheme.0.strip_suffix(no_scheme.1).unwrap_or(no_scheme.0).to_string()
    }

    fn send(
        &self,
        client: &Client,
        method: reqwest::Method,
        key: Option<&str>,
        query: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<reqwest::blocking::Response> {
        let path = match key {
            Some(k) => format!("/{}/{}", self.bucket, k),
            None => format!("/{}", self.bucket),
        };
        let now = chrono::Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let payload_hash = sha256_hex(&body);
        let headers = vec![
            ("host".to_string(), self.host()),
            ("x-amz-content-sha256".to_string(), payload_hash.clone()),
            ("x-amz-date".to_string(), amz_date.clone()),
        ];
        let auth = authorization(
            &self.access_key,
            &self.secret_key,
            &self.region,
            "s3",
            method.as_str(),
            &path,
            query,
            &headers,
            &payload_hash,
            &amz_date,
        );
        let q = canonical_query(query);
        let url = format!(
            "{}{}{}{}",
            self.endpoint,
            uri_encode(&path, true),
            if q.is_empty() { "" } else { "?" },
            q
        );
        let mut req = client
            .request(method.clone(), url)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", payload_hash)
            .header("Authorization", auth);
        if method == reqwest::Method::PUT {
            req = req
                .header("Content-Type", "application/octet-stream")
                .body(crate::jobs::tracked_body(body));
        }
        req.send()
            .map_err(|e| YeCryptError::PqcError(format!("S3 request failed: {e}")))
    }

    fn client() -> Result<Client> {
        Client::builder()
            .timeout(Duration::from_secs(300))
            .build()
            .map_err(|e| YeCryptError::PqcError(format!("HTTP client error: {e}")))
    }

    fn check(resp: reqwest::blocking::Response, what: &str) -> Result<reqwest::blocking::Response> {
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status();
        let text = resp.text().unwrap_or_default();
        let code = tag_text(&text, "Code").unwrap_or_default();
        let msg = tag_text(&text, "Message").unwrap_or_default();
        Err(YeCryptError::PqcError(format!("S3 {what} failed ({status}) {code} {msg}").trim().to_string()))
    }

    pub fn put(&self, name: &str, data: Vec<u8>) -> Result<()> {
        let key = format!("{}{}", self.prefix, name);
        self.put_at_key(&key, data)
    }

    pub fn put_at_key(&self, key: &str, data: Vec<u8>) -> Result<()> {
        let resp = self.send(&Self::client()?, reqwest::Method::PUT, Some(key), &[], data)?;
        Self::check(resp, "upload").map(|_| ())
    }

    /// Generates an AWS Signature Version 4 pre-signed GET URL valid for `expires_secs` (60..=604800).
    pub fn presigned_get_url(&self, key: &str, expires_secs: u64) -> String {
        let expires = expires_secs.clamp(60, 604_800);
        let path = format!("/{}/{}", self.bucket, key.trim_start_matches('/'));
        let now = chrono::Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date = amz_date[..8].to_string();
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let credential = format!("{}/{scope}", self.access_key);

        let mut query = vec![
            ("X-Amz-Algorithm".to_string(), "AWS4-HMAC-SHA256".to_string()),
            ("X-Amz-Credential".to_string(), credential),
            ("X-Amz-Date".to_string(), amz_date),
            ("X-Amz-Expires".to_string(), expires.to_string()),
            ("X-Amz-SignedHeaders".to_string(), "host".to_string()),
        ];

        let host = self.host();
        let canonical_headers = format!("host:{host}\n");
        let uri = uri_encode(&path, true);
        let canon_q = canonical_query(&query);
        let canonical = format!(
            "GET\n{uri}\n{canon_q}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
        );

        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
            query[2].1,
            sha256_hex(canonical.as_bytes())
        );
        let k_date = hmac_sha256(format!("AWS4{}", self.secret_key).as_bytes(), date.as_bytes());
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex::encode(hmac_sha256(&k_signing, to_sign.as_bytes()));

        query.push(("X-Amz-Signature".to_string(), signature));
        format!("{}{uri}?{}", self.endpoint, canonical_query(&query))
    }

    pub fn get(&self, key: &str) -> Result<Vec<u8>> {
        let resp = self.send(&Self::client()?, reqwest::Method::GET, Some(key), &[], Vec::new())?;
        Self::check(resp, "download")?
            .bytes()
            .map(|b| b.to_vec())
            .map_err(|e| YeCryptError::PqcError(e.to_string()))
    }

    pub fn delete(&self, key: &str) -> Result<()> {
        let resp = self.send(&Self::client()?, reqwest::Method::DELETE, Some(key), &[], Vec::new())?;
        Self::check(resp, "delete").map(|_| ())
    }

    pub fn list(&self) -> Result<Vec<S3Object>> {
        let client = Self::client()?;
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..20 {
            let mut q = vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), self.prefix.clone()),
            ];
            if let Some(t) = &token {
                q.push(("continuation-token".to_string(), t.clone()));
            }
            let resp = self.send(&client, reqwest::Method::GET, None, &q, Vec::new())?;
            let xml = Self::check(resp, "listing")?
                .text()
                .map_err(|e| YeCryptError::PqcError(e.to_string()))?;
            let (objects, next) = parse_listing(&xml);
            out.extend(objects);
            match next {
                Some(t) => token = Some(t),
                None => break,
            }
        }
        Ok(out)
    }
}

fn decode_entities(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Text of the first `<tag>...</tag>` in `xml`.
fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{tag}>"))? + start;
    Some(decode_entities(&xml[start..end]))
}

/// Parses a ListObjectsV2 response into objects and the next continuation token.
pub fn parse_listing(xml: &str) -> (Vec<S3Object>, Option<String>) {
    let mut objects = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Contents>") {
        let Some(j) = rest[i..].find("</Contents>") else { break };
        let block = &rest[i..i + j];
        if let Some(key) = tag_text(block, "Key") {
            objects.push(S3Object {
                key,
                size: tag_text(block, "Size").and_then(|s| s.parse().ok()).unwrap_or(0),
                last_modified: tag_text(block, "LastModified").unwrap_or_default(),
            });
        }
        rest = &rest[i + j + "</Contents>".len()..];
    }
    let truncated = tag_text(xml, "IsTruncated").as_deref() == Some("true");
    let next = if truncated { tag_text(xml, "NextContinuationToken") } else { None };
    (objects, next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc_4231_case_1() {
        let mac = hmac_sha256(&[0x0b; 20], b"Hi There");
        assert_eq!(
            hex::encode(mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Keys longer than the block size are hashed first (RFC 4231 case 6).
        let mac = hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(
            hex::encode(mac),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn sigv4_matches_the_aws_get_vanilla_test_vector() {
        let auth = authorization(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "service",
            "GET",
            "/",
            &[],
            &[
                ("host".into(), "example.amazonaws.com".into()),
                ("x-amz-date".into(), "20150830T123600Z".into()),
            ],
            &sha256_hex(b""),
            "20150830T123600Z",
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
SignedHeaders=host;x-amz-date, \
Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn encoding_and_query_canonicalisation() {
        assert_eq!(uri_encode("/bucket/a b/c+d~.txt", true), "/bucket/a%20b/c%2Bd~.txt");
        assert_eq!(uri_encode("a/b", false), "a%2Fb");
        let q = vec![
            ("prefix".to_string(), "yec/".to_string()),
            ("list-type".to_string(), "2".to_string()),
        ];
        assert_eq!(canonical_query(&q), "list-type=2&prefix=yec%2F");
    }

    #[test]
    fn config_defaults_and_validation() {
        let mut s = std::collections::HashMap::new();
        assert!(S3Config::from_settings("ak", "sk", &s).is_err(), "bucket required");
        s.insert("bucket".into(), "vault".into());
        assert!(S3Config::from_settings("ak", "sk", &s).is_err(), "region or endpoint required");
        s.insert("region".into(), "eu-west-1".into());
        let c = S3Config::from_settings("ak", "sk", &s).unwrap();
        assert_eq!(c.endpoint, "https://s3.eu-west-1.amazonaws.com");
        assert_eq!(c.host(), "s3.eu-west-1.amazonaws.com");
        assert!(S3Config::from_settings("", "sk", &s).is_err());

        // Cloudflare R2: custom endpoint, region "auto", prefix normalised.
        let mut r2 = std::collections::HashMap::new();
        r2.insert("bucket".into(), "vault".into());
        r2.insert("endpoint".into(), "abc123.r2.cloudflarestorage.com/".into());
        r2.insert("prefix".into(), "/yecrypt".into());
        let c = S3Config::from_settings("ak", "sk", &r2).unwrap();
        assert_eq!(c.endpoint, "https://abc123.r2.cloudflarestorage.com");
        assert_eq!(c.region, "auto");
        assert_eq!(c.prefix, "yecrypt/");

        // An explicit default port must not end up in the signed Host header.
        r2.insert("endpoint".into(), "https://minio.local:443".into());
        assert_eq!(S3Config::from_settings("ak", "sk", &r2).unwrap().host(), "minio.local");
        r2.insert("endpoint".into(), "http://127.0.0.1:9000".into());
        assert_eq!(S3Config::from_settings("ak", "sk", &r2).unwrap().host(), "127.0.0.1:9000");
    }

    #[test]
    fn listing_parser_handles_entities_and_pagination() {
        let xml = "<ListBucketResult><IsTruncated>true</IsTruncated>\
<NextContinuationToken>tok&amp;1</NextContinuationToken>\
<Contents><Key>yecrypt/a&amp;b.yec-backup</Key><LastModified>2026-01-02T03:04:05.000Z</LastModified><Size>1234</Size></Contents>\
<Contents><Key>yecrypt/c.yec</Key><LastModified>2026-01-03T00:00:00.000Z</LastModified><Size>9</Size></Contents>\
</ListBucketResult>";
        let (objs, next) = parse_listing(xml);
        assert_eq!(objs.len(), 2);
        assert_eq!(objs[0].key, "yecrypt/a&b.yec-backup");
        assert_eq!(objs[0].size, 1234);
        assert_eq!(objs[1].last_modified, "2026-01-03T00:00:00.000Z");
        assert_eq!(next.as_deref(), Some("tok&1"));

        let (_, none) = parse_listing("<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>");
        assert!(none.is_none());
    }
}
