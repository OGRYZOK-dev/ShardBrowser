//! Managed `hysteria` client bridge for `hysteria2://` (`hy2://`) proxies.
//!
//! Browsers speak SOCKS5/HTTP, not QUIC-based Hysteria2, so before a profile
//! launches or a probe runs we ensure a local `apernet/hysteria` v2 client
//! process is listening on `127.0.0.1:<port>` with `lazy: true` and SOCKS5
//! TCP+UDP relay enabled. One tunnel per unique normalized endpoint+auth+config
//! is shared across callers via a reference-counted [`Hysteria2Lease`].

use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::process::{spawn_tied, Tie};
use crate::settings;
use crate::space::proxy::{Hysteria2Config, ProxyEntry, ProxyKind};
use crate::store;

const HYSTERIA_RELEASE_API: &str =
    "https://api.github.com/repos/apernet/hysteria/releases/latest";
const HYSTERIA_FALLBACK_TAG: &str = "app/v2.14.0";

#[cfg(windows)]
const HYSTERIA_BIN_NAME: &str = "hysteria.exe";
#[cfg(not(windows))]
const HYSTERIA_BIN_NAME: &str = "hysteria";

const READINESS_TIMEOUT: Duration = Duration::from_secs(5);
const READINESS_POLL_INTERVAL: Duration = Duration::from_millis(25);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);

/// Availability of the `hysteria` v2 client binary returned to the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hysteria2Status {
    pub installed: bool,
    pub path: Option<String>,
    pub version: Option<String>,
}

fn hysteria_dir() -> Result<PathBuf> {
    let dir = store::local_root()?.join("hysteria2");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn hysteria_run_dir() -> Result<PathBuf> {
    let dir = hysteria_dir()?.join("run");
    std::fs::create_dir_all(&dir)?;
    lock_dir_to_current_user(&dir);
    Ok(dir)
}

#[cfg(unix)]
fn lock_dir_to_current_user(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
}

#[cfg(windows)]
fn lock_dir_to_current_user(dir: &Path) {
    use std::os::windows::process::CommandExt;
    static USER_SID: OnceLock<Option<String>> = OnceLock::new();
    let sid = USER_SID.get_or_init(|| {
        let out = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .creation_flags(0x08000000)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        let line = String::from_utf8_lossy(&out.stdout);
        let sid_part = line.trim().rsplit(',').next()?.trim().trim_matches('"');
        (sid_part.starts_with("S-") && !sid_part.contains(' ')).then(|| format!("*{sid_part}"))
    });
    if let Some(sid) = sid {
        let grant = format!("{sid}:(OI)(CI)F");
        let _ = std::process::Command::new("icacls")
            .arg(dir)
            .args(["/inheritance:r", "/grant:r", &grant])
            .creation_flags(0x08000000)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn default_hysteria_bin() -> Result<PathBuf> {
    Ok(hysteria_dir()?.join(HYSTERIA_BIN_NAME))
}

fn configured_hysteria_path(override_path: Option<&str>) -> Option<PathBuf> {
    let raw = match override_path {
        Some(v) => v.trim().to_string(),
        None => settings::load()
            .ok()
            .and_then(|s| s.hysteria_path)
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
    };
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(raw);
    if p.is_dir() {
        Some(p.join(HYSTERIA_BIN_NAME))
    } else {
        Some(p)
    }
}

/// Find an already-installed `hysteria` binary (settings override -> managed dir).
pub fn resolve_existing_hysteria() -> Option<PathBuf> {
    resolve_existing_hysteria_with(None)
}

/// Like [`resolve_existing_hysteria`], but checks `override_path` instead of stored settings when `Some`.
pub fn resolve_existing_hysteria_with(override_path: Option<&str>) -> Option<PathBuf> {
    if let Some(custom) = configured_hysteria_path(override_path) {
        return custom.is_file().then_some(custom);
    }
    if let Ok(managed) = default_hysteria_bin() {
        if managed.is_file() {
            return Some(managed);
        }
    }
    None
}

/// Report whether `hysteria` is currently available without triggering a download.
pub fn status() -> Hysteria2Status {
    status_for(None)
}

/// Check Hysteria2 status using a caller-provided `override_path` (unsaved input in Settings).
pub fn status_for(override_path: Option<&str>) -> Hysteria2Status {
    if let Some(custom) = configured_hysteria_path(override_path) {
        if !custom.is_file() {
            return Hysteria2Status {
                installed: false,
                path: Some(custom.display().to_string()),
                version: None,
            };
        }
    }
    match resolve_existing_hysteria_with(override_path) {
        Some(path) => {
            let version = read_hysteria_version(&path);
            Hysteria2Status {
                installed: true,
                path: Some(path.display().to_string()),
                version,
            }
        }
        None => Hysteria2Status {
            installed: false,
            path: None,
            version: None,
        },
    }
}

/// Invoke `hysteria version` to extract the version label (e.g. `v2.14.0`).
pub fn read_hysteria_version(bin: &Path) -> Option<String> {
    let mut cmd = std::process::Command::new(bin);
    cmd.arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let out = cmd.output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let combined = if text.trim().is_empty() {
        String::from_utf8_lossy(&out.stderr).into_owned()
    } else {
        text.into_owned()
    };
    parse_version_output(&combined)
}

fn parse_version_output(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Version:") {
            let ver = rest.trim();
            if !ver.is_empty() {
                return Some(ver.to_string());
            }
        }
    }
    raw.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

/// GitHub release asset name matching this host OS and CPU architecture.
pub fn host_asset_name() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Ok("hysteria-windows-amd64.exe"),
        ("windows", "aarch64") => Ok("hysteria-windows-arm64.exe"),
        ("macos", "x86_64") => Ok("hysteria-darwin-amd64"),
        ("macos", "aarch64") => Ok("hysteria-darwin-arm64"),
        ("linux", "x86_64") => Ok("hysteria-linux-amd64"),
        ("linux", "aarch64") => Ok("hysteria-linux-arm64"),
        (os, arch) => bail!("Hysteria2 auto-download is not supported on {os}/{arch}"),
    }
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

fn github_client(timeout: Duration) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(concat!("ShardBrowser/", env!("CARGO_PKG_VERSION")))
        .timeout(timeout)
        .no_proxy()
        .build()
        .context("build HTTP client for Hysteria2 download")
}

/// Parse SHA-256 hex digest for `asset_name` from `hashes.txt` (`<hex>  build/<asset>`).
pub fn parse_hashes_txt(body: &str, asset_name: &str) -> Option<String> {
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(path_part) = parts.next() else {
            continue;
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let file = path_part.trim_start_matches('*');
        let base = file.rsplit(['/', '\\']).next().unwrap_or(file);
        if base == asset_name {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

async fn resolve_download_spec(
    client: &reqwest::Client,
    asset_name: &str,
) -> Result<(String, String)> {
    let mut download_url = format!(
        "https://github.com/apernet/hysteria/releases/download/{HYSTERIA_FALLBACK_TAG}/{asset_name}"
    );
    let mut hashes_url = format!(
        "https://github.com/apernet/hysteria/releases/download/{HYSTERIA_FALLBACK_TAG}/hashes.txt"
    );
    let mut expected_sha256: Option<String> = None;

    if let Ok(resp) = client.get(HYSTERIA_RELEASE_API).send().await {
        if resp.status().is_success() {
            if let Ok(release) = resp.json::<GithubRelease>().await {
                if let Some(asset) = release.assets.iter().find(|a| a.name == asset_name) {
                    download_url = asset.browser_download_url.clone();
                    if let Some(d) = asset.digest.as_deref() {
                        if let Some(hex) = d.strip_prefix("sha256:") {
                            let clean = hex.trim().to_ascii_lowercase();
                            if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                                expected_sha256 = Some(clean);
                            }
                        }
                    }
                    if let Some(h) = release.assets.iter().find(|a| a.name == "hashes.txt") {
                        hashes_url = h.browser_download_url.clone();
                    } else if !release.tag_name.is_empty() {
                        hashes_url = format!(
                            "https://github.com/apernet/hysteria/releases/download/{}/hashes.txt",
                            release.tag_name
                        );
                    }
                }
            }
        }
    }

    if expected_sha256.is_none() {
        let hashes_resp = client
            .get(&hashes_url)
            .send()
            .await
            .with_context(|| format!("fetch Hysteria2 checksums from {hashes_url}"))?;
        if !hashes_resp.status().is_success() {
            bail!(
                "Failed to fetch Hysteria2 checksums from {hashes_url} (HTTP {})",
                hashes_resp.status()
            );
        }
        let body = hashes_resp.text().await?;
        expected_sha256 = Some(parse_hashes_txt(&body, asset_name).with_context(|| {
            format!("Checksum for {asset_name} missing from {hashes_url}")
        })?);
    }

    Ok((download_url, expected_sha256.expect("checked above")))
}

/// Ensure the managed `hysteria` v2 binary is present, downloading and SHA-256 verifying it if needed.
pub async fn ensure_hysteria_binary() -> Result<PathBuf> {
    if let Some(custom) = configured_hysteria_path(None) {
        if !custom.is_file() {
            bail!(
                "Configured Hysteria2 binary was not found at {}",
                custom.display()
            );
        }
        return Ok(custom);
    }
    if let Some(existing) = resolve_existing_hysteria() {
        return Ok(existing);
    }

    static DOWNLOAD_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    let _guard = DOWNLOAD_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;

    if let Some(custom) = configured_hysteria_path(None) {
        if !custom.is_file() {
            bail!(
                "Configured Hysteria2 binary was not found at {}",
                custom.display()
            );
        }
        return Ok(custom);
    }
    if let Some(existing) = resolve_existing_hysteria() {
        return Ok(existing);
    }

    let asset_name = host_asset_name()?;
    let client = github_client(DOWNLOAD_TIMEOUT)?;
    let (download_url, expected_sha256) = resolve_download_spec(&client, asset_name).await?;

    let resp = client
        .get(&download_url)
        .send()
        .await
        .with_context(|| format!("download Hysteria2 from {download_url}"))?;
    if !resp.status().is_success() {
        bail!(
            "Failed to download Hysteria2 from {download_url} (HTTP {})",
            resp.status()
        );
    }

    let dest = default_hysteria_bin()?;
    let staging = dest.with_extension("download");
    let _ = std::fs::remove_file(&staging);

    let result: Result<()> = async {
        let bytes = resp.bytes().await.context("read Hysteria2 download body")?;
        let actual_sha256_bytes = Sha256::digest(&bytes);
        let mut out = std::fs::File::create(&staging)
            .with_context(|| format!("create staging file {}", staging.display()))?;
        out.write_all(&bytes)?;
        out.sync_all()?;
        drop(out);
        let actual_sha256: String = actual_sha256_bytes.iter().map(|b| format!("{b:02x}")).collect();
        if actual_sha256 != expected_sha256 {
            bail!(
                "SHA-256 mismatch for {asset_name}: expected {expected_sha256}, got {actual_sha256}"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))?;
        }

        if dest.exists() {
            let backup = dest.with_extension("old");
            let _ = std::fs::remove_file(&backup);
            if std::fs::rename(&dest, &backup).is_ok() {
                if let Err(e) = std::fs::rename(&staging, &dest) {
                    let _ = std::fs::rename(&backup, &dest);
                    return Err(e.into());
                }
                let _ = std::fs::remove_file(&backup);
            } else {
                std::fs::remove_file(&dest)?;
                std::fs::rename(&staging, &dest)?;
            }
        } else {
            std::fs::rename(&staging, &dest)?;
        }
        Ok(())
    }
    .await;

    if let Err(e) = result {
        let _ = std::fs::remove_file(&staging);
        return Err(e);
    }

    Ok(dest)
}

fn format_host_port(host: &str, port_spec: &str) -> String {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.contains(':') {
        format!("[{trimmed}]:{port_spec}")
    } else {
        format!("{trimmed}:{port_spec}")
    }
}

fn format_auth(entry: &ProxyEntry) -> Option<String> {
    match (entry.username.is_empty(), entry.password.is_empty()) {
        (true, true) => None,
        (true, false) => Some(entry.password.clone()),
        (false, true) => Some(entry.username.clone()),
        (false, false) => Some(format!("{}:{}", entry.username, entry.password)),
    }
}

/// Normalize bare integer bandwidth strings (`"100"` -> `"100 mbps"`) and pass explicit units through.
pub(crate) fn normalize_bandwidth_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        format!("{trimmed} mbps")
    } else {
        trimmed.to_string()
    }
}

fn parse_go_duration_seconds(raw: &str) -> Option<f64> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut total = 0.0f64;
    if bytes.is_empty() {
        return None;
    }
    while i < bytes.len() {
        let num_start = i;
        let mut saw_digit = false;
        let mut saw_dot = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() {
                saw_digit = true;
                i += 1;
            } else if b == b'.' && !saw_dot {
                saw_dot = true;
                i += 1;
            } else {
                break;
            }
        }
        if !saw_digit {
            return None;
        }
        let num: f64 = raw[num_start..i].parse().ok()?;
        if !num.is_finite() {
            return None;
        }
        let rest = &raw[i..];
        let (unit_len, mult) = if rest.starts_with("ns") {
            (2, 1e-9)
        } else if rest.starts_with("us") || rest.starts_with("µs") || rest.starts_with("μs") {
            let ul = if rest.starts_with("us") { 2 } else { 3 };
            (ul, 1e-6)
        } else if rest.starts_with("ms") {
            (2, 1e-3)
        } else if rest.starts_with('s') {
            (1, 1.0)
        } else if rest.starts_with('m') {
            (1, 60.0)
        } else if rest.starts_with('h') {
            (1, 3600.0)
        } else {
            return None;
        };
        total += num * mult;
        i += unit_len;
    }
    Some(total)
}

/// Normalize bare integer duration strings (`"30"` -> `"30s"`) and enforce Go duration >= 5s.
pub(crate) fn normalize_hop_interval(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let normalized = if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        format!("{trimmed}s")
    } else {
        trimmed.to_string()
    };
    let secs = parse_go_duration_seconds(&normalized)
        .with_context(|| format!("Invalid Hysteria2 hopInterval '{normalized}'"))?;
    if secs < 5.0 {
        bail!("Hysteria2 hopInterval must be at least 5s (got {normalized})");
    }
    Ok(normalized)
}

/// Build the official `hysteria client` JSON configuration for a [`ProxyEntry`] listening on `listen_port`.
pub fn build_hysteria2_config(entry: &ProxyEntry, listen_port: u16) -> Result<Value> {
    if !matches!(entry.kind, ProxyKind::Hysteria2) {
        bail!("Proxy '{}' is not a Hysteria2 entry", entry.name);
    }
    let host = entry.host.trim();
    if host.is_empty() {
        bail!("Hysteria2 proxy '{}' has an empty server host", entry.name);
    }

    let cfg = entry.hysteria2.clone().unwrap_or_default().normalized();
    let server = if !cfg.mport.is_empty() {
        crate::space::proxy::parse_hy2_port_spec(&cfg.mport)
            .with_context(|| format!("Invalid Hysteria2 port range '{}'", cfg.mport))?;
        format_host_port(host, &cfg.mport)
    } else {
        if entry.port == 0 {
            bail!("Hysteria2 proxy '{}' has an invalid port 0", entry.name);
        }
        format_host_port(host, &entry.port.to_string())
    };

    let mut root = Map::new();
    root.insert("server".to_string(), json!(server));

    if let Some(auth) = format_auth(entry) {
        root.insert("auth".to_string(), json!(auth));
    }

    let mut tls = Map::new();
    if !cfg.sni.is_empty() {
        tls.insert("sni".to_string(), json!(cfg.sni));
    }
    if cfg.insecure {
        tls.insert("insecure".to_string(), json!(true));
    }
    if !cfg.pin_sha256.is_empty() {
        tls.insert("pinSHA256".to_string(), json!(cfg.pin_sha256));
    }
    if !tls.is_empty() {
        root.insert("tls".to_string(), Value::Object(tls));
    }

    if !cfg.obfs.is_empty() {
        if cfg.obfs.eq_ignore_ascii_case("salamander") {
            if cfg.obfs_password.is_empty() {
                bail!("Hysteria2 Salamander obfuscation requires obfs-password");
            }
            root.insert(
                "obfs".to_string(),
                json!({
                    "type": "salamander",
                    "salamander": {
                        "password": cfg.obfs_password,
                    }
                }),
            );
        } else {
            bail!("Unsupported Hysteria2 obfs type '{}'", cfg.obfs);
        }
    }

    let mut bandwidth = Map::new();
    if !cfg.up.is_empty() {
        bandwidth.insert("up".to_string(), json!(normalize_bandwidth_value(&cfg.up)));
    }
    if !cfg.down.is_empty() {
        bandwidth.insert(
            "down".to_string(),
            json!(normalize_bandwidth_value(&cfg.down)),
        );
    }
    if !bandwidth.is_empty() {
        root.insert("bandwidth".to_string(), Value::Object(bandwidth));
    }

    if !cfg.hop_interval.is_empty() {
        let interval = normalize_hop_interval(&cfg.hop_interval)?;
        root.insert(
            "transport".to_string(),
            json!({
                "type": "udp",
                "udp": {
                    "hopInterval": interval,
                }
            }),
        );
    }

    if cfg.fast_open {
        root.insert("fastOpen".to_string(), json!(true));
    }

    // Start the local SOCKS5 TCP+UDP listener immediately without blocking on initial handshake.
    root.insert("lazy".to_string(), json!(true));
    root.insert(
        "socks5".to_string(),
        json!({
            "listen": format!("127.0.0.1:{listen_port}"),
            "disableUDP": false,
        }),
    );

    Ok(Value::Object(root))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TunnelKey {
    host: String,
    port: u16,
    username: String,
    password: String,
    config: Hysteria2Config,
}

impl TunnelKey {
    fn from_entry(entry: &ProxyEntry) -> Self {
        Self {
            host: entry.host.trim().to_ascii_lowercase(),
            port: entry.port,
            username: entry.username.clone(),
            password: entry.password.clone(),
            config: entry.hysteria2.clone().unwrap_or_default().normalized(),
        }
    }
}

struct Hysteria2Tunnel {
    addr: SocketAddr,
    child: tokio::process::Child,
    _tie: Tie,
    config_path: PathBuf,
    refs: Arc<AtomicUsize>,
    _stderr_tail: Arc<Mutex<String>>,
}

fn terminate_and_unlink(child: &mut tokio::process::Child, config_path: &Path) {
    let pid = child.id();
    let _ = child.start_kill();
    if let Some(pid) = pid {
        force_kill_tree(pid);
    }
    for _ in 0..20 {
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = std::fs::remove_file(config_path);
}

impl Hysteria2Tunnel {
    fn kill_and_cleanup(&mut self) {
        terminate_and_unlink(&mut self.child, &self.config_path);
    }
}

impl Drop for Hysteria2Tunnel {
    fn drop(&mut self) {
        self.kill_and_cleanup();
    }
}

#[cfg(windows)]
fn force_kill_tree(pid: u32) {
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .creation_flags(0x08000000)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(unix)]
fn force_kill_tree(pid: u32) {
    // SAFETY: `pid` came from an active child spawned by this process.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
}

#[cfg(not(any(windows, unix)))]
fn force_kill_tree(_pid: u32) {}

struct Inner {
    tunnels: Mutex<HashMap<TunnelKey, Hysteria2Tunnel>>,
    start_lock: tokio::sync::Mutex<()>,
    shutdown_epoch: AtomicU64,
}

/// Process-wide pool of shared `hysteria` SOCKS5 tunnels.
pub struct Hysteria2Manager {
    inner: Arc<Inner>,
}

impl Default for Hysteria2Manager {
    fn default() -> Self {
        Self::new()
    }
}

impl Hysteria2Manager {
    pub fn new() -> Self {
        cleanup_run_dir();
        Self {
            inner: Arc::new(Inner {
                tunnels: Mutex::new(HashMap::new()),
                start_lock: tokio::sync::Mutex::new(()),
                shutdown_epoch: AtomicU64::new(0),
            }),
        }
    }

    pub fn shared() -> &'static Hysteria2Manager {
        static MANAGER: OnceLock<Hysteria2Manager> = OnceLock::new();
        MANAGER.get_or_init(Hysteria2Manager::new)
    }

    /// Acquire or reuse a shared local SOCKS5 tunnel for `entry` using the default `hysteria` binary.
    pub async fn acquire(&self, entry: &ProxyEntry) -> Result<Hysteria2Lease> {
        let bin = ensure_hysteria_binary().await?;
        self.acquire_with_binary(entry, &bin).await
    }

    /// Acquire or reuse a shared local SOCKS5 tunnel using an explicit `hysteria` binary path.
    pub async fn acquire_with_binary(
        &self,
        entry: &ProxyEntry,
        hysteria_bin: &Path,
    ) -> Result<Hysteria2Lease> {
        if !matches!(entry.kind, ProxyKind::Hysteria2) {
            bail!("Proxy '{}' is not a Hysteria2 entry", entry.name);
        }
        let key = TunnelKey::from_entry(entry);

        if let Some(lease) = self.try_reuse(&key) {
            return Ok(lease);
        }

        let _guard = self.inner.start_lock.lock().await;
        if let Some(lease) = self.try_reuse(&key) {
            return Ok(lease);
        }
        let start_epoch = self.inner.shutdown_epoch.load(Ordering::SeqCst);

        let tunnel = start_tunnel(entry, hysteria_bin).await?;
        if self.inner.shutdown_epoch.load(Ordering::SeqCst) != start_epoch {
            drop(tunnel);
            bail!("Launcher is shutting down");
        }

        let addr = tunnel.addr;
        let refs = Arc::clone(&tunnel.refs);
        {
            let mut g = self
                .inner
                .tunnels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            g.insert(key.clone(), tunnel);
        }

        Ok(Hysteria2Lease {
            key,
            addr,
            refs,
            inner: Arc::clone(&self.inner),
        })
    }

    fn try_reuse(&self, key: &TunnelKey) -> Option<Hysteria2Lease> {
        let mut g = self
            .inner
            .tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dead = if let Some(tunnel) = g.get_mut(key) {
            match tunnel.child.try_wait() {
                Ok(None) => false,
                Ok(Some(_)) | Err(_) => true,
            }
        } else {
            return None;
        };
        if dead {
            if let Some(mut tunnel) = g.remove(key) {
                tunnel.kill_and_cleanup();
            }
            return None;
        }
        let tunnel = g.get(key)?;
        tunnel.refs.fetch_add(1, Ordering::SeqCst);
        Some(Hysteria2Lease {
            key: key.clone(),
            addr: tunnel.addr,
            refs: Arc::clone(&tunnel.refs),
            inner: Arc::clone(&self.inner),
        })
    }

    /// Kill every active Hysteria2 process and delete any leftover ephemeral configs.
    pub fn shutdown_all(&self) {
        self.inner.shutdown_epoch.fetch_add(1, Ordering::SeqCst);
        let drained: Vec<Hysteria2Tunnel> = {
            let mut g = self
                .inner
                .tunnels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            g.drain().map(|(_, t)| t).collect()
        };
        for mut t in drained {
            t.kill_and_cleanup();
        }
        cleanup_run_dir();
    }
}

fn cleanup_run_dir() {
    if let Ok(dir) = hysteria_run_dir() {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("json") {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }
}

fn pick_ephemeral_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .context("allocate ephemeral port for Hysteria2 local SOCKS5")?;
    Ok(listener.local_addr()?.port())
}

fn write_ephemeral_config(config: &Value) -> Result<PathBuf> {
    let dir = hysteria_run_dir()?;
    let path = dir.join(format!("hy2-{}.json", uuid::Uuid::new_v4().simple()));
    let json_bytes = serde_json::to_vec_pretty(config)?;

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;

    file.write_all(&json_bytes)?;
    file.sync_all()?;
    Ok(path)
}

struct PendingTunnel {
    child: Option<tokio::process::Child>,
    tie: Option<Tie>,
    config_path: Option<PathBuf>,
}

impl PendingTunnel {
    fn arm(child: tokio::process::Child, tie: Tie, config_path: PathBuf) -> Self {
        Self {
            child: Some(child),
            tie: Some(tie),
            config_path: Some(config_path),
        }
    }

    fn disarm(mut self) -> (tokio::process::Child, Tie, PathBuf) {
        let child = self.child.take().expect("child present");
        let tie = self.tie.take().expect("tie present");
        let config_path = self.config_path.take().expect("config_path present");
        (child, tie, config_path)
    }
}

impl Drop for PendingTunnel {
    fn drop(&mut self) {
        if let (Some(mut child), Some(path)) = (self.child.take(), self.config_path.take()) {
            terminate_and_unlink(&mut child, &path);
        } else if let Some(path) = self.config_path.take() {
            let _ = std::fs::remove_file(path);
        }
        self.tie.take();
    }
}

async fn probe_socks5_ready(addr: SocketAddr) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let check = async {
        let mut stream = tokio::net::TcpStream::connect(addr).await.ok()?;
        stream.write_all(&[0x05, 0x01, 0x00]).await.ok()?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await.ok()?;
        (resp == [0x05, 0x00]).then_some(())
    };
    tokio::time::timeout(Duration::from_millis(250), check)
        .await
        .ok()
        .flatten()
        .is_some()
}

fn log_redacted_stderr(prefix: &str, stderr_tail: &Mutex<String>, config_path: &Path) {
    let raw = stderr_tail
        .lock()
        .map(|g| g.trim().to_string())
        .unwrap_or_default();
    if !raw.is_empty() {
        let redacted = raw.replace(&config_path.display().to_string(), "<config>");
        eprintln!("[hysteria2] {prefix}: {redacted}");
    }
}

async fn start_tunnel(entry: &ProxyEntry, hysteria_bin: &Path) -> Result<Hysteria2Tunnel> {
    let port = pick_ephemeral_port()?;
    let addr = SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port);
    let config = build_hysteria2_config(entry, port)?;
    let config_path = write_ephemeral_config(&config)?;

    let mut cmd = tokio::process::Command::new(hysteria_bin);
    cmd.args(["client", "-c"])
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let (mut child, tie) = match spawn_tied(cmd).await {
        Ok(spawned) => spawned,
        Err(e) => {
            let _ = std::fs::remove_file(&config_path);
            return Err(e).with_context(|| {
                format!(
                    "spawn Hysteria2 binary {} for '{}'",
                    hysteria_bin.display(),
                    entry.name
                )
            });
        }
    };

    let stderr_tail = Arc::new(Mutex::new(String::new()));
    if let Some(mut stderr) = child.stderr.take() {
        let tail = Arc::clone(&stderr_tail);
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 1024];
            while let Ok(n) = stderr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let chunk = String::from_utf8_lossy(&buf[..n]);
                if let Ok(mut g) = tail.lock() {
                    g.push_str(&chunk);
                    if g.len() > 4096 {
                        let trim_at = g.len() - 4096;
                        let safe = g.ceil_char_boundary(trim_at);
                        g.drain(..safe);
                    }
                }
            }
        });
    }

    let mut pending = PendingTunnel::arm(child, tie, config_path);
    let deadline = Instant::now() + READINESS_TIMEOUT;
    loop {
        if let Ok(Some(status)) = pending.child.as_mut().expect("child").try_wait() {
            tokio::time::sleep(Duration::from_millis(30)).await;
            if let Some(path) = pending.config_path.as_deref() {
                log_redacted_stderr("exited during startup", &stderr_tail, path);
            }
            bail!("Hysteria2 exited during startup ({status})");
        }
        if probe_socks5_ready(addr).await
            && pending
                .child
                .as_mut()
                .expect("child")
                .try_wait()
                .ok()
                .flatten()
                .is_none()
        {
            let (child, tie, config_path) = pending.disarm();
            return Ok(Hysteria2Tunnel {
                addr,
                child,
                _tie: tie,
                config_path,
                refs: Arc::new(AtomicUsize::new(1)),
                _stderr_tail: stderr_tail,
            });
        }
        if Instant::now() >= deadline {
            if let Some(path) = pending.config_path.as_deref() {
                log_redacted_stderr("startup readiness timed out", &stderr_tail, path);
            }
            bail!(
                "Hysteria2 did not open local SOCKS5 port {} within {}s",
                addr,
                READINESS_TIMEOUT.as_secs()
            );
        }
        tokio::time::sleep(READINESS_POLL_INTERVAL).await;
    }
}

/// Reference-counted handle keeping a Hysteria2 local SOCKS5 tunnel alive.
pub struct Hysteria2Lease {
    key: TunnelKey,
    addr: SocketAddr,
    refs: Arc<AtomicUsize>,
    inner: Arc<Inner>,
}

impl Hysteria2Lease {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn proxy_server_arg(&self) -> String {
        format!("socks5://{}:{}", self.addr.ip(), self.addr.port())
    }

    pub fn local_socks5(&self) -> ProxyEntry {
        ProxyEntry {
            id: String::new(),
            name: format!("hysteria2-bridge-{}", self.addr.port()),
            kind: ProxyKind::Socks5,
            host: self.addr.ip().to_string(),
            port: self.addr.port(),
            username: String::new(),
            password: String::new(),
            country: String::new(),
            notes: String::new(),
            vless: None,
            hysteria2: None,
            subscription_id: None,
        }
    }
}

impl Drop for Hysteria2Lease {
    fn drop(&mut self) {
        let prev = self.refs.fetch_sub(1, Ordering::SeqCst);
        if prev != 1 {
            return;
        }
        let mut removed = None;
        {
            let mut g = self
                .inner
                .tunnels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(t) = g.get(&self.key) {
                if Arc::ptr_eq(&t.refs, &self.refs) && t.refs.load(Ordering::SeqCst) == 0 {
                    removed = g.remove(&self.key);
                }
            }
        }
        if let Some(mut tunnel) = removed {
            tunnel.kill_and_cleanup();
        }
    }
}

/// Acquire a lease from the global [`Hysteria2Manager`].
pub async fn acquire(entry: &ProxyEntry) -> Result<Hysteria2Lease> {
    Hysteria2Manager::shared().acquire(entry).await
}

/// Shut down every active Hysteria2 bridge on launcher exit.
pub fn shutdown_all() {
    Hysteria2Manager::shared().shutdown_all();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hy2_entry() -> ProxyEntry {
        ProxyEntry {
            id: "hy-1".into(),
            name: "NL Hysteria2".into(),
            kind: ProxyKind::Hysteria2,
            host: "nl.example.net".into(),
            port: 443,
            username: String::new(),
            password: "secret-password".into(),
            country: "NL".into(),
            notes: String::new(),
            vless: None,
            hysteria2: Some(Hysteria2Config {
                sni: "cdn.example.net".into(),
                insecure: true,
                pin_sha256: String::new(),
                obfs: "salamander".into(),
                obfs_password: "obfs-secret".into(),
                mport: "20000-30000".into(),
                up: "50".into(),
                down: "200 mbps".into(),
                hop_interval: "30".into(),
                fast_open: true,
            }),
            subscription_id: None,
        }
    }

    #[test]
    fn parse_hashes_txt_matches_target_asset() {
        let body = "\
52bcd3199cb9f8e504f1b15cc0652d79b1d56130f496bf64aeec38df5a28c9d4  build/hysteria-android-386
6ee18e99f826670a249ad20400c536900cb6fb5369237e30768df9032ac92d80  build/hysteria-windows-amd64.exe
";
        assert_eq!(
            parse_hashes_txt(body, "hysteria-windows-amd64.exe").as_deref(),
            Some("6ee18e99f826670a249ad20400c536900cb6fb5369237e30768df9032ac92d80")
        );
        assert_eq!(parse_hashes_txt(body, "missing-asset"), None);
    }

    #[test]
    fn build_hysteria2_config_formats_all_fields() {
        let entry = sample_hy2_entry();
        let cfg = build_hysteria2_config(&entry, 19001).expect("build config");
        assert_eq!(cfg["server"], "nl.example.net:20000-30000");
        assert_eq!(cfg["auth"], "secret-password");
        assert_eq!(cfg["tls"]["sni"], "cdn.example.net");
        assert_eq!(cfg["tls"]["insecure"], true);
        assert_eq!(cfg["obfs"]["type"], "salamander");
        assert_eq!(cfg["obfs"]["salamander"]["password"], "obfs-secret");
        assert_eq!(cfg["bandwidth"]["up"], "50 mbps");
        assert_eq!(cfg["bandwidth"]["down"], "200 mbps");
        assert_eq!(cfg["transport"]["type"], "udp");
        assert_eq!(cfg["transport"]["udp"]["hopInterval"], "30s");
        assert_eq!(cfg["fastOpen"], true);
        assert_eq!(cfg["lazy"], true);
        assert_eq!(cfg["socks5"]["listen"], "127.0.0.1:19001");
        assert_eq!(cfg["socks5"]["disableUDP"], false);
    }

    #[test]
    fn build_hysteria2_config_handles_ipv6_and_userpass_and_rejects_short_hop() {
        let mut entry = sample_hy2_entry();
        entry.host = "2001:db8::1".into();
        entry.username = "alice".into();
        entry.password = "bob".into();
        for bad in ["3s", "4.9s", "4999ms", "0.08m", "bogus"] {
            if let Some(c) = entry.hysteria2.as_mut() {
                c.mport.clear();
                c.hop_interval = bad.into();
            }
            assert!(
                build_hysteria2_config(&entry, 1080).is_err(),
                "expected {bad} to be rejected"
            );
        }
        if let Some(c) = entry.hysteria2.as_mut() {
            c.hop_interval = "5000ms".into();
        }
        assert!(build_hysteria2_config(&entry, 1080).is_ok());

        if let Some(c) = entry.hysteria2.as_mut() {
            c.mport = "30000-20000".into();
        }
        assert!(build_hysteria2_config(&entry, 1080).is_err());

        if let Some(c) = entry.hysteria2.as_mut() {
            c.mport.clear();
            c.hop_interval.clear();
        }
        let cfg = build_hysteria2_config(&entry, 1080).expect("ipv6 config");
        assert_eq!(cfg["server"], "[2001:db8::1]:443");
        assert_eq!(cfg["auth"], "alice:bob");
    }

    #[test]
    fn status_for_reports_missing_custom_binary() {
        let _root = store::test_root("hy2-status");
        let missing = _root.path.join("missing-hysteria");
        let st = status_for(Some(&missing.display().to_string()));
        assert!(!st.installed);
        assert!(st.version.is_none());
    }

    // Minimal ASN.1 DER helpers for self-signed ECDSA P-256 test certificates.
    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xff {
            vec![0x81, len as u8]
        } else {
            vec![0x82, (len >> 8) as u8, len as u8]
        }
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 3 + body.len());
        out.push(tag);
        out.extend_from_slice(&der_len(body.len()));
        out.extend_from_slice(body);
        out
    }

    fn pem_block(label: &str, der: &[u8]) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    fn generate_localhost_ecdsa_cert_and_key() -> Result<(Vec<u8>, String, String)> {
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| anyhow!("generate P-256 key: {e:?}"))?;
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .map_err(|e| anyhow!("load P-256 key: {e:?}"))?;

        let alg_id = der_tlv(
            0x30,
            &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02], // ecdsa-with-SHA256
        );
        let cn_attr = der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x04, 0x03][..],
                &der_tlv(0x0C, b"localhost"),
            ]
            .concat(),
        );
        let name = der_tlv(0x30, &der_tlv(0x31, &cn_attr));
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"200101000000Z"),
                der_tlv(0x17, b"491231235959Z"),
            ]
            .concat(),
        );
        let spki_alg = der_tlv(
            0x30,
            &[
                0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, // ecPublicKey
                0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, // prime256v1
            ],
        );
        let mut pub_bits = vec![0x00u8];
        pub_bits.extend_from_slice(key_pair.public_key().as_ref());
        let spki = der_tlv(0x30, &[spki_alg, der_tlv(0x03, &pub_bits)].concat());

        let san_seq = der_tlv(
            0x30,
            &[
                der_tlv(0x82, b"localhost"),
                der_tlv(0x87, &[127, 0, 0, 1]),
            ]
            .concat(),
        );
        let san_ext = der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x1D, 0x11][..],
                &der_tlv(0x04, &san_seq),
            ]
            .concat(),
        );
        let extensions = der_tlv(0xA3, &der_tlv(0x30, &san_ext));

        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xA0, &der_tlv(0x02, &[0x02])), // v3
                der_tlv(0x02, &[0x01]),                 // serial 1
                alg_id.clone(),
                name.clone(),
                validity,
                name,
                spki,
                extensions,
            ]
            .concat(),
        );

        let sig = key_pair
            .sign(&rng, &tbs)
            .map_err(|e| anyhow!("sign cert: {e:?}"))?;
        let mut sig_bits = vec![0x00u8];
        sig_bits.extend_from_slice(sig.as_ref());
        let cert_der = der_tlv(
            0x30,
            &[tbs, alg_id, der_tlv(0x03, &sig_bits)].concat(),
        );

        Ok((
            cert_der.clone(),
            pem_block("CERTIFICATE", &cert_der),
            pem_block("PRIVATE KEY", pkcs8.as_ref()),
        ))
    }

    #[tokio::test]
    #[ignore = "Downloads official apernet/hysteria binary and runs live localhost QUIC TCP+UDP echo"]
    async fn live_hysteria2_tcp_and_udp_roundtrip() -> Result<()> {
        let _root = store::test_root("hy2-live");
        let bin = ensure_hysteria_binary().await?;
        let version = read_hysteria_version(&bin);
        assert!(version.is_some(), "expected hysteria version output");

        // Local TCP echo + UDP echo backends reached *through* the Hysteria2 QUIC server.
        let tcp_echo = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let tcp_echo_addr = tcp_echo.local_addr()?;
        let tcp_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut s, _)) = tcp_echo.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let udp_echo_addr = udp_echo.local_addr()?;
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            if let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        // Self-signed ECDSA P-256 cert + pinSHA256 verification test.
        let (cert_der, cert_pem, key_pem) = generate_localhost_ecdsa_cert_and_key()?;
        let cert_sha256: String = Sha256::digest(&cert_der)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");

        let cert_path = _root.path.join("cert.pem");
        let key_path = _root.path.join("key.pem");
        let server_cfg_path = _root.path.join("server.json");
        std::fs::write(&cert_path, cert_pem)?;
        std::fs::write(&key_path, key_pem)?;

        // Pick a free UDP port for the Hysteria2 QUIC server.
        let server_udp = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let server_port = server_udp.local_addr()?.port();
        drop(server_udp);

        let server_cfg = json!({
            "listen": format!("127.0.0.1:{server_port}"),
            "tls": {
                "cert": cert_path,
                "key": key_path,
            },
            "obfs": {
                "type": "salamander",
                "salamander": {
                    "password": "live-obfs-password",
                }
            },
            "auth": {
                "type": "password",
                "password": "live-auth-password",
            }
        });
        std::fs::write(&server_cfg_path, serde_json::to_vec_pretty(&server_cfg)?)?;

        let mut srv_cmd = tokio::process::Command::new(&bin);
        srv_cmd
            .args(["server", "-c"])
            .arg(&server_cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let (mut srv_child, _srv_tie) = spawn_tied(srv_cmd).await?;
        let srv_stderr = Arc::new(Mutex::new(String::new()));
        if let Some(mut stderr) = srv_child.stderr.take() {
            let tail = Arc::clone(&srv_stderr);
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 1024];
                while let Ok(n) = stderr.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut g) = tail.lock() {
                        g.push_str(&String::from_utf8_lossy(&buf[..n]));
                    }
                }
            });
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
        if let Some(status) = srv_child.try_wait()? {
            let err = srv_stderr.lock().map(|g| g.clone()).unwrap_or_default();
            bail!("hysteria test server exited early ({status}): {err}");
        }

        let entry = ProxyEntry {
            id: "hy-live".into(),
            name: "Live Hysteria2".into(),
            kind: ProxyKind::Hysteria2,
            host: "127.0.0.1".into(),
            port: server_port,
            username: String::new(),
            password: "live-auth-password".into(),
            country: "US".into(),
            notes: String::new(),
            vless: None,
            hysteria2: Some(Hysteria2Config {
                sni: "localhost".into(),
                insecure: true,
                pin_sha256: cert_sha256,
                obfs: "salamander".into(),
                obfs_password: "live-obfs-password".into(),
                mport: String::new(),
                up: "50".into(),
                down: "50".into(),
                hop_interval: String::new(),
                fast_open: true,
            }),
            subscription_id: None,
        };

        let mgr = Hysteria2Manager::new();
        let lease = mgr.acquire_with_binary(&entry, &bin).await?;

        // TCP echo over local SOCKS5 -> Hysteria2 QUIC -> loopback TCP echo server.
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut s = tokio::net::TcpStream::connect(lease.addr()).await?;
            s.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut resp = [0u8; 2];
            s.read_exact(&mut resp).await?;
            assert_eq!(resp, [0x05, 0x00]);

            let ip = match tcp_echo_addr.ip() {
                IpAddr::V4(v4) => v4.octets(),
                IpAddr::V6(_) => unreachable!(),
            };
            let p = tcp_echo_addr.port().to_be_bytes();
            let req = [0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], p[0], p[1]];
            s.write_all(&req).await?;
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).await?;
            if hdr[1] != 0x00 {
                let srv_log = srv_stderr.lock().map(|g| g.clone()).unwrap_or_default();
                let cli_log = {
                    let g = lease.inner.tunnels.lock().unwrap_or_else(|e| e.into_inner());
                    g.get(&lease.key)
                        .and_then(|t| t._stderr_tail.lock().ok().map(|s| s.clone()))
                        .unwrap_or_default()
                };
                bail!(
                    "SOCKS5 CONNECT failed with code {}\n---server stderr---\n{}\n---client stderr---\n{}",
                    hdr[1],
                    srv_log,
                    cli_log
                );
            }
            match hdr[3] {
                0x01 => {
                    let mut rest = [0u8; 6];
                    s.read_exact(&mut rest).await?;
                }
                0x04 => {
                    let mut rest = [0u8; 18];
                    s.read_exact(&mut rest).await?;
                }
                _ => {}
            }
            s.write_all(b"ping-hy2-tcp").await?;
            let mut echo = [0u8; 12];
            s.read_exact(&mut echo).await?;
            assert_eq!(&echo, b"ping-hy2-tcp");
        }

        // UDP echo over SOCKS5 UDP ASSOCIATE -> Hysteria2 QUIC -> loopback UDP echo server.
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut ctl = tokio::net::TcpStream::connect(lease.addr()).await?;
            ctl.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut m = [0u8; 2];
            ctl.read_exact(&mut m).await?;
            assert_eq!(m, [0x05, 0x00]);

            // UDP ASSOCIATE 0.0.0.0:0
            ctl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let mut hdr = [0u8; 4];
            ctl.read_exact(&mut hdr).await?;
            assert_eq!(hdr[1], 0x00, "SOCKS5 UDP ASSOCIATE failed");
            let relay_addr = match hdr[3] {
                0x01 => {
                    let mut b = [0u8; 6];
                    ctl.read_exact(&mut b).await?;
                    let mut ip = [b[0], b[1], b[2], b[3]];
                    if ip == [0, 0, 0, 0] {
                        ip = [127, 0, 0, 1];
                    }
                    SocketAddr::new(IpAddr::from(ip), u16::from_be_bytes([b[4], b[5]]))
                }
                _ => bail!("Unexpected SOCKS5 BND.ATYP {}", hdr[3]),
            };

            let udp_cli = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let ip = match udp_echo_addr.ip() {
                IpAddr::V4(v4) => v4.octets(),
                IpAddr::V6(_) => unreachable!(),
            };
            let p = udp_echo_addr.port().to_be_bytes();
            let mut pkt = vec![0x00, 0x00, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], p[0], p[1]];
            pkt.extend_from_slice(b"ping-hy2-udp");
            udp_cli.send_to(&pkt, relay_addr).await?;

            let mut recv = [0u8; 128];
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(5), udp_cli.recv_from(&mut recv)).await??;
            assert!(n >= 10 + 12);
            assert_eq!(&recv[10..n], b"ping-hy2-udp");
        }

        drop(lease);
        mgr.shutdown_all();
        let _ = srv_child.kill().await;
        let _ = tcp_task.await;
        let _ = udp_task.await;
        Ok(())
    }
}
