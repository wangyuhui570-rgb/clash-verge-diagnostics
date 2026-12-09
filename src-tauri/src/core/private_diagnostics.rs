use crate::{core::handle::Handle, utils::dirs};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{HashSet, VecDeque},
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::{LazyLock, OnceLock},
    time::{Duration, Instant},
};
use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt as _;
use tauri_plugin_mihomo::{MihomoExt as _, models::Connection};
use tokio::sync::Mutex;

const SAMPLE_EVERY: Duration = Duration::from_secs(2);
const EXPORT_EVERY: Duration = Duration::from_secs(60);
const MAX_ROWS: usize = 1500;
const MAX_ACTIVE: usize = 4096;
const RETENTION_HOURS: i64 = 24;

#[derive(Deserialize, Serialize)]
struct Settings {
    enabled: bool,
    folder: Option<PathBuf>,
    device: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            folder: None,
            device: nanoid::nanoid!(16, &['a', 'b', 'c', 'd', 'e', 'f', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9']),
        }
    }
}

impl Settings {
    fn file() -> anyhow::Result<PathBuf> {
        Ok(dirs::app_home_dir()?.join("private-connection-diagnostics.json"))
    }

    fn load() -> Self {
        let Some(v): Option<Self> = Self::file()
            .ok()
            .and_then(|path| fs::read(path).ok())
            .and_then(|data| serde_json::from_slice(&data).ok())
        else {
            return Self::default();
        };
        if v.device.len() != 16
            || !v.device.bytes().all(|b| b.is_ascii_hexdigit())
            || v.folder.as_ref().is_some_and(|p| !p.is_absolute())
            || (v.enabled && v.folder.is_none())
        {
            return Self::default();
        }
        v
    }

    fn export_file(&self) -> Option<PathBuf> {
        self.folder
            .as_ref()
            .map(|p| p.join(format!("clash-connections-{}.jsonl", self.device)))
    }

    fn save(&self) -> anyhow::Result<()> {
        let file = Self::file()?;
        let contents = serde_json::to_vec(self)?;
        atomic_write(&file, &contents)?;
        Ok(())
    }
}

#[derive(Serialize)]
struct LogRow {
    timestamp: DateTime<Utc>,
    host: String,
    process: Option<String>,
    network: &'static str,
    rule: &'static str,
    rule_category: Option<&'static str>,
    outbound: &'static str,
    route_id: Option<String>,
}

#[derive(Default)]
struct Runtime {
    settings: Settings,
    previous: HashSet<String>,
    primed: bool,
    rows: VecDeque<LogRow>,
    pending: bool,
    last_attempt: Option<Instant>,
    last_export: Option<DateTime<Utc>>,
    status: &'static str,
}

impl Runtime {
    fn state(&self) -> PrivateDiagnosticsStatus {
        PrivateDiagnosticsStatus {
            enabled: self.settings.enabled,
            folder: self.settings.folder.as_ref().map(|p| p.to_string_lossy().into_owned()),
            file_name: self
                .settings
                .export_file()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())),
            last_export: self
                .last_export
                .map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true)),
            status: if !self.settings.enabled {
                "off"
            } else if self.status.is_empty() {
                "waiting"
            } else {
                self.status
            }
            .into(),
        }
    }

    fn reset_observations(&mut self) {
        self.previous.clear();
        self.primed = false;
        self.rows.clear();
        self.pending = false;
        self.last_attempt = None;
        self.last_export = None;
        self.status = "";
    }

    fn ingest(&mut self, snapshot: Vec<Connection>, now: DateTime<Utc>) {
        let mut current = HashSet::new();
        for c in snapshot.into_iter().take(MAX_ACTIVE) {
            if c.id.is_empty() || c.id.len() > 96 {
                continue;
            }
            let is_new = self.primed && !self.previous.contains(&c.id);
            if is_new && current.insert(c.id.clone()) {
                if self.rows.len() >= MAX_ROWS {
                    self.rows.pop_front();
                }
                self.rows.push_back(sanitize(&c, &self.settings.device, now));
                self.pending = true;
            } else {
                current.insert(c.id);
            }
        }
        self.previous = current;
        self.primed = true;
    }

    fn export(&mut self, now: DateTime<Utc>) {
        let cutoff = now - ChronoDuration::hours(RETENTION_HOURS);
        if self.rows.front().is_some_and(|r| r.timestamp < cutoff) {
            self.rows.retain(|r| r.timestamp >= cutoff);
            self.pending = true;
        }
        if self.last_attempt.is_some_and(|last| last.elapsed() < EXPORT_EVERY) {
            return;
        }
        self.last_attempt = Some(Instant::now());
        let Some(path) = self.settings.export_file() else {
            return;
        };
        if !self.pending {
            // Do not import prior exports into a new application session.
            let stale = fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > Duration::from_secs(24 * 3600));
            if stale && fs::remove_file(&path).is_err() {
                self.status = "writeError";
            }
            return;
        }
        let saved = (|| -> anyhow::Result<()> {
            let mut data = Vec::new();
            for row in &self.rows {
                serde_json::to_writer(&mut data, row)?;
                data.push(b'\n');
            }
            atomic_write(&path, &data)?;
            Ok(())
        })();
        if saved.is_ok() {
            self.pending = false;
            self.last_export = Some(now);
            self.status = "saved";
        } else {
            self.status = "writeError";
        }
    }
}

fn atomic_write(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing export directory"))?;
    let temporary = parent.join(format!(".clash-diagnostics-{}.tmp", nanoid::nanoid!()));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let cleanup = scopeguard::guard(temporary, |p| {
        let _ = fs::remove_file(p);
    });
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);
    fs::rename(cleanup.as_path(), path)?;
    Ok(())
}

const SAFE_SERVICES: &[&str] = &[
    "anthropic.com", "antigravity.google", "akamai.steamstatic.com", "apple.com", "chatgpt.com",
    "claude.ai", "discord.com", "discordapp.com", "epicgames.com", "github.com",
    "githubusercontent.com", "google.com", "googleapis.com", "googleusercontent.com", "gstatic.com",
    "icloud.com", "live.com", "microsoft.com", "microsoftonline.com", "mzstatic.com", "oaistatic.com",
    "oaiusercontent.com", "openai.com", "reddit.com", "rockstargames.com", "steamcommunity.com",
    "steampowered.com", "steamserver.net", "steamusercontent.com", "steamuserimages-a.akamaihd.net",
    "twimg.com", "x.com", "youtube.com", "googlevideo.com", "ytimg.com",
];

fn safe_host(value: &str) -> String {
    let host = value.trim_end_matches('.').to_ascii_lowercase();
    if host.len() <= 190
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 48
                && label.as_bytes().iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
        && SAFE_SERVICES.iter().any(|suffix| {
            host == *suffix || host.strip_suffix(*suffix).is_some_and(|prefix| prefix.ends_with('.'))
        })
    {
        return host;
    }
    "[redacted]".into()
}

fn safe_process(path: &str) -> Option<String> {
    let leaf = path.rsplit(['/', '\\']).next()?;
    (!leaf.is_empty()
        && leaf.len() <= 48
        && leaf.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' ')))
    .then(|| leaf.to_owned())
}

fn sanitize(connection: &Connection, device: &str, timestamp: DateTime<Utc>) -> LogRow {
    let rule = match connection.rule.to_ascii_lowercase().as_str() {
        "geosite" => "GeoSite",
        "geoip" => "GeoIP",
        "domain" => "Domain",
        "domainsuffix" => "DomainSuffix",
        "domainregex" => "DomainRegex",
        "domainkeyword" => "DomainKeyword",
        "processname" => "ProcessName",
        "processpath" => "ProcessPath",
        "ruleset" => "RuleSet",
        "and" => "And",
        "or" => "Or",
        "match" => "Match",
        _ => "Other",
    };
    let rule_category = match connection.rule_payload.to_ascii_lowercase().as_str() {
        "cn" => Some("cn"),
        "steam" => Some("steam"),
        "steam@cn" => Some("steam@cn"),
        "microsoft@cn" => Some("microsoft@cn"),
        "apple@cn" => Some("apple@cn"),
        "googlefcm" => Some("googlefcm"),
        "geolocation-!cn" => Some("geolocation-!cn"),
        "private" => Some("private"),
        _ => None,
    };
    let outbound = if connection.chains.is_empty() {
        "unknown"
    } else if connection
        .chains
        .iter()
        .any(|s| s.eq_ignore_ascii_case("REJECT") || s.eq_ignore_ascii_case("REJECT-DROP"))
    {
        "reject"
    } else if connection.chains.iter().any(|s| s.eq_ignore_ascii_case("DIRECT")) {
        "direct"
    } else {
        "proxy"
    };
    let route_id = (outbound == "proxy").then(|| {
        let mut digest = Sha256::new();
        digest.update(device.as_bytes());
        for c in &connection.chains {
            digest.update(c.as_bytes());
            digest.update([0]);
        }
        digest.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect()
    });
    let network = match connection.metadata.network.as_str() {
        "tcp" => "tcp",
        "udp" => "udp",
        _ => "other",
    };
    LogRow {
        timestamp,
        host: safe_host(&connection.metadata.host),
        process: safe_process(&connection.metadata.process).or_else(|| safe_process(&connection.metadata.process_path)),
        network,
        rule,
        rule_category,
        outbound,
        route_id,
    }
}

static RUNTIME: LazyLock<Mutex<Runtime>> = LazyLock::new(|| {
    Mutex::new(Runtime {
        settings: Settings::load(),
        ..Runtime::default()
    })
});
static STARTED: OnceLock<()> = OnceLock::new();

pub fn start(app: AppHandle) {
    STARTED.get_or_init(|| {
        tauri::async_runtime::spawn(async move {
            let mut clock = tokio::time::interval(SAMPLE_EVERY);
            clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                clock.tick().await;
                if Handle::global().is_exiting() {
                    return;
                }
                let mut state = RUNTIME.lock().await;
                if !state.settings.enabled {
                    continue;
                }
                let now = Utc::now();
                match tokio::time::timeout(Duration::from_millis(1200), app.mihomo().get_connections()).await {
                    Ok(Ok(snapshot)) => {
                        if let Some(connections) = snapshot.connections {
                            state.ingest(connections, now);
                        }
                        if state.status != "writeError" {
                            state.status = "sampling";
                        }
                    }
                    _ => state.status = "coreUnavailable",
                }
                state.export(now);
            }
        });
    });
}

#[derive(Serialize, specta::Type)]
pub struct PrivateDiagnosticsStatus {
    enabled: bool,
    folder: Option<String>,
    file_name: Option<String>,
    last_export: Option<String>,
    status: String,
}

#[tauri::command]
#[specta::specta]
pub async fn get_private_diagnostics_status() -> PrivateDiagnosticsStatus {
    RUNTIME.lock().await.state()
}

#[tauri::command]
#[specta::specta]
pub async fn choose_private_diagnostics_folder(app: AppHandle) -> Result<PrivateDiagnosticsStatus, String> {
    let (send, receive) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("Choose a private diagnostics folder")
        .pick_folder(move |p| {
            let _ = send.send(p);
        });
    let folder = receive.await.map_err(|_| "Folder picker closed".to_owned())?;
    let Some(folder) = folder else {
        return Ok(RUNTIME.lock().await.state());
    };
    let folder = folder
        .into_path()
        .map_err(|_| "Select a local or desktop-synced folder".to_owned())?
        .canonicalize()
        .map_err(|_| "Folder unavailable".to_owned())?;
    if !folder.is_dir() {
        return Err("Folder unavailable".into());
    }
    let mut runtime = RUNTIME.lock().await;
    let previous = runtime.settings.folder.replace(folder);
    let enabled = std::mem::replace(&mut runtime.settings.enabled, false);
    if runtime.settings.save().is_err() {
        runtime.settings.folder = previous;
        runtime.settings.enabled = enabled;
        return Err("Could not save private diagnostics settings".into());
    }
    runtime.reset_observations();
    Ok(runtime.state())
}

#[tauri::command]
#[specta::specta]
pub async fn set_private_diagnostics_enabled(enabled: bool) -> Result<PrivateDiagnosticsStatus, String> {
    let mut runtime = RUNTIME.lock().await;
    if enabled && !runtime.settings.folder.as_ref().is_some_and(|p| p.is_dir()) {
        return Err("Choose a private diagnostics folder first".into());
    }
    if runtime.settings.enabled != enabled {
        let previous = std::mem::replace(&mut runtime.settings.enabled, enabled);
        if runtime.settings.save().is_err() {
            runtime.settings.enabled = previous;
            return Err("Could not save private diagnostics settings".into());
        }
        runtime.reset_observations();
    }
    Ok(runtime.state())
}

#[cfg(test)]
mod tests {
    use super::{safe_host, safe_process, sanitize};
    use chrono::Utc;
    use tauri_plugin_mihomo::models::Connection;

    #[test]
    fn private_diagnostics_omits_private_and_opaque_data() {
        for value in ["secret.home", "10.1.2.3", "100.64.0.3", "2001:db8::1", "secret.example.org", "https://openai.com/?key=secret"] {
            assert_eq!(safe_host(value), "[redacted]");
        }
        assert_eq!(safe_host("Images.SteamUserContent.COM."), "images.steamusercontent.com");
        assert_eq!(safe_process("C:\\Users\\private\\Steam\\steamwebhelper.exe").as_deref(), Some("steamwebhelper.exe"));
        let c = Connection {
            id: "private-id".into(),
            chains: vec!["private subscription label".into()],
            rule_payload: "private rule data".into(),
            ..Connection::default()
        };
        let row = sanitize(&c, "abc123", Utc::now());
        let wire = serde_json::to_string(&row).unwrap();
        assert!(!wire.contains("private-id"));
        assert!(!wire.contains("private subscription label"));
        assert!(!wire.contains("private rule data"));
        assert_eq!(row.outbound, "proxy");
    }
}
