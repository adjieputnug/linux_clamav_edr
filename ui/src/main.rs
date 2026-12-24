use eframe::egui;
use ksni::blocking::TrayMethods;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProtectionState {
    Protected,
    Partial,
    Stopped,
}

impl ProtectionState {
    fn label(self) -> &'static str {
        match self {
            ProtectionState::Protected => "PROTECTED",
            ProtectionState::Partial => "PARTIAL",
            ProtectionState::Stopped => "UNPROTECTED",
        }
    }
}

#[derive(Clone)]
struct EnvConfig {
    clamd_conf: String,
    clamd_sock: String,
    clamd_service: String,
    freshclam_service: String,
    clamonacc_service: String,
    watcher_service: String,
    cleanup_timer: String,
}

fn unit_exists(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["list-unit-files", unit, "--no-legend"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false)
}

fn get_unit_state(unit: &str) -> String {
    Command::new("systemctl")
        .args(["is-active", unit])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map(|o| {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if s.is_empty() {
                "inactive".to_string()
            } else {
                s
            }
        })
        .unwrap_or_else(|_| "inactive".to_string())
}

fn load_env_config() -> EnvConfig {
    let mut cfg = EnvConfig {
        clamd_conf: String::new(),
        clamd_sock: String::new(),
        clamd_service: String::new(),
        freshclam_service: String::new(),
        clamonacc_service: "clamav-clamonacc.service".to_string(),
        watcher_service: "clam-watcher.service".to_string(),
        cleanup_timer: "clam-cleanup.timer".to_string(),
    };

    if let Ok(text) = fs::read_to_string("/etc/clamav-edr.env") {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                if val.is_empty() {
                    continue;
                }
                match k.trim() {
                    "CLAMD_CONF" => cfg.clamd_conf = val,
                    "CLAMD_SOCK" => cfg.clamd_sock = val,
                    "CLAMD_SERVICE" => cfg.clamd_service = val,
                    "FRESHCLAM_SERVICE" => cfg.freshclam_service = val,
                    "CLAMONACC_SERVICE" => cfg.clamonacc_service = val,
                    "WATCHER_SERVICE" => cfg.watcher_service = val,
                    "CLEANUP_TIMER" => cfg.cleanup_timer = val,
                    _ => {}
                }
            }
        }
    }

    if cfg.clamd_conf.is_empty() {
        for c in [
            "/etc/clamd.d/scan.conf",
            "/etc/clamav/clamd.conf",
            "/etc/clamd.conf",
        ] {
            if Path::new(c).is_file() {
                cfg.clamd_conf = c.to_string();
                break;
            }
        }
    }

    if cfg.clamd_sock.is_empty() {
        for s in [
            "/run/clamd.scan/clamd.sock",
            "/run/clamav/clamd.ctl",
            "/run/clamav/clamd.sock",
        ] {
            if Path::new(s).exists() {
                cfg.clamd_sock = s.to_string();
                break;
            }
        }
        if cfg.clamd_sock.is_empty() {
            cfg.clamd_sock = "/run/clamd.scan/clamd.sock".to_string();
        }
    }

    if cfg.clamd_service.is_empty() {
        for u in ["clamd@scan.service", "clamav-daemon.service", "clamd.service"] {
            if unit_exists(u) {
                cfg.clamd_service = u.to_string();
                break;
            }
        }
        if cfg.clamd_service.is_empty() {
            cfg.clamd_service = "clamd@scan.service".to_string();
        }
    }

    if cfg.freshclam_service.is_empty() {
        for u in ["clamav-freshclam.service", "freshclam.service"] {
            if unit_exists(u) {
                cfg.freshclam_service = u.to_string();
                break;
            }
        }
        if cfg.freshclam_service.is_empty() {
            cfg.freshclam_service = "clamav-freshclam.service".to_string();
        }
    }

    cfg
}

fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

fn resolve_cmd(name: &str) -> String {
    let usr_local = PathBuf::from("/usr/local/bin").join(name);
    if usr_local.is_file() {
        return usr_local.to_string_lossy().into_owned();
    }
    let local_bin = home_dir().join(".local/bin").join(name);
    if local_bin.is_file() {
        return local_bin.to_string_lossy().into_owned();
    }
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return cand.to_string_lossy().into_owned();
            }
        }
    }
    name.to_string()
}

fn compute_protection_state(cfg: &EnvConfig) -> (ProtectionState, Vec<(&'static str, String, String)>) {
    let rows = vec![
        (
            "Signature Updater (Freshclam)",
            cfg.freshclam_service.clone(),
            get_unit_state(&cfg.freshclam_service),
        ),
        (
            "Main Scanner Engine (clamd)",
            cfg.clamd_service.clone(),
            get_unit_state(&cfg.clamd_service),
        ),
        (
            "On-Access Interceptor (fanotify)",
            cfg.clamonacc_service.clone(),
            get_unit_state(&cfg.clamonacc_service),
        ),
        (
            "Active Quarantine Watcher",
            cfg.watcher_service.clone(),
            get_unit_state(&cfg.watcher_service),
        ),
        (
            "7-Day Quarantine Cleanup",
            cfg.cleanup_timer.clone(),
            get_unit_state(&cfg.cleanup_timer),
        ),
    ];

    let core_active = [&rows[1].2, &rows[2].2, &rows[3].2]
        .iter()
        .filter(|s| s.as_str() == "active")
        .count();

    let prot = match core_active {
        3 => ProtectionState::Protected,
        1 | 2 => ProtectionState::Partial,
        _ => ProtectionState::Stopped,
    };

    (prot, rows)
}

fn dist_to_segment(px: f32, py: f32, x1: f32, y1: f32, x2: f32, y2: f32) -> f32 {
    let dx = x2 - x1;
    let dy = y2 - y1;
    let len_sq = dx * dx + dy * dy;
    let t = if len_sq > 0.0 {
        ((px - x1) * dx + (py - y1) * dy) / len_sq
    } else {
        0.0
    }
    .clamp(0.0, 1.0);
    let proj_x = x1 + t * dx;
    let proj_y = y1 + t * dy;
    ((px - proj_x).powi(2) + (py - proj_y).powi(2)).sqrt()
}

/// Generate a crisp 32x32 shield icon in RGBA8 format.
fn build_shield_rgba(state: ProtectionState) -> (u32, u32, Vec<u8>) {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];

    let (fr, fg, fb) = match state {
        ProtectionState::Protected => (34u8, 197u8, 94u8),
        ProtectionState::Partial => (245u8, 158u8, 11u8),
        ProtectionState::Stopped => (239u8, 68u8, 68u8),
    };
    let (br, bg, bb) = match state {
        ProtectionState::Protected => (20u8, 83u8, 45u8),
        ProtectionState::Partial => (120u8, 53u8, 15u8),
        ProtectionState::Stopped => (127u8, 29u8, 29u8),
    };

    for y in 0..size {
        for x in 0..size {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;

            // Shield boundary
            let in_top = py >= 2.5;
            let top_edge_y = 2.5 + ((px - 16.0).abs() / 12.0) * 4.5;
            let half_w = if py <= 18.0 {
                12.0
            } else {
                let t = ((py - 18.0) / 12.0).clamp(0.0, 1.0);
                12.0 * (1.0 - t * t)
            };

            let inside = in_top && py >= top_edge_y && (px - 16.0).abs() <= half_w && py <= 30.0;
            if !inside {
                continue;
            }

            let is_border = (px - 16.0).abs() >= half_w - 1.5
                || py <= top_edge_y + 1.5
                || py >= 28.6;

            let glyph_dist = match state {
                ProtectionState::Protected => {
                    let d1 = dist_to_segment(px, py, 10.5, 16.5, 14.5, 20.5);
                    let d2 = dist_to_segment(px, py, 14.5, 20.5, 22.0, 12.0);
                    d1.min(d2)
                }
                ProtectionState::Partial => {
                    let d1 = dist_to_segment(px, py, 16.0, 10.5, 16.0, 17.5);
                    let d2 = ((px - 16.0).powi(2) + (py - 21.5).powi(2)).sqrt();
                    d1.min(d2)
                }
                ProtectionState::Stopped => {
                    let d1 = dist_to_segment(px, py, 11.5, 12.0, 20.5, 21.0);
                    let d2 = dist_to_segment(px, py, 20.5, 12.0, 11.5, 21.0);
                    d1.min(d2)
                }
            };

            let idx = (y * size + x) * 4;
            if glyph_dist <= 1.65 {
                rgba[idx] = 255;
                rgba[idx + 1] = 255;
                rgba[idx + 2] = 255;
                rgba[idx + 3] = 255;
            } else if is_border {
                rgba[idx] = br;
                rgba[idx + 1] = bg;
                rgba[idx + 2] = bb;
                rgba[idx + 3] = 255;
            } else {
                rgba[idx] = fr;
                rgba[idx + 1] = fg;
                rgba[idx + 2] = fb;
                rgba[idx + 3] = 255;
            }
        }
    }

    (size as u32, size as u32, rgba)
}

fn build_shield_argb(state: ProtectionState) -> ksni::Icon {
    let (w, h, rgba) = build_shield_rgba(state);
    let mut argb = Vec::with_capacity(rgba.len());
    for chunk in rgba.chunks_exact(4) {
        argb.push(chunk[3]);
        argb.push(chunk[0]);
        argb.push(chunk[1]);
        argb.push(chunk[2]);
    }
    ksni::Icon {
        width: w as i32,
        height: h as i32,
        data: argb,
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn tray_pid_path() -> PathBuf {
    if let Ok(runtime) = env::var("XDG_RUNTIME_DIR") {
        PathBuf::from(runtime).join("clamav-edr-tray.pid")
    } else {
        PathBuf::from("/tmp/clamav-edr-tray.pid")
    }
}

fn is_tray_running() -> bool {
    let pid_file = tray_pid_path();
    if let Ok(content) = fs::read_to_string(&pid_file) {
        if let Ok(pid) = content.trim().parse::<u32>() {
            return PathBuf::from(format!("/proc/{pid}")).exists();
        }
    }
    false
}

struct ClamTray {
    state: ProtectionState,
    cfg: EnvConfig,
    quit_flag: Arc<AtomicBool>,
}

impl ksni::Tray for ClamTray {
    fn id(&self) -> String {
        "clamav-edr".to_string()
    }

    fn title(&self) -> String {
        "Linux ClamAV EDR".to_string()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![build_shield_argb(self.state)]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: format!("Linux ClamAV EDR — {}", self.state.label()),
            description: "Click to open Control Center".to_string(),
            icon_name: String::new(),
            icon_pixmap: Vec::new(),
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        if let Ok(exe) = env::current_exe() {
            let _ = Command::new(exe).spawn();
        }
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        vec![
            StandardItem {
                label: format!("Status: {}", self.state.label()),
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Open Control Center".to_string(),
                activate: Box::new(|_| {
                    if let Ok(exe) = env::current_exe() {
                        let _ = Command::new(exe).spawn();
                    }
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Start Protection".to_string(),
                activate: Box::new(|_| {
                    let cmd = resolve_cmd("clam-start");
                    let _ = Command::new("pkexec").arg(cmd).spawn();
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Stop Protection".to_string(),
                activate: Box::new(|_| {
                    let cmd = resolve_cmd("clam-stop");
                    let _ = Command::new("pkexec").arg(cmd).spawn();
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Update Virus Signatures".to_string(),
                activate: Box::new(|this: &mut Self| {
                    let script = format!(
                        "systemctl stop {} 2>/dev/null || true; freshclam; systemctl start {} 2>/dev/null || true; systemctl reload {} 2>/dev/null || true",
                        shell_quote(&this.cfg.freshclam_service),
                        shell_quote(&this.cfg.freshclam_service),
                        shell_quote(&this.cfg.clamd_service)
                    );
                    let _ = Command::new("pkexec").args(["/bin/bash", "-c", &script]).spawn();
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quit Tray".to_string(),
                activate: Box::new(|this: &mut Self| {
                    this.quit_flag.store(true, Ordering::Relaxed);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

fn run_tray_mode() {
    let pid_file = tray_pid_path();
    let _ = fs::write(&pid_file, std::process::id().to_string());

    let cfg = load_env_config();
    let (init_state, _) = compute_protection_state(&cfg);
    let quit_flag = Arc::new(AtomicBool::new(false));

    let tray = ClamTray {
        state: init_state,
        cfg: cfg.clone(),
        quit_flag: Arc::clone(&quit_flag),
    };

    let handle = match tray.spawn() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed to register StatusNotifierItem tray icon: {e}");
            let _ = fs::remove_file(&pid_file);
            std::process::exit(1);
        }
    };

    while !quit_flag.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_secs(5));
        if quit_flag.load(Ordering::Relaxed) {
            break;
        }
        let (new_state, _) = compute_protection_state(&cfg);
        handle.update(move |t| {
            t.state = new_state;
        });
    }

    handle.shutdown();
    let _ = fs::remove_file(&pid_file);
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn file_contains_domain(path: &str, domain: &str, bare: Option<&str>) -> bool {
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {
                let d = line.trim();
                if d.is_empty() || d.starts_with('#') {
                    continue;
                }
                if d.eq_ignore_ascii_case(domain) || bare.is_some_and(|b| d.eq_ignore_ascii_case(b)) {
                    return true;
                }
            }
        }
    }
}

fn lookup_block_reason(domain: &str) -> (&'static str, &'static str, &'static str) {
    let clean = domain.trim().to_ascii_lowercase();
    let bare = clean.strip_prefix("www.");

    if !clean.is_empty() {
        if file_contains_domain("/etc/clamav-edr/webfilter-blacklist.txt", &clean, bare) {
            return (
                "Custom Blacklist",
                "Local Custom Blacklist (/etc/clamav-edr/webfilter-blacklist.txt)",
                "This domain was manually blocked by the system administrator.",
            );
        }
        let catalogs: [(&str, &str, &str, &str); 5] = [
            (
                "/var/lib/clamav-edr/cat-malware_phishing.txt",
                "Malware & Phishing",
                "Curben Malware-Filter (URLhaus & Phishing mirrors) & Phishing Army",
                "This site has been identified as distributing malware, malicious scripts, or credential-stealing phishing pages.",
            ),
            (
                "/var/lib/clamav-edr/cat-c2_botnet.txt",
                "Botnet C2 & Threat Intel",
                "Firebog RPiList Malware & Threat Intelligence",
                "This domain is flagged as active botnet Command & Control (C2) or malware infrastructure.",
            ),
            (
                "/var/lib/clamav-edr/cat-cryptomining.txt",
                "Cryptomining",
                "NoCoin (adblock-nocoin-list)",
                "This domain hosts unauthorized in-browser cryptomining (cryptojacking) scripts.",
            ),
            (
                "/var/lib/clamav-edr/cat-ads_trackers.txt",
                "Ads & Trackers",
                "StevenBlack Unified Hosts",
                "This domain is listed as a privacy tracker, telemetry collector, or intrusive ad network.",
            ),
            (
                "/var/lib/clamav-edr/cat-adult_gambling.txt",
                "Adult & Gambling",
                "StevenBlack Gambling & Adult Hosts",
                "This domain falls under restricted adult or gambling content policy.",
            ),
        ];

        for (path, category, reference, reason) in catalogs {
            if file_contains_domain(path, &clean, bare) {
                return (category, reference, reason);
            }
        }
    }

    (
        "Web Filter Blocklist",
        "Linux ClamAV EDR Threat Feed Cache (/var/lib/clamav-edr/webfilter-domains.txt)",
        "This domain is sinkholed to 127.0.0.2 by Linux ClamAV EDR Web Filter to prevent risky connections.",
    )
}

fn handle_blockpage_client<S: Read + Write>(mut stream: S, scheme: &str) {
    let mut buf = [0u8; 4096];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };

    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.lines();
    let request_line = lines.next().unwrap_or("");
    let raw_target = request_line.split_whitespace().nth(1).unwrap_or("/");

    if raw_target == "/favicon.ico" {
        let svg = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><path d="M32 4L8 14v18c0 15.5 10.2 28.4 24 32 13.8-3.6 24-16.5 24-32V14L32 4z" fill="#dc2626"/><path d="M22 22l20 20M42 22L22 42" stroke="#fff" stroke-width="5" stroke-linecap="round"/></svg>"##;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            svg.len(),
            svg
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    let mut host = String::from("unknown-host");
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let h = v.trim();
                host = h.split(':').next().unwrap_or(h).to_string();
                break;
            }
        }
    }

    let (path_only, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };

    let mut query_domain = None;
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "domain" && !v.trim().is_empty() {
                    query_domain = Some(v.trim().to_string());
                    break;
                }
            }
        }
    }

    let target_domain = query_domain.unwrap_or_else(|| host.clone());
    let full_url = if path_only == "/" {
        format!("{scheme}://{target_domain}/")
    } else {
        format!("{scheme}://{target_domain}{path_only}")
    };

    let (category, reference, reason) = lookup_block_reason(&target_domain);

    let esc_url = html_escape(&full_url);
    let esc_dom = html_escape(&target_domain);
    let esc_cat = html_escape(category);
    let esc_ref = html_escape(reference);
    let esc_reason = html_escape(reason);

    let body = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Access Blocked — Linux ClamAV EDR</title>
  <style>
    :root {{ color-scheme: dark; }}
    body {{
      margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: #0f172a; color: #e2e8f0; min-height: 100vh;
      display: flex; align-items: center; justify-content: center; padding: 24px;
    }}
    .card {{
      max-width: 680px; width: 100%; background: #1e293b;
      border: 1px solid #334155; border-top: 5px solid #dc2626;
      border-radius: 12px; padding: 28px 32px; box-shadow: 0 20px 50px rgba(0,0,0,0.45);
    }}
    .header {{ display: flex; align-items: center; gap: 16px; margin-bottom: 18px; }}
    .badge {{
      display: inline-block; background: #7f1d1d; color: #fecaca;
      border: 1px solid #ef4444; padding: 4px 12px; border-radius: 999px;
      font-size: 13px; font-weight: 700; letter-spacing: 0.3px;
    }}
    h1 {{ margin: 0 0 6px 0; font-size: 22px; color: #f8fafc; }}
    p.sub {{ margin: 0; color: #94a3b8; font-size: 14px; }}
    .info {{
      width: 100%; border-collapse: collapse; margin: 20px 0;
      background: #0f172a; border-radius: 8px; overflow: hidden;
    }}
    .info td {{
      padding: 11px 14px; border-bottom: 1px solid #1e293b; font-size: 14px; vertical-align: top;
    }}
    .info td.k {{ width: 175px; font-weight: 600; color: #94a3b8; }}
    .info td.v {{ color: #f1f5f9; word-break: break-word; }}
    code {{
      background: #0f172a; padding: 2px 6px; border-radius: 4px;
      color: #93c5fd; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px;
    }}
    .footer {{ font-size: 13px; color: #94a3b8; line-height: 1.55; margin-top: 12px; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="header">
      <svg width="48" height="48" viewBox="0 0 64 64" aria-hidden="true">
        <path d="M32 4L8 14v18c0 15.5 10.2 28.4 24 32 13.8-3.6 24-16.5 24-32V14L32 4z" fill="#dc2626"/>
        <path d="M22 22l20 20M42 22L22 42" stroke="#ffffff" stroke-width="5" stroke-linecap="round"/>
      </svg>
      <div>
        <h1>Access Blocked by Linux ClamAV EDR</h1>
        <p class="sub">This network request was automatically blocked by the Linux ClamAV EDR Web Filter.</p>
      </div>
    </div>

    <table class="info">
      <tr><td class="k">Target URL</td><td class="v"><code>{esc_url}</code></td></tr>
      <tr><td class="k">Domain</td><td class="v"><code>{esc_dom}</code></td></tr>
      <tr><td class="k">Block Category</td><td class="v"><span class="badge">{esc_cat}</span></td></tr>
      <tr><td class="k">Threat Feed Reference</td><td class="v">{esc_ref}</td></tr>
      <tr><td class="k">Reason</td><td class="v">{esc_reason}</td></tr>
    </table>

    <div class="footer">
      If you believe this is a false positive, open <strong>Linux ClamAV EDR</strong> &rarr; <strong>Web Filter</strong> tab &rarr; enter <code>{esc_dom}</code> &rarr; click <strong>Whitelist</strong>, or run:<br>
      <code>sudo clam-webfilter allow {esc_dom}</code>
    </div>
  </div>
</body>
</html>"##
    );

    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
}

struct SinkholeCertResolver {
    ca_crt_pem: String,
    ca_key_pem: String,
    cache: Mutex<std::collections::HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
}

impl std::fmt::Debug for SinkholeCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkholeCertResolver").finish()
    }
}

impl SinkholeCertResolver {
    fn new(ca_crt_pem: String, ca_key_pem: String) -> Self {
        Self {
            ca_crt_pem,
            ca_key_pem,
            cache: Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn issue_for_host(&self, sni: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let host = if sni.trim().is_empty() {
            "localhost".to_string()
        } else {
            sni.trim().to_ascii_lowercase()
        };

        {
            let guard = self.cache.lock().unwrap();
            if let Some(cached) = guard.get(&host) {
                return Some(Arc::clone(cached));
            }
        }

        let ca_key = rcgen::KeyPair::from_pem(&self.ca_key_pem).ok()?;
        let mut ca_params = rcgen::CertificateParams::from_ca_cert_pem(&self.ca_crt_pem).ok()?;
        ca_params.key_identifier_method = rcgen::KeyIdMethod::Sha256;
        let ca_cert = ca_params.self_signed(&ca_key).ok()?;

        let mut sans = vec![host.clone()];
        if let Some(bare) = host.strip_prefix("www.") {
            sans.push(bare.to_string());
        } else if host.contains('.') && !host.starts_with("127.") {
            sans.push(format!("www.{host}"));
        }

        let now = time::OffsetDateTime::now_utc();
        let mut params = rcgen::CertificateParams::new(sans).ok()?;
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(90);
        params.is_ca = rcgen::IsCa::NoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.key_identifier_method = rcgen::KeyIdMethod::Sha256;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host.clone());

        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).ok()?;
        let leaf_cert = params.signed_by(&leaf_key, &ca_cert, &ca_key).ok()?;

        let cert_der = rustls::pki_types::CertificateDer::from(leaf_cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
        );
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der).ok()?;
        let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![cert_der], signing_key));

        let mut guard = self.cache.lock().unwrap();
        if guard.len() >= 512 {
            guard.clear();
        }
        guard.insert(host, Arc::clone(&certified));
        Some(certified)
    }
}

impl rustls::server::ResolvesServerCert for SinkholeCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let sni = client_hello.server_name().unwrap_or("localhost");
        self.issue_for_host(sni)
    }
}

#[allow(deprecated)]
fn spawn_https_blockpage() {
    let ca_crt_path = "/etc/clamav-edr/sinkhole-ca.crt";
    let ca_key_path = "/etc/clamav-edr/sinkhole-ca.key";
    let (Ok(ca_crt), Ok(ca_key)) = (fs::read_to_string(ca_crt_path), fs::read_to_string(ca_key_path)) else {
        return;
    };

    let _ = rustls::crypto::ring::default_provider().install_default();
    let resolver = Arc::new(SinkholeCertResolver::new(ca_crt, ca_key));
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_cfg = Arc::new(cfg);

    thread::spawn(move || {
        let listener = match TcpListener::bind("127.0.0.2:443") {
            Ok(l) => l,
            Err(e) => {
                eprintln!("Warning: could not bind HTTPS block page on 127.0.0.2:443: {e}");
                return;
            }
        };
        for stream in listener.incoming().flatten() {
            let cfg_clone = Arc::clone(&tls_cfg);
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                if let Ok(conn) = rustls::ServerConnection::new(cfg_clone) {
                    let tls_stream = rustls::StreamOwned::new(conn, stream);
                    handle_blockpage_client(tls_stream, "https");
                }
            });
        }
    });
}

fn run_gen_ca_mode(crt_path: &str, key_path: &str) {
    let now = time::OffsetDateTime::now_utc();
    let mut params = match rcgen::CertificateParams::new(Vec::<String>::new()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed to initialize CA params: {e}");
            std::process::exit(1);
        }
    };
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(3650);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.key_identifier_method = rcgen::KeyIdMethod::Sha256;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Linux ClamAV EDR Sinkhole CA");
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Linux ClamAV EDR");

    let key = match rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Failed to generate CA key: {e}");
            std::process::exit(1);
        }
    };
    let cert = match params.self_signed(&key) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to self-sign CA cert: {e}");
            std::process::exit(1);
        }
    };

    if let Some(parent) = Path::new(crt_path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(e) = fs::write(key_path, key.serialize_pem()) {
        eprintln!("Failed to write CA key: {e}");
        std::process::exit(1);
    }
    if let Err(e) = fs::write(crt_path, cert.pem()) {
        eprintln!("Failed to write CA cert: {e}");
        std::process::exit(1);
    }
}

fn run_blockpage_mode() {
    spawn_https_blockpage();
    let listener = match TcpListener::bind("127.0.0.2:80") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind block page HTTP server on 127.0.0.2:80: {e}");
            std::process::exit(1);
        }
    };
    for stream in listener.incoming().flatten() {
        thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            handle_blockpage_client(stream, "http");
        });
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Scanner,
    Quarantine,
    Logs,
    About,
    Exclusions,
    WebFilter,
    AppsFilter,
    Firewall,
    IdsIps,
}

#[derive(Clone)]
struct QuarantineItem {
    name: String,
    size: String,
    mtime: String,
}

struct ClamAVEdrApp {
    cfg: EnvConfig,
    active_tab: Tab,

    protection_state: ProtectionState,
    last_icon_state: Option<ProtectionState>,
    service_rows: Vec<(&'static str, String, String)>,
    last_refresh: Instant,

    status_bar: Arc<Mutex<String>>,
    dash_output: Arc<Mutex<String>>,
    task_running: Arc<AtomicBool>,
    task_finished_trigger: Arc<AtomicBool>,

    scan_target: String,
    scan_output: Arc<Mutex<String>>,
    scan_running: Arc<AtomicBool>,
    scan_child: Arc<Mutex<Option<Child>>>,

    quarantine_items: Arc<Mutex<Vec<QuarantineItem>>>,
    selected_quarantine: Option<usize>,

    log_source_idx: usize,
    log_lines_idx: usize,
    log_threats_only: bool,
    logs_text: Arc<Mutex<String>>,

    exclusions: Vec<String>,
    selected_exclusion: Option<usize>,

    wf_state: String,
    wf_blocked_domains: String,
    wf_blacklist_count: String,
    wf_whitelist_count: String,
    wf_last_updated: String,
    wf_auto_update: String,
    wf_sinkhole_ca: String,
    wf_ca_expires: String,
    wf_cat_malware: bool,
    wf_cat_c2: bool,
    wf_cat_mining: bool,
    wf_cat_ads: bool,
    wf_cat_adult: bool,
    wf_custom_lists: String,
    wf_domain_input: String,

    af_state: String,
    af_blocked_ips: String,
    af_blocked_tcp: String,
    af_blocked_udp: String,
    af_opensnitch: String,
    af_ip_input: String,
    af_port_proto_idx: usize,
    af_port_input: String,
    af_offline_cmd: String,

    fw_state: String,
    fw_block_icmp: bool,
    fw_block_ssh: bool,
    fw_default_deny: bool,
    fw_anti_portscan: bool,
    fw_in_tcp: String,
    fw_in_udp: String,
    fw_out_tcp: String,
    fw_out_udp: String,
    fw_blocked_ips: String,
    fw_dir_idx: usize,
    fw_proto_idx: usize,
    fw_port_input: String,
    fw_ip_input: String,

    ids_suri_installed: String,
    ids_suri_state: String,
    ids_ips_state: String,
    ids_iface: String,
    ids_warp_status: String,
    ids_ssl_mode: String,
    ids_c2_count: String,
    ids_sslbl_rules: String,
    ids_suri_rules: String,
    ids_last_updated: String,
    ids_auto_timer: String,
    ids_banned_ips: String,
    ids_alerts_text: String,
    ids_ban_ip_input: String,
}

fn parse_kv_output(raw: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn styled_btn(label: &str, fill: egui::Color32, bold: bool) -> egui::Button<'static> {
    let mut text = egui::RichText::new(label).color(egui::Color32::WHITE);
    if bold {
        text = text.strong();
    }
    egui::Button::new(text).fill(fill)
}

fn btn_success(label: &str) -> egui::Button<'static> {
    styled_btn(label, egui::Color32::from_rgb(22, 163, 74), true)
}

fn btn_danger(label: &str) -> egui::Button<'static> {
    styled_btn(label, egui::Color32::from_rgb(220, 38, 38), true)
}

fn btn_primary(label: &str) -> egui::Button<'static> {
    styled_btn(label, egui::Color32::from_rgb(37, 99, 235), true)
}

fn btn_warning(label: &str) -> egui::Button<'static> {
    styled_btn(label, egui::Color32::from_rgb(217, 119, 6), true)
}

fn btn_neutral(label: &str) -> egui::Button<'static> {
    styled_btn(label, egui::Color32::from_rgb(71, 85, 105), false)
}

fn run_sync_output(cmd_name: &str, args: &[&str]) -> Option<String> {
    let bin = resolve_cmd(cmd_name);
    let out = Command::new(&bin).args(args).output().ok()?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Some(combined)
}

impl ClamAVEdrApp {
    fn new() -> Self {
        let cfg = load_env_config();
        let (protection_state, service_rows) = compute_protection_state(&cfg);
        let default_scan = home_dir().join("Downloads").to_string_lossy().into_owned();

        let mut app = Self {
            cfg,
            active_tab: Tab::Dashboard,
            protection_state,
            last_icon_state: None,
            service_rows,
            last_refresh: Instant::now(),
            status_bar: Arc::new(Mutex::new("Ready".to_string())),
            dash_output: Arc::new(Mutex::new(String::new())),
            task_running: Arc::new(AtomicBool::new(false)),
            task_finished_trigger: Arc::new(AtomicBool::new(false)),
            scan_target: default_scan,
            scan_output: Arc::new(Mutex::new(String::new())),
            scan_running: Arc::new(AtomicBool::new(false)),
            scan_child: Arc::new(Mutex::new(None)),
            quarantine_items: Arc::new(Mutex::new(Vec::new())),
            selected_quarantine: None,
            log_source_idx: 0,
            log_lines_idx: 0,
            log_threats_only: false,
            logs_text: Arc::new(Mutex::new(String::new())),
            exclusions: Vec::new(),
            selected_exclusion: None,
            wf_state: "UNKNOWN".to_string(),
            wf_blocked_domains: "0".to_string(),
            wf_blacklist_count: "0".to_string(),
            wf_whitelist_count: "0".to_string(),
            wf_last_updated: "never".to_string(),
            wf_auto_update: "inactive".to_string(),
            wf_sinkhole_ca: "not-installed".to_string(),
            wf_ca_expires: "-".to_string(),
            wf_cat_malware: true,
            wf_cat_c2: true,
            wf_cat_mining: true,
            wf_cat_ads: false,
            wf_cat_adult: false,
            wf_custom_lists: String::new(),
            wf_domain_input: String::new(),
            af_state: "UNKNOWN".to_string(),
            af_blocked_ips: "none".to_string(),
            af_blocked_tcp: "none".to_string(),
            af_blocked_udp: "none".to_string(),
            af_opensnitch: "not-installed".to_string(),
            af_ip_input: String::new(),
            af_port_proto_idx: 0,
            af_port_input: String::new(),
            af_offline_cmd: String::new(),
            fw_state: "UNKNOWN".to_string(),
            fw_block_icmp: true,
            fw_block_ssh: true,
            fw_default_deny: true,
            fw_anti_portscan: true,
            fw_in_tcp: "none".to_string(),
            fw_in_udp: "none".to_string(),
            fw_out_tcp: "none".to_string(),
            fw_out_udp: "none".to_string(),
            fw_blocked_ips: "none".to_string(),
            fw_dir_idx: 0,
            fw_proto_idx: 0,
            fw_port_input: String::new(),
            fw_ip_input: String::new(),
            ids_suri_installed: "not-installed".to_string(),
            ids_suri_state: "inactive".to_string(),
            ids_ips_state: "inactive".to_string(),
            ids_iface: "-".to_string(),
            ids_warp_status: "not-installed".to_string(),
            ids_ssl_mode: "Suricata-TLS-JA3-SSLBL".to_string(),
            ids_c2_count: "0".to_string(),
            ids_sslbl_rules: "0".to_string(),
            ids_suri_rules: "0".to_string(),
            ids_last_updated: "never".to_string(),
            ids_auto_timer: "inactive".to_string(),
            ids_banned_ips: "none".to_string(),
            ids_alerts_text: String::new(),
            ids_ban_ip_input: String::new(),
        };
        app.reload_exclusions();
        app.refresh_logs();
        app.refresh_webfilter();
        app.refresh_appfilter();
        app.refresh_firewall();
        app.refresh_ids();
        app
    }

    fn refresh_webfilter(&mut self) {
        if let Some(raw) = run_sync_output("clam-webfilter", &["status"]) {
            let kv = parse_kv_output(&raw);
            if let Some(v) = kv.get("STATE") {
                self.wf_state = v.clone();
            }
            if let Some(v) = kv.get("BLOCKED_DOMAINS") {
                self.wf_blocked_domains = v.clone();
            }
            if let Some(v) = kv.get("CUSTOM_BLACKLIST") {
                self.wf_blacklist_count = v.clone();
            }
            if let Some(v) = kv.get("CUSTOM_WHITELIST") {
                self.wf_whitelist_count = v.clone();
            }
            if let Some(v) = kv.get("LAST_UPDATED") {
                self.wf_last_updated = v.clone();
            }
            if let Some(v) = kv.get("AUTO_UPDATE") {
                self.wf_auto_update = v.clone();
            }
            if let Some(v) = kv.get("SINKHOLE_CA") {
                self.wf_sinkhole_ca = v.clone();
            }
            if let Some(v) = kv.get("CA_EXPIRES") {
                self.wf_ca_expires = v.clone();
            }
            if let Some(cats) = kv.get("CATEGORIES") {
                for part in cats.split(',') {
                    if let Some((k, val)) = part.split_once(':') {
                        let on = val == "on";
                        match k {
                            "malware_phishing" => self.wf_cat_malware = on,
                            "c2_botnet" => self.wf_cat_c2 = on,
                            "cryptomining" => self.wf_cat_mining = on,
                            "ads_trackers" => self.wf_cat_ads = on,
                            "adult_gambling" => self.wf_cat_adult = on,
                            _ => {}
                        }
                    }
                }
            }
        }
        if let Some(lists) = run_sync_output("clam-webfilter", &["list-custom"]) {
            self.wf_custom_lists = lists;
        }
    }

    fn refresh_appfilter(&mut self) {
        if let Some(raw) = run_sync_output("clam-appfilter", &["status"]) {
            let kv = parse_kv_output(&raw);
            if let Some(v) = kv.get("APPFILTER_STATE") {
                self.af_state = v.clone();
            }
            if let Some(v) = kv.get("BLOCKED_IPS") {
                self.af_blocked_ips = v.clone();
            }
            if let Some(v) = kv.get("BLOCKED_TCP_PORTS") {
                self.af_blocked_tcp = v.clone();
            }
            if let Some(v) = kv.get("BLOCKED_UDP_PORTS") {
                self.af_blocked_udp = v.clone();
            }
            if let Some(v) = kv.get("OPENSNITCH") {
                self.af_opensnitch = v.clone();
            }
        }
    }

    fn refresh_firewall(&mut self) {
        if let Some(raw) = run_sync_output("clam-firewall", &["status"]) {
            let kv = parse_kv_output(&raw);
            if let Some(v) = kv.get("FIREWALL_STATE") {
                self.fw_state = v.clone();
            }
            if let Some(v) = kv.get("BLOCK_ICMP") {
                self.fw_block_icmp = v == "on";
            }
            if let Some(v) = kv.get("BLOCK_SSH") {
                self.fw_block_ssh = v == "on";
            }
            if let Some(v) = kv.get("DEFAULT_DENY_INBOUND") {
                self.fw_default_deny = v == "on";
            }
            if let Some(v) = kv.get("ANTI_PORTSCAN") {
                self.fw_anti_portscan = v == "on";
            }
            if let Some(v) = kv.get("IN_TCP_PORTS") {
                self.fw_in_tcp = v.clone();
            }
            if let Some(v) = kv.get("IN_UDP_PORTS") {
                self.fw_in_udp = v.clone();
            }
            if let Some(v) = kv.get("OUT_TCP_PORTS") {
                self.fw_out_tcp = v.clone();
            }
            if let Some(v) = kv.get("OUT_UDP_PORTS") {
                self.fw_out_udp = v.clone();
            }
            if let Some(v) = kv.get("BLOCKED_IPS") {
                self.fw_blocked_ips = v.clone();
            }
        }
    }

    fn refresh_ids(&mut self) {
        if let Some(raw) = run_sync_output("clam-ids", &["status"]) {
            let kv = parse_kv_output(&raw);
            if let Some(v) = kv.get("SURICATA_INSTALLED") {
                self.ids_suri_installed = v.clone();
            }
            if let Some(v) = kv.get("SURICATA_STATE") {
                self.ids_suri_state = v.clone();
            }
            if let Some(v) = kv.get("IPS_WATCHER_STATE") {
                self.ids_ips_state = v.clone();
            }
            if let Some(v) = kv.get("PRIMARY_IFACE") {
                self.ids_iface = v.clone();
            }
            if let Some(v) = kv.get("WARP_STATUS") {
                self.ids_warp_status = v.clone();
            }
            if let Some(v) = kv.get("SSL_INSPECT_MODE") {
                self.ids_ssl_mode = v.clone();
            }
            if let Some(v) = kv.get("C2_IP_COUNT") {
                self.ids_c2_count = v.clone();
            }
            if let Some(v) = kv.get("SSLBL_RULES") {
                self.ids_sslbl_rules = v.clone();
            }
            if let Some(v) = kv.get("SURICATA_RULES") {
                self.ids_suri_rules = v.clone();
            }
            if let Some(v) = kv.get("LAST_UPDATED") {
                self.ids_last_updated = v.clone();
            }
            if let Some(v) = kv.get("AUTO_UPDATE_TIMER") {
                self.ids_auto_timer = v.clone();
            }
            if let Some(v) = kv.get("BANNED_IPS") {
                self.ids_banned_ips = v.clone();
            }
        }
        if let Some(alerts) = run_sync_output("clam-ids", &["alerts", "100"]) {
            self.ids_alerts_text = alerts;
        }
    }

    fn refresh_services(&mut self) {
        let (st, rows) = compute_protection_state(&self.cfg);
        self.protection_state = st;
        self.service_rows = rows;
        self.last_refresh = Instant::now();
    }

    fn run_privileged_command(&self, args: Vec<String>, status_msg: &str, refresh_excl: bool, reload_quar: bool) {
        if self.task_running.swap(true, Ordering::SeqCst) {
            return;
        }
        *self.status_bar.lock().unwrap() = status_msg.to_string();
        self.dash_output.lock().unwrap().clear();

        let status_bar = Arc::clone(&self.status_bar);
        let dash_output = Arc::clone(&self.dash_output);
        let task_running = Arc::clone(&self.task_running);
        let finished_flag = Arc::clone(&self.task_finished_trigger);
        let q_items = Arc::clone(&self.quarantine_items);
        let clamd_conf = self.cfg.clamd_conf.clone();
        let _ = (refresh_excl, clamd_conf);

        thread::spawn(move || {
            let mut child = match Command::new("pkexec")
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    *dash_output.lock().unwrap() = format!("Failed to launch pkexec: {e}\n");
                    *status_bar.lock().unwrap() = "Failed to launch pkexec".to_string();
                    task_running.store(false, Ordering::SeqCst);
                    finished_flag.store(true, Ordering::SeqCst);
                    return;
                }
            };

            let stdout = child.stdout.take();
            let stderr = child.stderr.take();

            let out_buf = Arc::clone(&dash_output);
            let t_out = thread::spawn(move || {
                if let Some(s) = stdout {
                    let reader = BufReader::new(s);
                    for line in reader.lines().map_while(Result::ok) {
                        let mut guard = out_buf.lock().unwrap();
                        guard.push_str(&line);
                        guard.push('\n');
                    }
                }
            });

            let err_buf = Arc::clone(&dash_output);
            let t_err = thread::spawn(move || {
                if let Some(s) = stderr {
                    let reader = BufReader::new(s);
                    for line in reader.lines().map_while(Result::ok) {
                        let mut guard = err_buf.lock().unwrap();
                        guard.push_str(&line);
                        guard.push('\n');
                    }
                }
            });

            let status = child.wait();
            let _ = t_out.join();
            let _ = t_err.join();

            let code = status.map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
            *status_bar.lock().unwrap() = format!("Completed (exit code {code})");

            if reload_quar && code == 0 {
                if let Ok(out) = Command::new("pkexec")
                    .args([resolve_cmd("clam-restore"), "--list".to_string()])
                    .output()
                {
                    if out.status.success() {
                        let items = parse_quarantine_output(&String::from_utf8_lossy(&out.stdout));
                        *q_items.lock().unwrap() = items;
                    }
                }
            }

            task_running.store(false, Ordering::SeqCst);
            finished_flag.store(true, Ordering::SeqCst);
        });
    }

    fn start_manual_scan(&self) {
        if self.scan_running.swap(true, Ordering::SeqCst) {
            return;
        }
        let target = self.scan_target.trim().to_string();
        if target.is_empty() || !Path::new(&target).exists() {
            *self.scan_output.lock().unwrap() = "Invalid target path.\n".to_string();
            self.scan_running.store(false, Ordering::SeqCst);
            return;
        }

        self.scan_output.lock().unwrap().clear();
        *self.status_bar.lock().unwrap() = format!("Scanning {target}...");

        let clamd_active = get_unit_state(&self.cfg.clamd_service) == "active";
        let clamd_conf = self.cfg.clamd_conf.clone();
        let scan_output = Arc::clone(&self.scan_output);
        let scan_running = Arc::clone(&self.scan_running);
        let scan_child = Arc::clone(&self.scan_child);
        let status_bar = Arc::clone(&self.status_bar);

        thread::spawn(move || {
            let mut cmd = if clamd_active && !clamd_conf.is_empty() && resolve_cmd("clamdscan") != "clamdscan" {
                let mut c = Command::new(resolve_cmd("clamdscan"));
                c.args(["--fdpass", "--multiscan", "-c", &clamd_conf, &target]);
                c
            } else if clamd_active && !clamd_conf.is_empty() && Command::new("clamdscan").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok() {
                let mut c = Command::new("clamdscan");
                c.args(["--fdpass", "--multiscan", "-c", &clamd_conf, &target]);
                c
            } else {
                let mut c = Command::new("clamscan");
                c.args(["-r", "-i", &target]);
                c
            };

            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    *scan_output.lock().unwrap() = format!("Failed to start scanner: {e}\n");
                    *status_bar.lock().unwrap() = "Scan failed to launch".to_string();
                    scan_running.store(false, Ordering::SeqCst);
                    return;
                }
            };

            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            *scan_child.lock().unwrap() = Some(child);

            let out_b = Arc::clone(&scan_output);
            let t_out = thread::spawn(move || {
                if let Some(s) = stdout {
                    for line in BufReader::new(s).lines().map_while(Result::ok) {
                        let mut g = out_b.lock().unwrap();
                        g.push_str(&line);
                        g.push('\n');
                    }
                }
            });
            let err_b = Arc::clone(&scan_output);
            let t_err = thread::spawn(move || {
                if let Some(s) = stderr {
                    for line in BufReader::new(s).lines().map_while(Result::ok) {
                        let mut g = err_b.lock().unwrap();
                        g.push_str(&line);
                        g.push('\n');
                    }
                }
            });

            let exit_code = loop {
                thread::sleep(Duration::from_millis(120));
                let mut guard = scan_child.lock().unwrap();
                if let Some(ref mut ch) = *guard {
                    match ch.try_wait() {
                        Ok(Some(st)) => {
                            let code = st.code().unwrap_or(-1);
                            *guard = None;
                            break code;
                        }
                        Ok(None) => {}
                        Err(_) => {
                            *guard = None;
                            break -1;
                        }
                    }
                } else {
                    break -1;
                }
            };

            let _ = t_out.join();
            let _ = t_err.join();

            *status_bar.lock().unwrap() = match exit_code {
                0 => "Scan complete: No threats found.".to_string(),
                1 => "Scan complete: Threat(s) detected!".to_string(),
                _ => format!("Scan stopped / exited (code {exit_code})"),
            };
            scan_running.store(false, Ordering::SeqCst);
        });
    }

    fn cancel_manual_scan(&self) {
        if let Some(ref mut ch) = *self.scan_child.lock().unwrap() {
            let _ = ch.kill();
        }
    }

    fn load_quarantine_list(&self) {
        if self.task_running.swap(true, Ordering::SeqCst) {
            return;
        }
        *self.status_bar.lock().unwrap() = "Loading quarantine list...".to_string();
        let q_items = Arc::clone(&self.quarantine_items);
        let status_bar = Arc::clone(&self.status_bar);
        let task_running = Arc::clone(&self.task_running);

        thread::spawn(move || {
            match Command::new("pkexec")
                .args([resolve_cmd("clam-restore"), "--list".to_string()])
                .output()
            {
                Ok(out) if out.status.success() => {
                    let items = parse_quarantine_output(&String::from_utf8_lossy(&out.stdout));
                    let count = items.len();
                    *q_items.lock().unwrap() = items;
                    *status_bar.lock().unwrap() = format!("Loaded {count} quarantined item(s).");
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    *status_bar.lock().unwrap() = if err.is_empty() {
                        "Quarantine list canceled or failed.".to_string()
                    } else {
                        format!("Error: {err}")
                    };
                }
                Err(e) => {
                    *status_bar.lock().unwrap() = format!("pkexec error: {e}");
                }
            }
            task_running.store(false, Ordering::SeqCst);
        });
    }

    fn refresh_logs(&self) {
        let sources = [
            "All ClamAV EDR Units",
            self.cfg.clamd_service.as_str(),
            self.cfg.clamonacc_service.as_str(),
            self.cfg.watcher_service.as_str(),
            self.cfg.freshclam_service.as_str(),
        ];
        let lines_opts = ["100", "300", "500"];
        let src = sources.get(self.log_source_idx).copied().unwrap_or(sources[0]);
        let lines = lines_opts.get(self.log_lines_idx).copied().unwrap_or("100");
        let threats_only = self.log_threats_only;

        let mut args = vec!["-n".to_string(), lines.to_string(), "--no-pager".to_string()];
        if src == "All ClamAV EDR Units" {
            for u in [
                &self.cfg.clamd_service,
                &self.cfg.clamonacc_service,
                &self.cfg.watcher_service,
                &self.cfg.freshclam_service,
            ] {
                args.push("-u".to_string());
                args.push(u.clone());
            }
        } else {
            args.push("-u".to_string());
            args.push(src.to_string());
        }

        let logs_text = Arc::clone(&self.logs_text);
        thread::spawn(move || {
            let text = match Command::new("journalctl").args(&args).output() {
                Ok(out) => {
                    let raw = format!(
                        "{}{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    if threats_only {
                        let filtered: Vec<&str> = raw.lines().filter(|l| l.contains("FOUND")).collect();
                        if filtered.is_empty() {
                            "(No FOUND threat entries in selected log range)".to_string()
                        } else {
                            filtered.join("\n")
                        }
                    } else {
                        raw
                    }
                }
                Err(e) => format!("Failed to read journalctl: {e}"),
            };
            *logs_text.lock().unwrap() = text;
        });
    }

    fn reload_exclusions(&mut self) {
        self.exclusions.clear();
        self.selected_exclusion = None;
        if self.cfg.clamd_conf.is_empty() {
            return;
        }
        if let Ok(content) = fs::read_to_string(&self.cfg.clamd_conf) {
            for line in content.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("OnAccessExcludePath") {
                    if rest.chars().next().is_some_and(|c| c.is_whitespace()) {
                        let val = rest.trim().trim_matches('"').to_string();
                        if !val.is_empty() {
                            self.exclusions.push(val);
                        }
                    }
                }
            }
        }
    }
}

fn parse_quarantine_output(raw: &str) -> Vec<QuarantineItem> {
    raw.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\t');
            let name = parts.next()?.trim().to_string();
            let size = parts.next()?.trim().to_string();
            let mtime = parts.next()?.trim().to_string();
            if name.is_empty() {
                None
            } else {
                Some(QuarantineItem { name, size, mtime })
            }
        })
        .collect()
}

fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if "\\.^$|?*+()[]{}".contains(ch) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

impl eframe::App for ClamAVEdrApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.last_refresh.elapsed() >= Duration::from_secs(5) {
            self.refresh_services();
        }
        if self.task_finished_trigger.swap(false, Ordering::SeqCst) {
            self.refresh_services();
            self.reload_exclusions();
            self.refresh_webfilter();
            self.refresh_appfilter();
            self.refresh_firewall();
            self.refresh_ids();
        }

        if self.last_icon_state != Some(self.protection_state) {
            let (w, h, rgba) = build_shield_rgba(self.protection_state);
            ctx.send_viewport_cmd(egui::ViewportCommand::Icon(Some(Arc::new(egui::IconData {
                rgba,
                width: w,
                height: h,
            }))));
            self.last_icon_state = Some(self.protection_state);
        }

        ctx.request_repaint_after(Duration::from_millis(500));

        egui::TopBottomPanel::top("header_banner").show(ctx, |ui| {
            ui.add_space(6.0);
            let (bg, title, sub) = match self.protection_state {
                ProtectionState::Protected => (
                    egui::Color32::from_rgb(20, 83, 45),
                    "PROTECTED — Real-Time On-Access Prevention Active",
                    "Kernel fanotify blocking and active quarantine monitoring are running.",
                ),
                ProtectionState::Partial => (
                    egui::Color32::from_rgb(120, 53, 15),
                    "PARTIAL — Some Protection Services Are Inactive",
                    "Click 'Start Protection' to activate all ClamAV EDR layers.",
                ),
                ProtectionState::Stopped => (
                    egui::Color32::from_rgb(127, 29, 29),
                    "UNPROTECTED — Real-Time ClamAV EDR Is Stopped",
                    "Click 'Start Protection' to enable real-time malware blocking.",
                ),
            };

            egui::Frame::NONE
                .fill(bg)
                .corner_radius(6.0)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                egui::RichText::new(title)
                                    .size(16.0)
                                    .strong()
                                    .color(egui::Color32::WHITE),
                            );
                            ui.label(
                                egui::RichText::new(sub).color(egui::Color32::from_gray(230)),
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let busy = self.task_running.load(Ordering::SeqCst);
                            if ui.add_enabled(!busy, btn_danger("Stop Protection")).clicked() {
                                self.run_privileged_command(
                                    vec![resolve_cmd("clam-stop")],
                                    "Stopping all ClamAV EDR, Filter, Firewall & IDS/IPS protections...",
                                    false,
                                    false,
                                );
                            }
                            if ui.add_enabled(!busy, btn_success("Start Protection")).clicked() {
                                self.run_privileged_command(
                                    vec![resolve_cmd("clam-start")],
                                    "Starting all ClamAV EDR, Filter, Firewall & IDS/IPS protections...",
                                    false,
                                    false,
                                );
                            }
                        });
                    });
                });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.active_tab, Tab::Dashboard, "Dashboard");
                ui.selectable_value(&mut self.active_tab, Tab::Scanner, "Manual Scanner");
                ui.selectable_value(&mut self.active_tab, Tab::Exclusions, "Scanner Exclusions");
                if ui
                    .selectable_value(&mut self.active_tab, Tab::WebFilter, "Web Filter")
                    .clicked()
                {
                    self.refresh_webfilter();
                }
                if ui
                    .selectable_value(&mut self.active_tab, Tab::AppsFilter, "Apps Filter")
                    .clicked()
                {
                    self.refresh_appfilter();
                }
                if ui
                    .selectable_value(&mut self.active_tab, Tab::Firewall, "Firewall")
                    .clicked()
                {
                    self.refresh_firewall();
                }
                if ui
                    .selectable_value(&mut self.active_tab, Tab::IdsIps, "IDS / IPS")
                    .clicked()
                {
                    self.refresh_ids();
                }
                if ui
                    .selectable_value(&mut self.active_tab, Tab::Quarantine, "Quarantine")
                    .clicked()
                    && self.quarantine_items.lock().unwrap().is_empty()
                {
                    self.load_quarantine_list();
                }
                ui.selectable_value(&mut self.active_tab, Tab::Logs, "Live Logs");
                ui.selectable_value(&mut self.active_tab, Tab::About, "About");
            });
            ui.add_space(2.0);
        });

        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                let status = self.status_bar.lock().unwrap().clone();
                ui.label(status);
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.active_tab {
            Tab::Dashboard => {
                egui::Grid::new("svc_grid")
                    .striped(true)
                    .num_columns(3)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        ui.strong("Layer / Component");
                        ui.strong("Unit / Mechanism");
                        ui.strong("Status");
                        ui.end_row();

                        for (label, unit, st) in &self.service_rows {
                            ui.label(*label);
                            ui.monospace(unit);
                            let color = match st.as_str() {
                                "active" => egui::Color32::from_rgb(34, 197, 94),
                                "failed" => egui::Color32::from_rgb(239, 68, 68),
                                _ => egui::Color32::from_rgb(245, 158, 11),
                            };
                            ui.colored_label(color, st.to_uppercase());
                            ui.end_row();
                        }

                        let green = egui::Color32::from_rgb(34, 197, 94);
                        let amber = egui::Color32::from_rgb(245, 158, 11);

                        ui.label("Web Filter (DNS / Hosts)");
                        ui.monospace(format!("clam-webfilter ({} domains)", self.wf_blocked_domains));
                        let wf_c = if self.wf_state == "ENABLED" { green } else { amber };
                        ui.colored_label(wf_c, &self.wf_state);
                        ui.end_row();

                        ui.label("Apps Filter (App Isolation)");
                        ui.monospace("nftables inet clamav_edr_appfilter");
                        let af_c = if self.af_state == "ENABLED" { green } else { amber };
                        ui.colored_label(af_c, &self.af_state);
                        ui.end_row();

                        ui.label("Endpoint Firewall");
                        ui.monospace("clam-firewall.service");
                        let fw_c = if self.fw_state == "ENABLED" { green } else { amber };
                        ui.colored_label(fw_c, &self.fw_state);
                        ui.end_row();

                        let ids_enabled = self.ids_suri_state == "active" || self.ids_ips_state == "active";
                        ui.label("Network IDS / Active IPS");
                        ui.monospace(format!(
                            "suricata={} | ips={}",
                            self.ids_suri_state, self.ids_ips_state
                        ));
                        ui.colored_label(
                            if ids_enabled { green } else { amber },
                            if ids_enabled { "ENABLED" } else { "DISABLED" },
                        );
                        ui.end_row();

                        ui.label("Cloudflare WARP Tunnel");
                        ui.monospace(&self.ids_iface);
                        let warp_c = if self.ids_warp_status == "connected" { green } else { amber };
                        ui.colored_label(warp_c, self.ids_warp_status.to_uppercase());
                        ui.end_row();
                    });

                ui.add_space(10.0);
                let busy = self.task_running.load(Ordering::SeqCst);
                ui.horizontal(|ui| {
                    if ui.add(btn_neutral("Refresh Status")).clicked() {
                        self.refresh_services();
                        self.refresh_webfilter();
                        self.refresh_appfilter();
                        self.refresh_firewall();
                        self.refresh_ids();
                    }
                    if ui.add_enabled(!busy, btn_warning("Restart ClamAV Services")).clicked() {
                        let script = format!(
                            "systemctl stop {} {} 2>/dev/null || true; systemctl restart {}; for i in $(seq 1 60); do [ -S {} ] && break; sleep 1; done; systemctl start {} {}",
                            shell_quote(&self.cfg.clamonacc_service),
                            shell_quote(&self.cfg.watcher_service),
                            shell_quote(&self.cfg.clamd_service),
                            shell_quote(&self.cfg.clamd_sock),
                            shell_quote(&self.cfg.watcher_service),
                            shell_quote(&self.cfg.clamonacc_service)
                        );
                        self.run_privileged_command(
                            vec!["/bin/bash".to_string(), "-c".to_string(), script],
                            "Restarting ClamAV EDR services...",
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy, btn_primary("Update Virus Signatures (freshclam)")).clicked() {
                        let script = format!(
                            "systemctl stop {} 2>/dev/null || true; freshclam; systemctl start {} 2>/dev/null || true; systemctl reload {} 2>/dev/null || true",
                            shell_quote(&self.cfg.freshclam_service),
                            shell_quote(&self.cfg.freshclam_service),
                            shell_quote(&self.cfg.clamd_service)
                        );
                        self.run_privileged_command(
                            vec!["/bin/bash".to_string(), "-c".to_string(), script],
                            "Updating virus signature database...",
                            false,
                            false,
                        );
                    }
                });

                ui.add_space(8.0);
                ui.label(format!(
                    "Config: {}   |   Socket: {}   |   Quarantine: {}   |   Restored: {}",
                    if self.cfg.clamd_conf.is_empty() {
                        "Not found"
                    } else {
                        &self.cfg.clamd_conf
                    },
                    &self.cfg.clamd_sock,
                    home_dir().join("clamav_quarantine").display(),
                    home_dir().join("clamav_restored").display(),
                ));

                ui.add_space(6.0);
                ui.strong("Action Output:");
                let out = self.dash_output.lock().unwrap().clone();
                egui::ScrollArea::vertical().id_salt("dash_out").show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut out.as_str())
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                });
            }
            Tab::Scanner => {
                ui.horizontal(|ui| {
                    ui.label("Target:");
                    ui.add(egui::TextEdit::singleline(&mut self.scan_target).desired_width(420.0));
                    if ui.add(btn_neutral("Select File...")).clicked() {
                        if let Some(path) = rfd::FileDialog::new().set_directory(home_dir()).pick_file() {
                            self.scan_target = path.to_string_lossy().into_owned();
                        }
                    }
                    if ui.add(btn_neutral("Select Folder...")).clicked() {
                        if let Some(path) = rfd::FileDialog::new().set_directory(home_dir()).pick_folder() {
                            self.scan_target = path.to_string_lossy().into_owned();
                        }
                    }
                    let scanning = self.scan_running.load(Ordering::SeqCst);
                    if ui.add_enabled(!scanning, btn_primary("Start Scan")).clicked() {
                        self.start_manual_scan();
                    }
                    if ui.add_enabled(scanning, btn_danger("Cancel")).clicked() {
                        self.cancel_manual_scan();
                    }
                });

                ui.add_space(8.0);
                let out = self.scan_output.lock().unwrap().clone();
                egui::ScrollArea::vertical().id_salt("scan_out").show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut out.as_str())
                            .desired_width(f32::INFINITY)
                            .desired_rows(22)
                            .font(egui::TextStyle::Monospace),
                    );
                });
            }
            Tab::Quarantine => {
                ui.label(format!(
                    "Quarantined files are encrypted (ZIP password: infected) inside {} (root-only). Listing, restoring, or deleting prompts for admin authentication.",
                    home_dir().join("clamav_quarantine").display()
                ));
                ui.add_space(6.0);

                let busy = self.task_running.load(Ordering::SeqCst);
                ui.horizontal(|ui| {
                    if ui.add_enabled(!busy, btn_neutral("Load Quarantine List")).clicked() {
                        self.load_quarantine_list();
                    }
                    let has_sel = self.selected_quarantine.is_some();
                    if ui
                        .add_enabled(!busy && has_sel, btn_primary("Restore to ~/clamav_restored"))
                        .clicked()
                    {
                        if let Some(idx) = self.selected_quarantine {
                            if let Some(item) = self.quarantine_items.lock().unwrap().get(idx).cloned() {
                                self.run_privileged_command(
                                    vec![resolve_cmd("clam-restore"), "--restore".to_string(), item.name.clone()],
                                    &format!("Restoring {}...", item.name),
                                    false,
                                    true,
                                );
                                self.selected_quarantine = None;
                            }
                        }
                    }
                    if ui
                        .add_enabled(!busy && has_sel, btn_danger("Delete Permanently"))
                        .clicked()
                    {
                        if let Some(idx) = self.selected_quarantine {
                            if let Some(item) = self.quarantine_items.lock().unwrap().get(idx).cloned() {
                                self.run_privileged_command(
                                    vec![resolve_cmd("clam-restore"), "--delete".to_string(), item.name.clone()],
                                    &format!("Deleting {}...", item.name),
                                    false,
                                    true,
                                );
                                self.selected_quarantine = None;
                            }
                        }
                    }
                });

                ui.add_space(8.0);
                let items = self.quarantine_items.lock().unwrap().clone();
                if items.is_empty() {
                    ui.label("(Click 'Load Quarantine List' to view quarantined archives)");
                } else {
                    egui::ScrollArea::vertical().id_salt("quar_list").show(ui, |ui| {
                        for (idx, item) in items.iter().enumerate() {
                            let selected = self.selected_quarantine == Some(idx);
                            let row_label = format!("{}   |   {}   |   {}", item.name, item.size, item.mtime);
                            if ui.selectable_label(selected, row_label).clicked() {
                                self.selected_quarantine = Some(idx);
                            }
                        }
                    });
                }
            }
            Tab::Logs => {
                let sources = [
                    "All ClamAV EDR Units".to_string(),
                    self.cfg.clamd_service.clone(),
                    self.cfg.clamonacc_service.clone(),
                    self.cfg.watcher_service.clone(),
                    self.cfg.freshclam_service.clone(),
                ];
                let lines_opts = ["100", "300", "500"];

                let mut refresh_clicked = false;
                ui.horizontal(|ui| {
                    ui.label("Source:");
                    egui::ComboBox::from_id_salt("log_src")
                        .selected_text(&sources[self.log_source_idx])
                        .show_ui(ui, |ui| {
                            for (i, s) in sources.iter().enumerate() {
                                ui.selectable_value(&mut self.log_source_idx, i, s);
                            }
                        });
                    ui.label("Lines:");
                    egui::ComboBox::from_id_salt("log_lines")
                        .selected_text(lines_opts[self.log_lines_idx])
                        .show_ui(ui, |ui| {
                            for (i, l) in lines_opts.iter().enumerate() {
                                ui.selectable_value(&mut self.log_lines_idx, i, *l);
                            }
                        });
                    ui.checkbox(&mut self.log_threats_only, "Threats Only (FOUND)");
                    if ui.add(btn_neutral("Refresh Logs")).clicked() {
                        refresh_clicked = true;
                    }
                });
                if refresh_clicked {
                    self.refresh_logs();
                }

                ui.add_space(8.0);
                let text = self.logs_text.lock().unwrap().clone();
                egui::ScrollArea::vertical().id_salt("logs_out").show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut text.as_str())
                            .desired_width(f32::INFINITY)
                            .desired_rows(22)
                            .font(egui::TextStyle::Monospace),
                    );
                });
            }
            Tab::Exclusions => {
                let busy = self.task_running.load(Ordering::SeqCst);
                ui.horizontal(|ui| {
                    if ui.add(btn_neutral("Reload from Config")).clicked() {
                        self.reload_exclusions();
                    }
                    if ui.add_enabled(!busy, btn_primary("Add Folder Exclusion...")).clicked() {
                        if let Some(path) = rfd::FileDialog::new().set_directory(home_dir()).pick_folder() {
                            let canonical = fs::canonicalize(&path).unwrap_or(path);
                            let folder = canonical.to_string_lossy().trim_end_matches('/').to_string();
                            if !self.exclusions.contains(&folder) && !self.cfg.clamd_conf.is_empty() {
                                let line_onaccess = if folder.contains(' ') {
                                    format!("OnAccessExcludePath \"{}\"", folder)
                                } else {
                                    format!("OnAccessExcludePath {}", folder)
                                };
                                let line_regex = format!("ExcludePath ^{}(/|$)", escape_regex_literal(&folder));
                                let conf = &self.cfg.clamd_conf;
                                let script = format!(
                                    "printf '%s\\n%s\\n' {} {} >> {} && systemctl stop {} 2>/dev/null || true; systemctl restart {} && for i in $(seq 1 60); do [ -S {} ] && break; sleep 1; done && systemctl start {}",
                                    shell_quote(&line_regex),
                                    shell_quote(&line_onaccess),
                                    shell_quote(conf),
                                    shell_quote(&self.cfg.clamonacc_service),
                                    shell_quote(&self.cfg.clamd_service),
                                    shell_quote(&self.cfg.clamd_sock),
                                    shell_quote(&self.cfg.clamonacc_service)
                                );
                                self.run_privileged_command(
                                    vec!["/bin/bash".to_string(), "-c".to_string(), script],
                                    &format!("Adding exclusion {folder}..."),
                                    true,
                                    false,
                                );
                            }
                        }
                    }
                    if ui
                        .add_enabled(!busy && self.selected_exclusion.is_some(), btn_danger("Remove Selected"))
                        .clicked()
                    {
                        if let Some(idx) = self.selected_exclusion {
                            if let Some(target) = self.exclusions.get(idx).cloned() {
                                let conf = &self.cfg.clamd_conf;
                                let regex_line = format!("ExcludePath ^{}(/|$)", escape_regex_literal(&target));
                                let py_code = format!(
                                    "import pathlib; p=pathlib.Path({conf:?}); t={target:?}; r={regex_line:?}; lines=[ln for ln in p.read_text().splitlines() if ln.strip() not in (f'OnAccessExcludePath {{t}}', f'OnAccessExcludePath \"{{t}}\"', r)]; p.write_text('\\n'.join(lines)+'\\n')"
                                );
                                let script = format!(
                                    "python3 -c {} && systemctl stop {} 2>/dev/null || true; systemctl restart {} && for i in $(seq 1 60); do [ -S {} ] && break; sleep 1; done && systemctl start {}",
                                    shell_quote(&py_code),
                                    shell_quote(&self.cfg.clamonacc_service),
                                    shell_quote(&self.cfg.clamd_service),
                                    shell_quote(&self.cfg.clamd_sock),
                                    shell_quote(&self.cfg.clamonacc_service)
                                );
                                self.run_privileged_command(
                                    vec!["/bin/bash".to_string(), "-c".to_string(), script],
                                    &format!("Removing exclusion {target}..."),
                                    true,
                                    false,
                                );
                                self.selected_exclusion = None;
                            }
                        }
                    }
                });

                ui.add_space(8.0);
                egui::ScrollArea::vertical().id_salt("excl_list").show(ui, |ui| {
                    for (idx, path) in self.exclusions.iter().enumerate() {
                        let sel = self.selected_exclusion == Some(idx);
                        if ui.selectable_label(sel, path).clicked() {
                            self.selected_exclusion = Some(idx);
                        }
                    }
                });
            }
            Tab::WebFilter => {
                let busy = self.task_running.load(Ordering::SeqCst);
                egui::Grid::new("wf_stats")
                    .striped(true)
                    .num_columns(2)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        ui.strong("Web Filter State:");
                        let color = if self.wf_state == "ENABLED" {
                            egui::Color32::from_rgb(34, 197, 94)
                        } else {
                            egui::Color32::from_rgb(245, 158, 11)
                        };
                        ui.colored_label(color, &self.wf_state);
                        ui.end_row();

                        ui.strong("Blocked Domains (/etc/hosts):");
                        ui.monospace(&self.wf_blocked_domains);
                        ui.end_row();

                        ui.strong("Custom Blacklist / Whitelist:");
                        ui.monospace(format!("{} / {}", self.wf_blacklist_count, self.wf_whitelist_count));
                        ui.end_row();

                        ui.strong("Last Threat Feed Update:");
                        ui.monospace(&self.wf_last_updated);
                        ui.end_row();

                        ui.strong("Daily Intel Auto-Update:");
                        ui.monospace(&self.wf_auto_update);
                        ui.end_row();

                        ui.strong("Sinkhole-CA (HTTPS Block Page):");
                        let ca_c = if self.wf_sinkhole_ca == "installed" {
                            egui::Color32::from_rgb(34, 197, 94)
                        } else {
                            egui::Color32::from_rgb(245, 158, 11)
                        };
                        let ca_label = if self.wf_sinkhole_ca == "installed" {
                            format!("{} (expires: {}, auto-renew ON)", self.wf_sinkhole_ca, self.wf_ca_expires)
                        } else {
                            self.wf_sinkhole_ca.clone()
                        };
                        ui.colored_label(ca_c, ca_label);
                        ui.end_row();
                    });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.add(btn_neutral("Refresh")).clicked() {
                        self.refresh_webfilter();
                    }
                    if ui.add_enabled(!busy, btn_success("Enable Web Filter")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-webfilter"), "enable".to_string()],
                            "Enabling DNS/Hosts Web Filter...",
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy, btn_danger("Disable Web Filter")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-webfilter"), "disable".to_string()],
                            "Disabling Web Filter...",
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy, btn_primary("Update All Feeds")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-webfilter"), "update".to_string()],
                            "Updating threat feeds...",
                            false,
                            false,
                        );
                    }
                    let (timer_btn, timer_arg, timer_style) = if self.wf_auto_update == "active" {
                        ("Disable Daily Auto-Update", "disable-autoupdate", btn_danger("Disable Daily Auto-Update"))
                    } else {
                        ("Enable Daily Auto-Update", "enable-autoupdate", btn_success("Enable Daily Auto-Update"))
                    };
                    let _ = timer_btn;
                    if ui.add_enabled(!busy, timer_style).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-webfilter"), timer_arg.to_string()],
                            "Updating daily Threat Intel timer...",
                            false,
                            false,
                        );
                    }
                    if ui.add(btn_primary("Preview Block Page")).clicked() {
                        let _ = Command::new("xdg-open")
                            .arg("http://127.0.0.2/?domain=coinhive.com")
                            .spawn();
                    }
                    if ui.add_enabled(!busy, btn_primary("Setup Sinkhole-CA")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-webfilter"), "setup-ca".to_string()],
                            "Installing Sinkhole-CA into OS & all browser trust stores...",
                            false,
                            false,
                        );
                    }
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.strong("Filter Categories:");
                    let cats = [
                        ("Malware & Phishing", "malware_phishing", self.wf_cat_malware),
                        ("Botnet C2", "c2_botnet", self.wf_cat_c2),
                        ("Cryptomining", "cryptomining", self.wf_cat_mining),
                        ("Ads & Trackers", "ads_trackers", self.wf_cat_ads),
                        ("Adult & Gambling", "adult_gambling", self.wf_cat_adult),
                    ];
                    for (label, key, enabled) in cats {
                        let btn = if enabled {
                            btn_success(&format!("[ON] {label}"))
                        } else {
                            btn_neutral(&format!("[OFF] {label}"))
                        };
                        if ui.add_enabled(!busy, btn).clicked() {
                            let next = if enabled { "off" } else { "on" };
                            self.run_privileged_command(
                                vec![
                                    resolve_cmd("clam-webfilter"),
                                    "set-category".to_string(),
                                    key.to_string(),
                                    next.to_string(),
                                ],
                                &format!("Setting category {key}={next}..."),
                                false,
                                false,
                            );
                        }
                    }
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label("Domain:");
                    ui.add(egui::TextEdit::singleline(&mut self.wf_domain_input).desired_width(260.0));
                    let dom = self.wf_domain_input.trim().to_string();
                    if ui.add_enabled(!busy && !dom.is_empty(), btn_danger("Blacklist")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-webfilter"), "block".to_string(), dom.clone()],
                            &format!("Blacklisting {dom}..."),
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy && !dom.is_empty(), btn_neutral("Unblock")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-webfilter"), "unblock".to_string(), dom.clone()],
                            &format!("Removing {dom} from blacklist..."),
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy && !dom.is_empty(), btn_primary("Whitelist")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-webfilter"), "allow".to_string(), dom.clone()],
                            &format!("Whitelisting {dom}..."),
                            false,
                            false,
                        );
                    }
                });

                ui.add_space(8.0);
                ui.strong("Custom Lists & Action Output:");
                let combined = format!(
                    "{}\n--- Action Output ---\n{}",
                    self.wf_custom_lists,
                    self.dash_output.lock().unwrap().as_str()
                );
                egui::ScrollArea::vertical().id_salt("wf_scroll").show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut combined.as_str())
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                });
            }
            Tab::AppsFilter => {
                let busy = self.task_running.load(Ordering::SeqCst);
                egui::Grid::new("af_stats")
                    .striped(true)
                    .num_columns(2)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        ui.strong("nftables Apps Filter:");
                        let color = if self.af_state == "ENABLED" {
                            egui::Color32::from_rgb(34, 197, 94)
                        } else {
                            egui::Color32::from_rgb(245, 158, 11)
                        };
                        ui.colored_label(color, &self.af_state);
                        ui.end_row();

                        ui.strong("Blocked IPs/CIDRs:");
                        ui.monospace(&self.af_blocked_ips);
                        ui.end_row();

                        ui.strong("Blocked TCP Ports:");
                        ui.monospace(&self.af_blocked_tcp);
                        ui.end_row();

                        ui.strong("Blocked UDP Ports:");
                        ui.monospace(&self.af_blocked_udp);
                        ui.end_row();

                        ui.strong("OpenSnitch Daemon:");
                        ui.monospace(&self.af_opensnitch);
                        ui.end_row();
                    });

                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.add(btn_neutral("Refresh")).clicked() {
                        self.refresh_appfilter();
                    }
                    if ui.add_enabled(!busy, btn_success("Enable Apps Filter")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-appfilter"), "enable".to_string()],
                            "Enabling nftables Apps Filter...",
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy, btn_danger("Disable Apps Filter")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-appfilter"), "disable".to_string()],
                            "Disabling Apps Filter...",
                            false,
                            false,
                        );
                    }
                    if self.af_opensnitch != "not-installed" {
                        if ui.add_enabled(!busy, btn_success("Start OpenSnitch")).clicked() {
                            self.run_privileged_command(
                                vec![resolve_cmd("clam-appfilter"), "opensnitch-start".to_string()],
                                "Starting OpenSnitch daemon...",
                                false,
                                false,
                            );
                        }
                        if ui.add_enabled(!busy, btn_danger("Stop OpenSnitch")).clicked() {
                            self.run_privileged_command(
                                vec![resolve_cmd("clam-appfilter"), "opensnitch-stop".to_string()],
                                "Stopping OpenSnitch daemon...",
                                false,
                                false,
                            );
                        }
                    }
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label("IP / CIDR:");
                    ui.add(egui::TextEdit::singleline(&mut self.af_ip_input).desired_width(170.0));
                    let ip = self.af_ip_input.trim().to_string();
                    if ui.add_enabled(!busy && !ip.is_empty(), btn_danger("Block IP")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-appfilter"), "block-ip".to_string(), ip.clone()],
                            &format!("Blocking outbound IP {ip}..."),
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy && !ip.is_empty(), btn_neutral("Unblock IP")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-appfilter"), "unblock-ip".to_string(), ip.clone()],
                            &format!("Unblocking IP {ip}..."),
                            false,
                            false,
                        );
                    }
                });

                ui.horizontal(|ui| {
                    ui.label("Port:");
                    let protos = ["tcp", "udp"];
                    egui::ComboBox::from_id_salt("af_proto")
                        .selected_text(protos[self.af_port_proto_idx])
                        .show_ui(ui, |ui| {
                            for (i, p) in protos.iter().enumerate() {
                                ui.selectable_value(&mut self.af_port_proto_idx, i, *p);
                            }
                        });
                    ui.add(egui::TextEdit::singleline(&mut self.af_port_input).desired_width(90.0));
                    let proto = protos[self.af_port_proto_idx].to_string();
                    let port = self.af_port_input.trim().to_string();
                    if ui.add_enabled(!busy && !port.is_empty(), btn_danger("Block Port")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-appfilter"), "block-port".to_string(), proto.clone(), port.clone()],
                            &format!("Blocking outbound {proto}/{port}..."),
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy && !port.is_empty(), btn_neutral("Unblock Port")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-appfilter"), "unblock-port".to_string(), proto.clone(), port.clone()],
                            &format!("Unblocking {proto}/{port}..."),
                            false,
                            false,
                        );
                    }
                });

                ui.horizontal(|ui| {
                    ui.label("Launch App Offline (no internet):");
                    ui.add(egui::TextEdit::singleline(&mut self.af_offline_cmd).desired_width(240.0));
                    let cmd_str = self.af_offline_cmd.trim().to_string();
                    if ui.add_enabled(!cmd_str.is_empty(), btn_primary("Launch Isolated")).clicked() {
                        let appfilter = resolve_cmd("clam-appfilter");
                        let parts: Vec<&str> = cmd_str.split_whitespace().collect();
                        if !parts.is_empty() {
                            let res = Command::new(&appfilter)
                                .arg("run-offline")
                                .args(parts)
                                .spawn();
                            *self.status_bar.lock().unwrap() = match res {
                                Ok(_) => format!("Launched '{cmd_str}' in offline group clamav-no-net"),
                                Err(e) => format!("Failed to launch '{cmd_str}': {e}"),
                            };
                        }
                    }
                });

                ui.add_space(8.0);
                ui.strong("Action Output:");
                let out = self.dash_output.lock().unwrap().clone();
                egui::ScrollArea::vertical().id_salt("af_out").show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut out.as_str())
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                });
            }
            Tab::Firewall => {
                let busy = self.task_running.load(Ordering::SeqCst);
                egui::Grid::new("fw_stats")
                    .striped(true)
                    .num_columns(2)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        ui.strong("Endpoint Firewall:");
                        let color = if self.fw_state == "ENABLED" {
                            egui::Color32::from_rgb(34, 197, 94)
                        } else {
                            egui::Color32::from_rgb(245, 158, 11)
                        };
                        ui.colored_label(color, &self.fw_state);
                        ui.end_row();

                        ui.strong("Blocked Inbound Ports (TCP / UDP):");
                        ui.monospace(format!("{} | {}", self.fw_in_tcp, self.fw_in_udp));
                        ui.end_row();

                        ui.strong("Blocked Outbound Ports (TCP / UDP):");
                        ui.monospace(format!("{} | {}", self.fw_out_tcp, self.fw_out_udp));
                        ui.end_row();

                        ui.strong("Blocked IPs / CIDRs:");
                        ui.monospace(&self.fw_blocked_ips);
                        ui.end_row();
                    });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.add(btn_neutral("Refresh")).clicked() {
                        self.refresh_firewall();
                    }
                    if ui.add_enabled(!busy, btn_success("Enable Firewall")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-firewall"), "enable".to_string()],
                            "Enabling Endpoint Firewall...",
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy, btn_danger("Disable Firewall")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-firewall"), "disable".to_string()],
                            "Disabling Endpoint Firewall...",
                            false,
                            false,
                        );
                    }
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.strong("Firewall Rules:");
                    let toggles = [
                        ("Block ICMP Ping", "icmp", self.fw_block_icmp),
                        ("Block Inbound SSH (22)", "ssh", self.fw_block_ssh),
                        ("Default-Deny Inbound", "default-deny", self.fw_default_deny),
                        ("Anti-Port-Scan", "anti-portscan", self.fw_anti_portscan),
                    ];
                    for (label, key, on) in toggles {
                        let btn = if on {
                            btn_success(&format!("[ON] {label}"))
                        } else {
                            btn_neutral(&format!("[OFF] {label}"))
                        };
                        if ui.add_enabled(!busy, btn).clicked() {
                            let next = if on { "off" } else { "on" };
                            self.run_privileged_command(
                                vec![resolve_cmd("clam-firewall"), "toggle".to_string(), key.to_string(), next.to_string()],
                                &format!("Toggling {key}={next}..."),
                                false,
                                false,
                            );
                        }
                    }
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("Custom Port:");
                    let dirs = ["in", "out"];
                    egui::ComboBox::from_id_salt("fw_dir")
                        .selected_text(dirs[self.fw_dir_idx])
                        .show_ui(ui, |ui| {
                            for (i, d) in dirs.iter().enumerate() {
                                ui.selectable_value(&mut self.fw_dir_idx, i, *d);
                            }
                        });
                    let protos = ["tcp", "udp"];
                    egui::ComboBox::from_id_salt("fw_proto")
                        .selected_text(protos[self.fw_proto_idx])
                        .show_ui(ui, |ui| {
                            for (i, p) in protos.iter().enumerate() {
                                ui.selectable_value(&mut self.fw_proto_idx, i, *p);
                            }
                        });
                    ui.add(egui::TextEdit::singleline(&mut self.fw_port_input).desired_width(80.0));
                    let dir = dirs[self.fw_dir_idx].to_string();
                    let proto = protos[self.fw_proto_idx].to_string();
                    let port = self.fw_port_input.trim().to_string();
                    if ui.add_enabled(!busy && !port.is_empty(), btn_danger("Block Port")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-firewall"), "block-port".to_string(), dir.clone(), proto.clone(), port.clone()],
                            &format!("Blocking {dir} {proto}/{port}..."),
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy && !port.is_empty(), btn_neutral("Unblock Port")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-firewall"), "unblock-port".to_string(), dir.clone(), proto.clone(), port.clone()],
                            &format!("Unblocking {dir} {proto}/{port}..."),
                            false,
                            false,
                        );
                    }
                });

                ui.horizontal(|ui| {
                    ui.label("IPv4 / CIDR:");
                    ui.add(egui::TextEdit::singleline(&mut self.fw_ip_input).desired_width(180.0));
                    let ip = self.fw_ip_input.trim().to_string();
                    if ui.add_enabled(!busy && !ip.is_empty(), btn_danger("Block IP")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-firewall"), "block-ip".to_string(), ip.clone()],
                            &format!("Blocking IP {ip}..."),
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy && !ip.is_empty(), btn_neutral("Unblock IP")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-firewall"), "unblock-ip".to_string(), ip.clone()],
                            &format!("Unblocking IP {ip}..."),
                            false,
                            false,
                        );
                    }
                });

                ui.add_space(8.0);
                ui.strong("Action Output:");
                let out = self.dash_output.lock().unwrap().clone();
                egui::ScrollArea::vertical().id_salt("fw_out").show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut out.as_str())
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                });
            }
            Tab::IdsIps => {
                let busy = self.task_running.load(Ordering::SeqCst);
                let ids_enabled = self.ids_suri_state == "active" || self.ids_ips_state == "active";
                egui::Grid::new("ids_stats")
                    .striped(true)
                    .num_columns(2)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        ui.strong("IDS / IPS State:");
                        let color = if ids_enabled {
                            egui::Color32::from_rgb(34, 197, 94)
                        } else {
                            egui::Color32::from_rgb(245, 158, 11)
                        };
                        ui.colored_label(color, if ids_enabled { "ENABLED" } else { "DISABLED" });
                        ui.end_row();

                        ui.strong("Suricata IDS Package:");
                        ui.monospace(&self.ids_suri_installed);
                        ui.end_row();

                        ui.strong("Suricata Engine / IPS Watcher:");
                        ui.monospace(format!("{} | {}", self.ids_suri_state, self.ids_ips_state));
                        ui.end_row();

                        ui.strong("Monitored Interface / WARP:");
                        ui.monospace(format!("{} | WARP: {}", self.ids_iface, self.ids_warp_status));
                        ui.end_row();

                        ui.strong("SSL/TLS Botnet Mode:");
                        ui.monospace(&self.ids_ssl_mode);
                        ui.end_row();

                        ui.strong("Loaded Rules (ET / SSLBL-JA3):");
                        ui.monospace(format!("{} | {}", self.ids_suri_rules, self.ids_sslbl_rules));
                        ui.end_row();

                        ui.strong("C2/DROP IP Blocklist / Auto-Update:");
                        ui.monospace(format!("{} IPs | Timer: {}", self.ids_c2_count, self.ids_auto_timer));
                        ui.end_row();

                        ui.strong("Last Signature / Intel Update:");
                        ui.monospace(&self.ids_last_updated);
                        ui.end_row();

                        ui.strong("Banned IPs (24h nftables):");
                        ui.monospace(&self.ids_banned_ips);
                        ui.end_row();
                    });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.add(btn_neutral("Refresh")).clicked() {
                        self.refresh_ids();
                    }
                    if ui.add_enabled(!busy, btn_primary("Setup Suricata + IPS")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-ids"), "setup".to_string()],
                            "Installing/configuring Suricata IDS & IPS watcher...",
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy, btn_success("Start IDS/IPS")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-ids"), "start".to_string()],
                            "Starting Suricata IDS & IPS watcher...",
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy, btn_danger("Stop IDS/IPS")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-ids"), "stop".to_string()],
                            "Stopping Suricata IDS & IPS watcher...",
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy, btn_primary("Update All C2 / SSLBL / ET Rules")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-ids"), "update-intel".to_string()],
                            "Updating SSLBL/JA3, Feodo C2, Spamhaus DROP, & ET Open rules...",
                            false,
                            false,
                        );
                    }
                    let (timer_arg, timer_btn) = if self.ids_auto_timer == "active" {
                        ("disable-autoupdate", btn_danger("Disable Daily Auto-Update"))
                    } else {
                        ("enable-autoupdate", btn_success("Enable Daily Auto-Update"))
                    };
                    if ui.add_enabled(!busy, timer_btn).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-ids"), timer_arg.to_string()],
                            "Updating daily IDS/IPS signature auto-update timer...",
                            false,
                            false,
                        );
                    }
                    if self.ids_warp_status != "not-installed" {
                        let (wbtn, wcmd) = if self.ids_warp_status == "connected" {
                            (btn_danger("Disconnect WARP"), "warp-disconnect")
                        } else {
                            (btn_success("Connect WARP"), "warp-connect")
                        };
                        if ui.add(wbtn).clicked() {
                            let _ = Command::new(resolve_cmd("clam-ids")).arg(wcmd).spawn();
                            *self.status_bar.lock().unwrap() = format!("Executed clam-ids {wcmd}");
                        }
                    }
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("IPv4 Address:");
                    ui.add(egui::TextEdit::singleline(&mut self.ids_ban_ip_input).desired_width(180.0));
                    let ip = self.ids_ban_ip_input.trim().to_string();
                    if ui.add_enabled(!busy && !ip.is_empty(), btn_danger("Ban 24h")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-ids"), "ban".to_string(), ip.clone()],
                            &format!("Banning {ip} for 24h..."),
                            false,
                            false,
                        );
                    }
                    if ui.add_enabled(!busy && !ip.is_empty(), btn_neutral("Unban IP")).clicked() {
                        self.run_privileged_command(
                            vec![resolve_cmd("clam-ids"), "unban".to_string(), ip.clone()],
                            &format!("Unbanning {ip}..."),
                            false,
                            false,
                        );
                    }
                });

                ui.add_space(8.0);
                ui.strong("Suricata Alerts (eve.json) & Action Output:");
                let combined = format!(
                    "{}\n--- Action Output ---\n{}",
                    self.ids_alerts_text,
                    self.dash_output.lock().unwrap().as_str()
                );
                egui::ScrollArea::vertical().id_salt("ids_scroll").show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut combined.as_str())
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                });
            }
            Tab::About => {
                ui.heading("Linux ClamAV EDR");
                ui.label("Universal real-time on-access antivirus, web/apps filter, endpoint firewall, and Suricata IDS/IPS control center.");
                ui.add_space(8.0);

                egui::Grid::new("about_meta")
                    .striped(true)
                    .num_columns(2)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        ui.strong("Release Version:");
                        ui.monospace(format!("v{}", env!("CARGO_PKG_VERSION")));
                        ui.end_row();

                        ui.strong("Author:");
                        ui.monospace("@adjieputnug");
                        ui.end_row();

                        ui.strong("License:");
                        ui.monospace("MIT License");
                        ui.end_row();

                        ui.strong("GitHub Repository:");
                        ui.hyperlink("https://github.com/adjieputnug/linux_clamav_edr");
                        ui.end_row();

                        ui.strong("Releases Page:");
                        ui.hyperlink("https://github.com/adjieputnug/linux_clamav_edr/releases");
                        ui.end_row();
                    });

                ui.add_space(10.0);
                ui.strong("Upstream References & Licenses:");
                ui.add_space(4.0);

                egui::ScrollArea::vertical().id_salt("about_refs").show(ui, |ui| {
                    egui::Grid::new("about_ref_grid")
                        .striped(true)
                        .num_columns(3)
                        .spacing([16.0, 6.0])
                        .show(ui, |ui| {
                            ui.strong("Project / Feed");
                            ui.strong("Reference URL");
                            ui.strong("License");
                            ui.end_row();

                            let refs = [
                                ("ClamAV (Cisco Talos)", "https://www.clamav.net/", "GPL-2.0"),
                                ("egui / eframe", "https://github.com/emilk/egui", "MIT / Apache-2.0"),
                                ("ksni (StatusNotifierItem)", "https://github.com/iovxw/ksni", "MIT / Apache-2.0"),
                                ("rfd (Rusty File Dialogs)", "https://github.com/PolyMeilex/rfd", "MIT"),
                                ("rustls", "https://github.com/rustls/rustls", "Apache-2.0 / ISC / MIT"),
                                ("rcgen", "https://github.com/rustls/rcgen", "MIT / Apache-2.0"),
                                ("nftables (Netfilter)", "https://netfilter.org/projects/nftables/", "GPL-2.0"),
                                ("Suricata (OISF)", "https://suricata.io/", "GPL-2.0"),
                                ("Emerging Threats Open", "https://rules.emergingthreats.net/", "BSD"),
                                ("abuse.ch Feodo & SSLBL", "https://abuse.ch/", "CC0 1.0"),
                                ("Malware-Filter Mirrors", "https://gitlab.com/malware-filter/urlhaus-filter", "MIT"),
                                ("Phishing Army", "https://phishing.army/", "MPL-2.0"),
                                ("Spamhaus DROP", "https://www.spamhaus.org/blocklists/do-not-route-or-peer/", "Public Threat Feed"),
                                ("Firebog / RPiList", "https://v.firebog.net/", "Community Open Feed"),
                                ("NoCoin", "https://github.com/hoshsadiq/adblock-nocoin-list", "MIT"),
                                ("StevenBlack Hosts", "https://github.com/StevenBlack/hosts", "MIT"),
                                ("OpenSnitch (Optional)", "https://github.com/evilsocket/opensnitch", "GPL-3.0"),
                                ("Cloudflare WARP CLI", "https://developers.cloudflare.com/warp-client/", "Proprietary Client"),
                                ("Info-ZIP (zip/unzip)", "https://infozip.sourceforge.net/", "Info-ZIP License"),
                                ("libnotify (notify-send)", "https://gitlab.gnome.org/GNOME/libnotify", "LGPL-2.1"),
                            ];

                            for (name, url, lic) in refs {
                                ui.label(name);
                                ui.hyperlink(url);
                                ui.monospace(lic);
                                ui.end_row();
                            }
                        });
                });
            }
        });
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("Usage: clamav-edr-ui [--tray | --blockpage]");
        println!("  --tray       Run lightweight system tray icon in background");
        println!("  --blockpage  Run local Web Filter block page HTTP server (127.0.0.2:80)");
        return;
    }

    if args.iter().any(|a| a == "--tray") {
        run_tray_mode();
        return;
    }

    if args.iter().any(|a| a == "--blockpage") {
        run_blockpage_mode();
        return;
    }

    if let Some(pos) = args.iter().position(|a| a == "--gen-ca") {
        if let (Some(crt), Some(key)) = (args.get(pos + 1), args.get(pos + 2)) {
            run_gen_ca_mode(crt, key);
            return;
        }
        eprintln!("Usage: clamav-edr-ui --gen-ca <ca.crt> <ca.key>");
        std::process::exit(1);
    }

    // Ensure background tray icon is running when Control Center is launched directly
    if !is_tray_running() {
        if let Ok(exe) = env::current_exe() {
            let _ = Command::new(exe).arg("--tray").spawn();
        }
    }

    let cfg = load_env_config();
    let (init_state, _) = compute_protection_state(&cfg);
    let (w, h, rgba) = build_shield_rgba(init_state);

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id("clamav-edr")
            .with_inner_size([1040.0, 680.0])
            .with_min_inner_size([780.0, 540.0])
            .with_icon(Arc::new(egui::IconData {
                rgba,
                width: w,
                height: h,
            })),
        ..Default::default()
    };

    if let Err(e) = eframe::run_native(
        "Linux ClamAV EDR — Security Control Center",
        native_options,
        Box::new(|_cc| Ok(Box::new(ClamAVEdrApp::new()))),
    ) {
        eprintln!("Failed to launch UI: {e}");
        std::process::exit(1);
    }
}
