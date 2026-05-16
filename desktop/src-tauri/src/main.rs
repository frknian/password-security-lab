// Suppresses the CMD/console window on Windows release builds.
// In debug builds the console is kept so stdout/stderr remain visible during development.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use serde_json::{json, Value};
use std::{
    fs::{self, OpenOptions},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::Mutex,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
use tauri::{Manager, State};

const APP_VERSION: &str = "0.1.0";
const REQUIRED_API_VERSION: &str = "v1";
const BACKEND_HOST: &str = "127.0.0.1";
const DEFAULT_BACKEND_PORT: u16 = 8765;
const MAX_WAIT_ATTEMPTS: usize = 30;
const MAX_RESTART_ATTEMPTS: usize = 1;
const WINDOWS_TARGET_TRIPLE: &str = "x86_64-pc-windows-msvc";

struct ProcessState {
    backend: Mutex<Option<Child>>,
    project_dir: PathBuf,
    log_dir: PathBuf,
    selected_port: Mutex<Option<u16>>,
    local_token: Mutex<Option<String>>,
    diagnostics: Mutex<Value>,
}

#[derive(Serialize)]
struct DesktopStatus {
    backend_url: String,
    backend_port: u16,
    backend_healthy: bool,
    backend_version: String,
    api_version: String,
    app_version: String,
    local_token: String,
    diagnostics: Value,
}

#[derive(Serialize)]
struct DiagnosticResult {
    path: String,
    message: String,
}

struct HealthWaitError {
    message: String,
    attempts: usize,
    process_exit_code: Option<i32>,
}

struct PortSelection {
    port: u16,
    existing_health: Option<Value>,
    port_already_in_use: bool,
    conflict_note: String,
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let project_dir = find_project_dir(app.path().resource_dir().ok());
            let log_dir = app
                .path()
                .app_log_dir()
                .unwrap_or_else(|_| project_dir.join("desktop-logs"));
            fs::create_dir_all(&log_dir).ok();
            app.manage(ProcessState {
                backend: Mutex::new(None),
                project_dir,
                log_dir,
                selected_port: Mutex::new(None),
                local_token: Mutex::new(None),
                diagnostics: Mutex::new(json!({})),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            start_local_lab,
            desktop_status,
            desktop_logs,
            open_reports_dir,
            create_startup_diagnostic
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                if let Some(state) = window.try_state::<ProcessState>() {
                    stop_children(&state);
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running Password Security Lab desktop app");
}

#[tauri::command]
fn start_local_lab(state: State<ProcessState>) -> Result<DesktopStatus, String> {
    fs::create_dir_all(&state.log_dir).map_err(|err| friendly_io_error("Log klasörü oluşturulamadı", err))?;
    fs::create_dir_all(state.project_dir.join("reports")).ok();
    fs::create_dir_all(state.project_dir.join("diagnostics")).ok();

    let token = generate_token().map_err(|err| format!("Local oturum token üretilemedi: {err}"))?;
    *state.local_token.lock().map_err(|err| err.to_string())? = Some(token.clone());

    let mut last_error = String::new();
    let mut last_health_attempts = 0;
    let mut last_exit_code = None;
    let backend_path = sidecar_path(&state.project_dir, "backend-server");
    let selection = select_backend_port(DEFAULT_BACKEND_PORT, 20)
        .map_err(|err| format!("Local analiz motoru icin uygun port bulunamadi: {err}"))?;
    let port_already_in_use = selection.port_already_in_use;
    let mut reused_existing_backend = false;
    let port_conflict_note = selection.conflict_note.clone();
    *state.selected_port.lock().map_err(|err| err.to_string())? = Some(selection.port);

    if let Some(health) = selection.existing_health {
        reused_existing_backend = true;
        let api_version = health
            .get("api_version")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let backend_version = health
            .get("backend_version")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let version_ok = api_version == REQUIRED_API_VERSION;
        let diagnostics = diagnostic_payload(
            &state,
            selection.port,
            &backend_path,
            if version_ok { "" } else { "Mevcut backend bulundu ancak API surumu uyumsuz." },
            version_ok,
            &backend_version,
            &api_version,
            0,
            1,
            None,
            port_already_in_use,
            reused_existing_backend,
            &port_conflict_note,
        );
        *state.diagnostics.lock().map_err(|err| err.to_string())? = diagnostics.clone();
        if !version_ok {
            return Err("Uygulama bilesenleri uyumsuz gorunuyor. Lutfen uygulamayi guncelleyin veya yeniden kurun.".to_string());
        }
        return Ok(DesktopStatus {
            backend_url: backend_url(selection.port),
            backend_port: selection.port,
            backend_healthy: true,
            backend_version,
            api_version,
            app_version: APP_VERSION.to_string(),
            local_token: token,
            diagnostics,
        });
    }
    for restart in 0..=MAX_RESTART_ATTEMPTS {
        let port = selection.port;
        let _legacy_port_probe = Some(port)
            .ok_or_else(|| "Local analiz motoru için uygun port bulunamadı.".to_string())?;
        *state.selected_port.lock().map_err(|err| err.to_string())? = Some(port);
        let backend_url = backend_url(port);
        let mut child = match spawn_backend(&state.project_dir, &state.log_dir, port, &token, &backend_path) {
            Ok(child) => child,
            Err(err) => {
                last_error = err;
                last_health_attempts = 0;
                last_exit_code = None;
                let diagnostics = diagnostic_payload(
                    &state,
                    port,
                    &backend_path,
                    &last_error,
                    false,
                    "unknown",
                    "unknown",
                    restart,
                    last_health_attempts,
                    last_exit_code,
                    port_already_in_use,
                    reused_existing_backend,
                    &port_conflict_note,
                );
                if let Ok(mut stored) = state.diagnostics.lock() {
                    *stored = diagnostics;
                }
                thread::sleep(Duration::from_millis(500));
                continue;
            }
        };

        match wait_for_health(&backend_url, &mut child, MAX_WAIT_ATTEMPTS) {
            Ok((health, attempts)) => {
                let api_version = health
                    .get("api_version")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                if api_version != REQUIRED_API_VERSION {
                    last_error = "Uygulama bileşenleri uyumsuz görünüyor. Lütfen uygulamayı güncelleyin veya yeniden kurun.".to_string();
                    last_health_attempts = attempts;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                let backend_version = health
                    .get("backend_version")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let diagnostics = diagnostic_payload(
                    &state,
                    port,
                    &backend_path,
                    "",
                    true,
                    &backend_version,
                    &api_version,
                    restart,
                    attempts,
                    None,
                    port_already_in_use,
                    reused_existing_backend,
                    &port_conflict_note,
                );
                *state.diagnostics.lock().map_err(|err| err.to_string())? = diagnostics.clone();
                *state.backend.lock().map_err(|err| err.to_string())? = Some(child);
                return Ok(DesktopStatus {
                    backend_url,
                    backend_port: port,
                    backend_healthy: true,
                    backend_version,
                    api_version,
                    app_version: APP_VERSION.to_string(),
                    local_token: token,
                    diagnostics,
                });
            }
            Err(err) => {
                last_error = err.message;
                last_health_attempts = err.attempts;
                last_exit_code = err.process_exit_code;
                let _ = child.kill();
                let _ = child.wait();
                thread::sleep(Duration::from_millis(500));
            }
        }
    }

    let port = state.selected_port.lock().ok().and_then(|guard| *guard).unwrap_or(DEFAULT_BACKEND_PORT);
    let backend_path = sidecar_path(&state.project_dir, "backend-server");
    let diagnostics = diagnostic_payload(
        &state,
        port,
        &backend_path,
        &last_error,
        false,
        "unknown",
        "unknown",
        MAX_RESTART_ATTEMPTS,
        last_health_attempts,
        last_exit_code,
        port_already_in_use,
        reused_existing_backend,
        &port_conflict_note,
    );
    if let Ok(mut stored) = state.diagnostics.lock() {
        *stored = diagnostics;
    }
    Err("Local analiz motoru başlatılamadı. Lütfen uygulamayı yeniden başlatın.".to_string())
}

#[tauri::command]
fn desktop_status(state: State<ProcessState>) -> DesktopStatus {
    let port = state.selected_port.lock().ok().and_then(|guard| *guard).unwrap_or(DEFAULT_BACKEND_PORT);
    let token = state.local_token.lock().ok().and_then(|guard| guard.clone()).unwrap_or_default();
    let health = health_json(&backend_url(port)).ok();
    DesktopStatus {
        backend_url: backend_url(port),
        backend_port: port,
        backend_healthy: health.is_some(),
        backend_version: health
            .as_ref()
            .and_then(|value| value.get("backend_version"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        api_version: health
            .as_ref()
            .and_then(|value| value.get("api_version"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        app_version: APP_VERSION.to_string(),
        local_token: token,
        diagnostics: state.diagnostics.lock().map(|guard| guard.clone()).unwrap_or_else(|_| json!({})),
    }
}

#[tauri::command]
fn desktop_logs(state: State<ProcessState>) -> Result<String, String> {
    let stdout = fs::read_to_string(state.log_dir.join("backend.stdout.log")).unwrap_or_default();
    let stderr = fs::read_to_string(state.log_dir.join("backend.stderr.log")).unwrap_or_default();
    let legacy = fs::read_to_string(state.log_dir.join("backend.log")).unwrap_or_default();
    Ok(format!(
        "== Backend stdout ==\n{}\n\n== Backend stderr ==\n{}\n\n== Legacy backend log ==\n{}",
        redact_text(&tail(&stdout, 8000)),
        redact_text(&tail(&stderr, 8000)),
        redact_text(&tail(&legacy, 4000))
    ))
}

#[tauri::command]
fn open_reports_dir(state: State<ProcessState>) -> Result<(), String> {
    let reports_dir = state.project_dir.join("reports");
    fs::create_dir_all(&reports_dir).map_err(|err| err.to_string())?;
    Command::new("explorer")
        .arg(reports_dir)
        .spawn()
        .map_err(|err| err.to_string())?;
    Ok(())
}

#[tauri::command]
fn create_startup_diagnostic(state: State<ProcessState>) -> Result<DiagnosticResult, String> {
    let diagnostics_dir = state.project_dir.join("diagnostics");
    fs::create_dir_all(&diagnostics_dir).map_err(|err| err.to_string())?;
    let stamp = unix_timestamp();
    let path = diagnostics_dir.join(format!("startup-diagnostic-{stamp}.json"));
    let payload = state.diagnostics.lock().map(|guard| guard.clone()).unwrap_or_else(|_| json!({}));
    let safe_payload = redact_json(payload);
    fs::write(&path, serde_json::to_string_pretty(&safe_payload).map_err(|err| err.to_string())?)
        .map_err(|err| err.to_string())?;
    Ok(DiagnosticResult {
        path: path.to_string_lossy().to_string(),
        message: "Tanılama raporu oluşturuldu.".to_string(),
    })
}

fn spawn_backend(
    project_dir: &Path,
    log_dir: &Path,
    port: u16,
    token: &str,
    sidecar: &Path,
) -> Result<Child, String> {
    let stdout = log_file(log_dir, "backend.stdout.log")?;
    let stderr = log_file(log_dir, "backend.stderr.log")?;
    let sidecar_temp_dir = log_dir.join("sidecar-temp");
    fs::create_dir_all(&sidecar_temp_dir).map_err(|err| {
        format!(
            "Backend sidecar geçici klasörü oluşturulamadı: {} ({err})",
            sidecar_temp_dir.to_string_lossy()
        )
    })?;
    let mut command = if sidecar.exists() {
        Command::new(sidecar)
    } else if cfg!(debug_assertions) {
        let mut fallback = Command::new("py");
        fallback.args([
            "-m",
            "uvicorn",
            "backend.main:app",
            "--host",
            BACKEND_HOST,
            "--port",
            &port.to_string(),
        ]);
        fallback
    } else {
        return Err(format!(
            "Backend sidecar bulunamadı: {}",
            sidecar.to_string_lossy()
        ));
    };
    command
        .env("PSL_BACKEND_HOST", BACKEND_HOST)
        .env("PSL_BACKEND_PORT", port.to_string())
        .env("PSL_LOCAL_API_TOKEN", token)
        .env("PSL_DESKTOP_MODE", "1")
        .env(
            "PSL_LOCAL_DATA_DIR",
            log_dir
                .parent()
                .unwrap_or(project_dir)
                .join("data")
                .as_os_str(),
        )
        .env("TMP", sidecar_temp_dir.as_os_str())
        .env("TEMP", sidecar_temp_dir.as_os_str())
        .current_dir(project_dir)
        .stdout(stdout)
        .stderr(stderr);
    #[cfg(target_os = "windows")]
    {
        command.creation_flags(0x08000000);
    }
    command
        .spawn()
        .map_err(|err| format!("Backend başlatılamadı: {err}"))
}

fn stop_children(state: &ProcessState) {
    if let Ok(mut backend) = state.backend.lock() {
        if let Some(child) = backend.as_mut() {
            let _ = child.kill();
        }
        *backend = None;
    }
}

fn wait_for_health(base_url: &str, child: &mut Child, attempts: usize) -> Result<(Value, usize), HealthWaitError> {
    for attempt in 1..=attempts {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Err(HealthWaitError {
                    message: format!("Backend process erken kapandı: {status}"),
                    attempts: attempt,
                    process_exit_code: status.code(),
                });
            }
            Ok(None) => {}
            Err(err) => {
                return Err(HealthWaitError {
                    message: format!("Backend process durumu okunamadı: {err}"),
                    attempts: attempt,
                    process_exit_code: None,
                });
            }
        }
        if let Ok(health) = health_json(base_url) {
            return Ok((health, attempt));
        }
        thread::sleep(Duration::from_millis(500));
    }
    Err(HealthWaitError {
        message: "Health check zaman aşımına uğradı.".to_string(),
        attempts,
        process_exit_code: None,
    })
}

fn health_json(base_url: &str) -> Result<Value, String> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(800))
        .build()
        .map_err(|err| err.to_string())?
        .get(format!("{base_url}/api/health"))
        .send()
        .map_err(|err| err.to_string())?
        .json::<Value>()
        .map_err(|err| err.to_string())
}

fn select_backend_port(start: u16, span: u16) -> Result<PortSelection, String> {
    let mut notes: Vec<String> = Vec::new();
    for port in start..start.saturating_add(span) {
        let url = backend_url(port);
        if port == DEFAULT_BACKEND_PORT {
            if let Ok(health) = health_json(&url) {
                if is_password_security_lab_health(&health) {
                    return Ok(PortSelection {
                        port,
                        existing_health: Some(health),
                        port_already_in_use: true,
                        conflict_note: "Default portta mevcut Password Security Lab backend kullanildi.".to_string(),
                    });
                }
                notes.push(format!("Port {port} baska bir servis tarafindan kullaniliyor."));
                continue;
            }
        }

        if port_is_available(port) {
            return Ok(PortSelection {
                port,
                existing_health: None,
                port_already_in_use: false,
                conflict_note: notes.join(" "),
            });
        }

        match health_json(&url) {
            Ok(health) if is_password_security_lab_health(&health) => {
                return Ok(PortSelection {
                    port,
                    existing_health: Some(health),
                    port_already_in_use: true,
                    conflict_note: format!("Port {port} uzerinde mevcut Password Security Lab backend kullanildi."),
                });
            }
            Ok(_) => notes.push(format!("Port {port} dolu ancak Password Security Lab backend degil.")),
            Err(err) => notes.push(format!("Port {port} dolu veya cevap vermiyor: {err}")),
        }
    }
    Err(if notes.is_empty() {
        "Uygun port bulunamadi.".to_string()
    } else {
        notes.join(" ")
    })
}

fn is_password_security_lab_health(health: &Value) -> bool {
    health.get("status").and_then(Value::as_str) == Some("ok")
        && health.get("app_name").and_then(Value::as_str) == Some("Password Security Lab")
}

fn port_is_available(port: u16) -> bool {
    TcpListener::bind((BACKEND_HOST, port)).is_ok()
}

fn backend_url(port: u16) -> String {
    format!("http://{BACKEND_HOST}:{port}")
}

fn log_file(log_dir: &Path, name: &str) -> Result<std::fs::File, String> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_dir.join(name))
        .map_err(|err| err.to_string())
}

fn tail(text: &str, max_chars: usize) -> String {
    if text.len() <= max_chars {
        return text.to_string();
    }
    let byte_offset = text.len().saturating_sub(max_chars);
    let safe_offset = (byte_offset..text.len())
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(text.len());
    text[safe_offset..].to_string()
}

fn find_project_dir(resource_dir: Option<PathBuf>) -> PathBuf {
    if let Some(resource_dir) = resource_dir {
        let candidate = resource_dir.join("password_security_lab");
        if candidate.join("backend").exists() {
            return candidate;
        }
        if resource_dir.join("backend").exists() {
            return resource_dir;
        }
    }
    if !cfg!(debug_assertions) {
        if let Ok(current_exe) = std::env::current_exe() {
            if let Some(exe_dir) = current_exe.parent() {
                return exe_dir.to_path_buf();
            }
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn sidecar_path(project_dir: &Path, name: &str) -> PathBuf {
    let release_name = format!("{name}.exe");
    let target_name = format!("{name}-{WINDOWS_TARGET_TRIPLE}.exe");
    let dev_path = project_dir
        .join("desktop")
        .join("src-tauri")
        .join("binaries")
        .join(&target_name);
    let mut candidates = Vec::new();
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(exe_dir) = current_exe.parent() {
            candidates.push(exe_dir.join(&release_name));
            candidates.push(exe_dir.join(&target_name));
            candidates.push(exe_dir.join("resources").join(&release_name));
            candidates.push(exe_dir.join("resources").join(&target_name));
        }
    }
    candidates.push(dev_path.clone());
    candidates.push(
        project_dir
            .join("desktop")
            .join("src-tauri")
            .join("binaries")
            .join(&release_name),
    );
    candidates.push(project_dir.join(&release_name));
    candidates.push(project_dir.join(&target_name));
    candidates.push(project_dir.join("resources").join(&release_name));
    candidates.push(project_dir.join("resources").join(&target_name));
    candidates
        .into_iter()
        .find(|candidate| candidate.exists())
        .unwrap_or(dev_path)
}

fn generate_token() -> Result<String, String> {
    let mut bytes = [0_u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|err| err.to_string())?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
}

fn diagnostic_payload(
    state: &ProcessState,
    port: u16,
    backend_path: &Path,
    last_error: &str,
    health_ok: bool,
    backend_version: &str,
    api_version: &str,
    restart_attempts: usize,
    health_attempts: usize,
    process_exit_code: Option<i32>,
    port_already_in_use: bool,
    reused_existing_backend: bool,
    port_conflict_note: &str,
) -> Value {
    let stdout_tail = fs::read_to_string(state.log_dir.join("backend.stdout.log"))
        .map(|text| redact_text(&tail(&text, 8000)))
        .unwrap_or_default();
    let stderr_tail = fs::read_to_string(state.log_dir.join("backend.stderr.log"))
        .map(|text| redact_text(&tail(&text, 8000)))
        .unwrap_or_default();
    json!({
        "app_version": APP_VERSION,
        "frontend_version": APP_VERSION,
        "backend_version": backend_version,
        "api_version": api_version,
        "required_api_version": REQUIRED_API_VERSION,
        "selected_backend_port": port,
        "backend_url": backend_url(port),
        "port_already_in_use": port_already_in_use,
        "reused_existing_backend": reused_existing_backend,
        "port_conflict_note": port_conflict_note,
        "backend_executable_path": backend_path.to_string_lossy(),
        "backend_executable_exists": backend_path.exists(),
        "reports_dir_exists": state.project_dir.join("reports").exists(),
        "diagnostics_dir_exists": state.project_dir.join("diagnostics").exists(),
        "log_dir": state.log_dir.to_string_lossy(),
        "sidecar_temp_dir": state.log_dir.join("sidecar-temp").to_string_lossy(),
        "sidecar_temp_dir_exists": state.log_dir.join("sidecar-temp").exists(),
        "health_check_result": health_ok,
        "health_attempts": health_attempts,
        "process_exit_code": process_exit_code,
        "stdout_tail": stdout_tail,
        "stderr_tail": stderr_tail,
        "stdout": stdout_tail,
        "stderr": stderr_tail,
        "startup_logs": {
            "stdout_tail": stdout_tail,
            "stderr_tail": stderr_tail,
        },
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "timestamp": unix_timestamp(),
        "error_message": last_error,
        "last_error": last_error,
        "version_compatible": api_version == REQUIRED_API_VERSION,
        "port_status": if health_ok { "ready" } else { "unavailable" },
        "token_generated": state.local_token.lock().map(|guard| guard.is_some()).unwrap_or(false),
        "backend_localhost_binding": true,
        "restart_attempts": restart_attempts,
    })
}

fn redact_json(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| {
                    let lowered = key.to_lowercase();
                    if lowered != "token_generated"
                        && (lowered.contains("token") || lowered.contains("password") || lowered.contains("hash"))
                    {
                        (key, Value::String("[REDACTED]".to_string()))
                    } else {
                        (key, redact_json(value))
                    }
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(redact_json).collect()),
        other => other,
    }
}

fn redact_text(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut remaining = text;
    let needle = "PSL_LOCAL_API_TOKEN=";
    while let Some(pos) = remaining.find(needle) {
        result.push_str(&remaining[..pos]);
        result.push_str("PSL_LOCAL_API_TOKEN=[REDACTED]");
        let after_key = pos + needle.len();
        let value_end = remaining[after_key..]
            .find(|c: char| c.is_whitespace() || c == '\'' || c == '"')
            .map(|i| after_key + i)
            .unwrap_or(remaining.len());
        remaining = &remaining[value_end..];
    }
    result.push_str(remaining);
    result
}

fn friendly_io_error(prefix: &str, err: std::io::Error) -> String {
    format!("{prefix}: {err}")
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
