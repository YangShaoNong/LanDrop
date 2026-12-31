use serde::Serialize;
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use tauri::{Manager, RunEvent, State};

const DEFAULT_BACKEND_PORT: u16 = 8765;

#[derive(Debug, Clone, Serialize)]
pub struct ShellInfo {
    pub shell: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub backend_running: bool,
    pub backend_port: u16,
    pub backend_error: Option<String>,
    pub software_render: bool,
}

struct BackendInner {
    child: Option<Child>,
    port: u16,
    last_error: Option<String>,
    software_render: bool,
}

pub struct BackendManager {
    inner: Mutex<BackendInner>,
}

impl BackendManager {
    pub fn new() -> Self {
        let port = env::var("LANDROP_PORT")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_BACKEND_PORT);

        Self {
            inner: Mutex::new(BackendInner {
                child: None,
                port,
                last_error: None,
                software_render: detect_software_render(),
            }),
        }
    }

    pub fn start(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            Self::stop_locked(&mut guard);
            Self::spawn_locked(&mut guard);
        }
    }

    pub fn restart(&self) -> ShellInfo {
        if let Ok(mut guard) = self.inner.lock() {
            Self::stop_locked(&mut guard);
            Self::spawn_locked(&mut guard);
            Self::snapshot_locked(&mut guard)
        } else {
            ShellInfo {
                shell: "tauri-v2",
                os: env::consts::OS,
                arch: env::consts::ARCH,
                backend_running: false,
                backend_port: DEFAULT_BACKEND_PORT,
                backend_error: Some("后端状态锁异常".to_string()),
                software_render: detect_software_render(),
            }
        }
    }

    pub fn stop(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            Self::stop_locked(&mut guard);
        }
    }

    pub fn info(&self) -> ShellInfo {
        if let Ok(mut guard) = self.inner.lock() {
            Self::snapshot_locked(&mut guard)
        } else {
            ShellInfo {
                shell: "tauri-v2",
                os: env::consts::OS,
                arch: env::consts::ARCH,
                backend_running: false,
                backend_port: DEFAULT_BACKEND_PORT,
                backend_error: Some("后端状态锁异常".to_string()),
                software_render: detect_software_render(),
            }
        }
    }

    fn stop_locked(guard: &mut BackendInner) {
        if let Some(mut child) = guard.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn spawn_locked(guard: &mut BackendInner) {
        guard.last_error = None;
        let port_str = guard.port.to_string();

        // 1. Prefer explicit or bundled sidecar binary when present.
        if let Some(bin_path) = find_sidecar_binary() {
            let mut cmd = Command::new(&bin_path);
            cmd.args(["--no-browser", "--port", &port_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            configure_background_command(&mut cmd);

            match cmd.spawn() {
                Ok(child) => {
                    guard.child = Some(child);
                    return;
                }
                Err(err) => {
                    guard.last_error = Some(format!(
                        "启动本地后端程序失败 ({}): {}",
                        bin_path.display(),
                        err
                    ));
                    return;
                }
            }
        }

        // 2. Fallback to Python script `landrop.py` in workspace/app directory.
        let Some(script_path) = find_python_entrypoint() else {
            guard.last_error = Some(
                "未找到本地后端入口（landrop.py 或 sidecar 可执行文件），请检查安装目录或设置 LANDROP_ROOT / LANDROP_BACKEND_BIN"
                    .to_string(),
            );
            return;
        };

        let work_dir = script_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        let python_candidates: &[&str] = if cfg!(target_os = "windows") {
            &["python", "py", "python3"]
        } else {
            &["python3", "python"]
        };

        let mut last_spawn_err: Option<String> = None;
        for py in python_candidates {
            let mut cmd = Command::new(py);
            cmd.current_dir(&work_dir)
                .arg(&script_path)
                .args(["--no-browser", "--port", &port_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            configure_background_command(&mut cmd);

            match cmd.spawn() {
                Ok(child) => {
                    guard.child = Some(child);
                    guard.last_error = None;
                    return;
                }
                Err(err) => {
                    last_spawn_err = Some(format!("{}: {}", py, err));
                }
            }
        }

        guard.last_error = Some(format!(
            "无法启动 Python 后端 ({}): {}",
            script_path.display(),
            last_spawn_err.unwrap_or_else(|| "未找到可用 Python 解释器".to_string())
        ));
    }

    fn snapshot_locked(guard: &mut BackendInner) -> ShellInfo {
        let mut running = false;
        if let Some(child) = guard.child.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    running = true;
                }
                Ok(Some(status)) => {
                    guard.child = None;
                    guard.last_error = Some(format!(
                        "后端进程已退出（{}），可能是端口 {} 被占用或依赖异常",
                        status, guard.port
                    ));
                }
                Err(err) => {
                    guard.child = None;
                    guard.last_error = Some(format!("查询后端进程状态失败: {}", err));
                }
            }
        }

        ShellInfo {
            shell: "tauri-v2",
            os: env::consts::OS,
            arch: env::consts::ARCH,
            backend_running: running,
            backend_port: guard.port,
            backend_error: guard.last_error.clone(),
            software_render: guard.software_render,
        }
    }
}

impl Default for BackendManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for BackendManager {
    fn drop(&mut self) {
        self.stop();
    }
}

fn detect_software_render() -> bool {
    env::var("LANDROP_CPU_RENDER")
        .map(|val| {
            matches!(
                val.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn find_sidecar_binary() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("LANDROP_BACKEND_BIN") {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return Some(p);
        }
    }

    let exe_dir = env::current_exe().ok()?.parent()?.to_path_buf();
    let names: &[&str] = if cfg!(target_os = "windows") {
        &["landrop-backend.exe", "landrop-server.exe"]
    } else {
        &["landrop-backend", "landrop-server"]
    };

    for dir in [exe_dir.clone(), exe_dir.join("resources")] {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

fn find_python_entrypoint() -> Option<PathBuf> {
    let mut search_dirs: Vec<PathBuf> = Vec::new();

    if let Ok(root) = env::var("LANDROP_ROOT") {
        let trimmed = root.trim();
        if !trimmed.is_empty() {
            search_dirs.push(PathBuf::from(trimmed));
        }
    }

    if let Ok(cwd) = env::current_dir() {
        search_dirs.push(cwd.clone());
        if let Some(parent) = cwd.parent() {
            search_dirs.push(parent.to_path_buf());
        }
    }

    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(6) {
            search_dirs.push(ancestor.to_path_buf());
            search_dirs.push(ancestor.join("Resources"));
        }
    }

    for dir in search_dirs {
        let candidate = dir.join("landrop.py");
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    None
}

#[cfg(target_os = "windows")]
fn configure_background_command(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(target_os = "windows"))]
fn configure_background_command(_cmd: &mut Command) {}

fn expand_user_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(home) = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE")) {
            return PathBuf::from(home);
        }
    } else if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE")) {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(trimmed)
}

#[tauri::command]
fn get_shell_info(state: State<'_, BackendManager>) -> ShellInfo {
    state.info()
}

#[tauri::command]
fn restart_backend(state: State<'_, BackendManager>) -> ShellInfo {
    state.restart()
}

#[tauri::command]
fn open_directory(path: String) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("目录路径不能为空".to_string());
    }

    let resolved = expand_user_path(trimmed);
    let target = if resolved.is_file() {
        resolved
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(resolved)
    } else {
        resolved
    };

    if !target.exists() {
        return Err(format!("目标路径不存在: {}", target.display()));
    }

    #[cfg(target_os = "macos")]
    let spawn_result = Command::new("open").arg(&target).spawn();

    #[cfg(target_os = "windows")]
    let spawn_result = Command::new("explorer").arg(&target).spawn();

    #[cfg(all(unix, not(target_os = "macos")))]
    let spawn_result = Command::new("xdg-open").arg(&target).spawn();

    spawn_result
        .map(|_| ())
        .map_err(|err| format!("打开目录失败 ({}): {}", target.display(), err))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .manage(BackendManager::new())
        .setup(|app| {
            // Non-blocking sidecar launch: native window opens immediately even if backend fails.
            let backend = app.state::<BackendManager>();
            backend.start();
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_shell_info,
            restart_backend,
            open_directory
        ])
        .build(tauri::generate_context!())
        .expect("error while building LanDrop Tauri application");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let backend = app_handle.state::<BackendManager>();
            backend.stop();
        }
    });
}
