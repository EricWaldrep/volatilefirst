//! Native Win32 Graphical User Interface (GUI) for on-scene responders.

use crate::core::encryption::{EncryptionSnapshot, POWER_OFF_WARNING};
use crate::core::paths::{default_plugins_dir, timestamped_case_folder};
use crate::core::runner::{run_collection_with_hooks, CollectionConfig, CollectionHooks};
use crate::error::{Result, VfError};
use crate::platform::default_platform;
use crate::version::{COMPANY, PRODUCT_NAME, TAGLINE};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateSolidBrush, DeleteObject, GetSysColorBrush, SetBkColor, SetTextColor, UpdateWindow,
    COLOR_WINDOW, HBRUSH,
};
use windows::Win32::System::Console::{FreeConsole, GetConsoleWindow};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::Shell::{SHBrowseForFolderW, BIF_RETURNONLYFSDIRS, BROWSEINFOW};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, GetWindowTextW,
    LoadCursorW, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW, SendMessageW,
    SetWindowTextW, ShowWindow, TranslateMessage, BN_CLICKED, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT,
    ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, HMENU, IDC_ARROW, MB_ICONWARNING, MB_OK, MB_YESNO,
    MSG, SW_HIDE, SW_SHOW, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND,
    WM_CTLCOLORSTATIC, WM_DESTROY, WM_SETFONT, WNDCLASSW, WS_BORDER, WS_CHILD, WS_OVERLAPPEDWINDOW,
    WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

const ID_OUTPUT: i32 = 101;
const ID_PLUGINS: i32 = 102;
const ID_EXAMINER: i32 = 103;
const ID_CASE: i32 = 104;
const ID_CLIPBOARD: i32 = 105;
const ID_IMAGE: i32 = 106;
const ID_EFS: i32 = 107;
const ID_VSS: i32 = 108;
const ID_START: i32 = 109;
const ID_LOG: i32 = 110;
const ID_WARNING: i32 = 111;
const ID_STATUS: i32 = 112;
const ID_CANCEL: i32 = 113;
const ID_BROWSE_OUTPUT: i32 = 114;
const ID_BROWSE_PLUGINS: i32 = 115;
const ID_SOURCES: i32 = 116;
const ID_AUTHORITY: i32 = 117;

const WM_VF_PROGRESS: u32 = WM_APP + 1;
const WM_VF_DONE: u32 = WM_APP + 2;
const WM_VF_ENCRYPT: u32 = WM_APP + 3;

struct GuiState {
    warning: isize,
    log: isize,
    status: isize,
    start: isize,
    cancel_btn: isize,
    running: bool,
    warning_brush: isize,
    cancel_flag: Arc<AtomicBool>,
    last_progress: String,
    last_warning: String,
    last_result: Option<std::result::Result<crate::core::runner::CollectionReport, String>>,
}

fn hwnd_from(value: isize) -> HWND {
    HWND(value as *mut core::ffi::c_void)
}

fn hwnd_to(hwnd: HWND) -> isize {
    hwnd.0 as isize
}

static STATE: Mutex<Option<GuiState>> = Mutex::new(None);

fn with_state<F: FnOnce(&GuiState)>(f: F) {
    if let Ok(guard) = STATE.lock() {
        if let Some(state) = guard.as_ref() {
            f(state);
        }
    }
}

fn with_state_mut<F: FnOnce(&mut GuiState)>(f: F) {
    if let Ok(mut guard) = STATE.lock() {
        if let Some(state) = guard.as_mut() {
            f(state);
        }
    }
}

pub fn run_gui() -> Result<()> {
    unsafe {
        let console = GetConsoleWindow();
        if !console.0.is_null() {
            let _ = ShowWindow(console, SW_HIDE);
            let _ = FreeConsole();
        }
        let instance = GetModuleHandleW(None).map_err(|e| VfError::msg(e.to_string()))?;
        let class_name = wide("VolatileFirstWnd");
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            hInstance: instance.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: GetSysColorBrush(COLOR_WINDOW),
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);
        let title = wide(&format!("{PRODUCT_NAME}  |  {TAGLINE}"));
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            980,
            820,
            None,
            None,
            instance,
            None,
        )
        .map_err(|e| VfError::msg(format!("Unable to create the Graphical User Interface (GUI) window: {e}")))?;
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).into() {
            if windows::Win32::UI::WindowsAndMessaging::IsDialogMessageW(hwnd, &msg).as_bool() {
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        windows::Win32::UI::WindowsAndMessaging::WM_CREATE => {
            create_controls(hwnd);
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xffff) as i32;
            let code = ((wparam.0 >> 16) & 0xffff) as u32;
            if code == BN_CLICKED {
                match id {
                    ID_START => start_collection(hwnd),
                    ID_CANCEL => request_cancel(),
                    ID_BROWSE_OUTPUT => browse_into(hwnd, ID_OUTPUT),
                    ID_BROWSE_PLUGINS => browse_into(hwnd, ID_PLUGINS),
                    _ => {}
                }
            }
            LRESULT(0)
        }
        WM_VF_PROGRESS => {
            with_state(|state| {
                set_text_hwnd(hwnd_from(state.status), &state.last_progress);
                append_log(&state.last_progress);
            });
            LRESULT(0)
        }
        WM_VF_ENCRYPT => {
            with_state(|state| {
                let _ = ShowWindow(hwnd_from(state.warning), SW_SHOW);
                set_text_hwnd(hwnd_from(state.warning), &state.last_warning);
            });
            message(hwnd, POWER_OFF_WARNING);
            LRESULT(0)
        }
        WM_VF_DONE => {
            finish_collection(hwnd);
            LRESULT(0)
        }
        WM_CTLCOLORSTATIC => {
            let mut handled = None;
            with_state(|state| {
                let control = HWND(lparam.0 as *mut _);
                if control == hwnd_from(state.warning) {
                    let hdc = windows::Win32::Graphics::Gdi::HDC(wparam.0 as *mut _);
                    SetTextColor(hdc, COLORREF(0x000000FF));
                    SetBkColor(hdc, COLORREF(0x0000FFFF));
                    handled = Some(LRESULT(state.warning_brush));
                }
            });
            if let Some(result) = handled {
                return result;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CLOSE => {
            let mut running = false;
            with_state(|state| running = state.running);
            if running {
                let answer = MessageBoxW(
                    hwnd,
                    PCWSTR(wide("Collection is still running. Close anyway? Partial artifacts will be preserved if cancellation is requested first.").as_ptr()),
                    PCWSTR(wide(PRODUCT_NAME).as_ptr()),
                    MB_YESNO | MB_ICONWARNING,
                );
                if answer.0 != 6 {
                    return LRESULT(0);
                }
                request_cancel();
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_DESTROY => {
            with_state(|state| {
                if state.warning_brush != 0 {
                    let _ = DeleteObject(windows::Win32::Graphics::Gdi::HGDIOBJ(state.warning_brush as *mut _));
                }
            });
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn create_controls(hwnd: HWND) {
    let instance = GetModuleHandleW(None).unwrap_or_default();
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("volatilefirst.exe"));
    let default_output = timestamped_case_folder(
        &exe.parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("output"),
    );
    let default_plugins = default_plugins_dir(&exe);
    label(hwnd, instance, 16, 12, 920, 20, &format!("{PRODUCT_NAME}: {TAGLINE}"));
    label(hwnd, instance, 16, 34, 920, 18, COMPANY);
    label(
        hwnd,
        instance,
        16,
        54,
        920,
        36,
        "Run as Administrator. Never save evidence to a suspect drive. Memory images contain sensitive data. Encryption status is checked before capture.",
    );
    label(hwnd, instance, 16, 96, 220, 18, "Case identifier");
    edit(hwnd, instance, ID_CASE, 240, 94, 280, 24, "");
    label(hwnd, instance, 16, 126, 220, 18, "Examiner name");
    edit(hwnd, instance, ID_EXAMINER, 240, 124, 280, 24, "");
    label(hwnd, instance, 16, 156, 220, 18, "Legal authority / warrant");
    edit(hwnd, instance, ID_AUTHORITY, 240, 154, 620, 24, "");
    label(hwnd, instance, 16, 186, 220, 36, "Output folder on Universal Serial Bus (USB)");
    edit(
        hwnd,
        instance,
        ID_OUTPUT,
        240,
        186,
        560,
        24,
        &default_output.display().to_string(),
    );
    button(hwnd, instance, ID_BROWSE_OUTPUT, 810, 184, 110, 28, "Browse");
    label(hwnd, instance, 16, 222, 220, 18, "Plug-in folder");
    edit(
        hwnd,
        instance,
        ID_PLUGINS,
        240,
        220,
        560,
        24,
        &default_plugins.display().to_string(),
    );
    button(hwnd, instance, ID_BROWSE_PLUGINS, 810, 218, 110, 28, "Browse");
    label(hwnd, instance, 16, 252, 220, 18, "Source volumes to image");
    edit(hwnd, instance, ID_SOURCES, 240, 250, 280, 24, "");
    checkbox(
        hwnd,
        instance,
        ID_CLIPBOARD,
        16,
        286,
        900,
        22,
        "Capture clipboard text (privacy sensitive, off by default)",
        false,
    );
    checkbox(
        hwnd,
        instance,
        ID_IMAGE,
        16,
        310,
        900,
        22,
        "Image decrypted logical volumes after volatile collection (requires source letters)",
        false,
    );
    checkbox(
        hwnd,
        instance,
        ID_EFS,
        16,
        334,
        900,
        22,
        "Export Encrypting File System (EFS) files at the logical file level",
        false,
    );
    checkbox(
        hwnd,
        instance,
        ID_VSS,
        16,
        358,
        900,
        22,
        "Image already-existing Volume Shadow Copy Service (VSS) snapshots only (never create a snapshot)",
        false,
    );
    let start = button(hwnd, instance, ID_START, 16, 392, 200, 32, "START COLLECTION");
    let cancel_btn = button(hwnd, instance, ID_CANCEL, 228, 392, 140, 32, "CANCEL");
    let _ = EnableWindow(cancel_btn, false);
    let warning = CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(wide("STATIC").as_ptr()),
        PCWSTR(wide("").as_ptr()),
        WS_CHILD | WS_BORDER,
        380,
        392,
        540,
        32,
        hwnd,
        menu_id(ID_WARNING),
        instance,
        None,
    )
    .unwrap_or_default();
    let status = CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(wide("STATIC").as_ptr()),
        PCWSTR(wide("Ready. Output is refused on the target operating system drive unless an override is used from the Command-Line Interface (CLI). A fresh timestamped case folder is the default.").as_ptr()),
        WS_CHILD | WS_VISIBLE,
        16,
        432,
        920,
        48,
        hwnd,
        menu_id(ID_STATUS),
        instance,
        None,
    )
    .unwrap_or_default();
    let log = CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(wide("EDIT").as_ptr()),
        PCWSTR(wide("").as_ptr()),
        WS_CHILD
            | WS_VISIBLE
            | WS_BORDER
            | WS_VSCROLL
            | WINDOW_STYLE(ES_MULTILINE as u32)
            | WINDOW_STYLE(ES_AUTOVSCROLL as u32)
            | WINDOW_STYLE(ES_READONLY as u32),
        16,
        488,
        920,
        270,
        hwnd,
        menu_id(ID_LOG),
        instance,
        None,
    )
    .unwrap_or_default();
    let brush = CreateSolidBrush(COLORREF(0x0000FFFF));
    if let Ok(mut guard) = STATE.lock() {
        *guard = Some(GuiState {
            warning: hwnd_to(warning),
            log: hwnd_to(log),
            status: hwnd_to(status),
            start: hwnd_to(start),
            cancel_btn: hwnd_to(cancel_btn),
            running: false,
            warning_brush: brush.0 as isize,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            last_progress: String::new(),
            last_warning: String::new(),
            last_result: None,
        });
    }
}

unsafe fn start_collection(hwnd: HWND) {
    let output = read_text(hwnd, ID_OUTPUT);
    let plugins = read_text(hwnd, ID_PLUGINS);
    let examiner = read_text(hwnd, ID_EXAMINER);
    let case_id = read_text(hwnd, ID_CASE);
    let authority = read_text(hwnd, ID_AUTHORITY);
    let sources = read_text(hwnd, ID_SOURCES);
    let clipboard = checked(hwnd, ID_CLIPBOARD);
    let image = checked(hwnd, ID_IMAGE);
    let efs = checked(hwnd, ID_EFS);
    let vss = checked(hwnd, ID_VSS);
    if case_id.trim().is_empty() || examiner.trim().is_empty() {
        message(hwnd, "Case identifier and examiner name are required.");
        return;
    }
    if output.trim().is_empty() {
        message(hwnd, "Select an output folder on Universal Serial Bus (USB) media.");
        return;
    }
    if image && sources.trim().is_empty() {
        message(hwnd, "Enter source volume letters before imaging. Example: C:");
        return;
    }
    message(
        hwnd,
        "Preliminary encryption notice: treat this host as possibly encrypted until live queries finish. DO NOT POWER OFF OR REBOOT THIS MACHINE if encryption is present or unknown.",
    );
    let cancel_flag = Arc::new(AtomicBool::new(false));
    with_state_mut(|state| {
        state.running = true;
        state.cancel_flag = cancel_flag.clone();
        set_text_hwnd(
            hwnd_from(state.status),
            "Collection running. Do not remove the Universal Serial Bus (USB) media.",
        );
        let _ = EnableWindow(hwnd_from(state.start), false);
        let _ = EnableWindow(hwnd_from(state.cancel_btn), true);
    });
    append_log("Starting VolatileFirst collection.");
    let hwnd_value = hwnd_to(hwnd);
    thread::spawn(move || {
        let image_sources = sources
            .split(|c| c == ',' || c == ';' || c == ' ')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        let config = CollectionConfig {
            output_dir: PathBuf::from(output),
            plugins_dir: if plugins.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(plugins))
            },
            examiner,
            case_id,
            legal_authority: if authority.trim().is_empty() {
                None
            } else {
                Some(authority)
            },
            capture_clipboard: clipboard,
            image_volumes: image,
            image_sources,
            existing_vss: vss,
            export_efs: efs,
            echo_log: false,
            ..CollectionConfig::default()
        };
        let progress_hwnd = hwnd_value;
        let encrypt_hwnd = hwnd_value;
        let hooks = CollectionHooks {
            progress: Some(Arc::new(move |msg: &str| {
                with_state_mut(|state| state.last_progress = msg.to_string());
                unsafe {
                    let _ = PostMessageW(hwnd_from(progress_hwnd), WM_VF_PROGRESS, WPARAM(0), LPARAM(0));
                }
            })),
            cancel: Some(cancel_flag),
            on_encryption: Some(Arc::new(move |snap: &EncryptionSnapshot| {
                with_state_mut(|state| {
                    state.last_warning = if snap.status_unknown {
                        format!("{POWER_OFF_WARNING} Encryption status unknown.")
                    } else {
                        POWER_OFF_WARNING.to_string()
                    };
                });
                unsafe {
                    let _ = PostMessageW(hwnd_from(encrypt_hwnd), WM_VF_ENCRYPT, WPARAM(0), LPARAM(0));
                }
            })),
        };
        let platform = default_platform();
        let result = run_collection_with_hooks(&config, platform.as_ref(), &hooks)
            .map_err(|e| e.to_string());
        with_state_mut(|state| state.last_result = Some(result));
        unsafe {
            let _ = PostMessageW(hwnd_from(hwnd_value), WM_VF_DONE, WPARAM(0), LPARAM(0));
        }
    });
}

unsafe fn finish_collection(hwnd: HWND) {
    let result = {
        let mut taken = None;
        with_state_mut(|state| {
            taken = state.last_result.take();
            state.running = false;
            let _ = EnableWindow(hwnd_from(state.start), true);
            let _ = EnableWindow(hwnd_from(state.cancel_btn), false);
        });
        taken
    };
    match result {
        Some(Ok(report)) => {
            append_log(&format!(
                "Collection finished. Output: {}",
                report.output_dir.display()
            ));
            if report.power_off_warning {
                with_state(|state| {
                    let _ = ShowWindow(hwnd_from(state.warning), SW_SHOW);
                    set_text_hwnd(hwnd_from(state.warning), POWER_OFF_WARNING);
                });
                message(hwnd, POWER_OFF_WARNING);
            }
            let status = if report.hash_mismatch {
                "Collection finished with hash mismatches. Review manifest.json before relying on the package."
            } else if !report.incomplete_items.is_empty() {
                "Collection finished with incomplete items. Review collection.log, manifest.json, and case-summary.txt."
            } else {
                "Collection finished. Review collection.log, manifest.json, and case-summary.txt."
            };
            with_state(|state| set_text_hwnd(hwnd_from(state.status), status));
        }
        Some(Err(err)) => {
            append_log(&format!("Collection failed: {err}"));
            message(hwnd, &format!("Collection failed: {err}"));
            with_state(|state| {
                set_text_hwnd(
                    hwnd_from(state.status),
                    "Collection failed. Partial artifacts were preserved when possible.",
                )
            });
        }
        None => append_log("Collection worker ended unexpectedly."),
    }
}

fn request_cancel() {
    with_state(|state| {
        state.cancel_flag.store(true, Ordering::SeqCst);
    });
    append_log_safe("Cancellation requested. Partial artifacts will be preserved.");
}

unsafe fn browse_into(hwnd: HWND, id: i32) {
    let mut display = [0u16; 260];
    let info = BROWSEINFOW {
        hwndOwner: hwnd,
        pidlRoot: std::ptr::null_mut(),
        pszDisplayName: windows::core::PWSTR(display.as_mut_ptr()),
        lpszTitle: PCWSTR(wide("Select a folder").as_ptr()),
        ulFlags: BIF_RETURNONLYFSDIRS,
        lpfn: None,
        lParam: LPARAM(0),
        iImage: 0,
    };
    let pidl = SHBrowseForFolderW(&info);
    if !pidl.is_null() {
        let mut path = [0u16; 260];
        if windows::Win32::UI::Shell::SHGetPathFromIDListW(pidl, &mut path).as_bool() {
            set_text_id(hwnd, id, &from_wide_local(&path));
        }
    }
}

unsafe fn label(
    parent: HWND,
    instance: windows::Win32::Foundation::HMODULE,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
) {
    let _ = CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(wide("STATIC").as_ptr()),
        PCWSTR(wide(text).as_ptr()),
        WS_CHILD | WS_VISIBLE,
        x,
        y,
        w,
        h,
        parent,
        None,
        instance,
        None,
    );
}

unsafe fn edit(
    parent: HWND,
    instance: windows::Win32::Foundation::HMODULE,
    id: i32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
) {
    let _ = CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(wide("EDIT").as_ptr()),
        PCWSTR(wide(text).as_ptr()),
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP,
        x,
        y,
        w,
        h,
        parent,
        menu_id(id),
        instance,
        None,
    );
}

unsafe fn button(
    parent: HWND,
    instance: windows::Win32::Foundation::HMODULE,
    id: i32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
) -> HWND {
    CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(wide("BUTTON").as_ptr()),
        PCWSTR(wide(text).as_ptr()),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP,
        x,
        y,
        w,
        h,
        parent,
        menu_id(id),
        instance,
        None,
    )
    .unwrap_or_default()
}

unsafe fn checkbox(
    parent: HWND,
    instance: windows::Win32::Foundation::HMODULE,
    id: i32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
    checked: bool,
) {
    let hwnd = CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(wide("BUTTON").as_ptr()),
        PCWSTR(wide(text).as_ptr()),
        WS_CHILD
            | WS_VISIBLE
            | WS_TABSTOP
            | WINDOW_STYLE(windows::Win32::UI::WindowsAndMessaging::BS_AUTOCHECKBOX as u32),
        x,
        y,
        w,
        h,
        parent,
        menu_id(id),
        instance,
        None,
    )
    .unwrap_or_default();
    if checked {
        SendMessageW(hwnd, windows::Win32::UI::WindowsAndMessaging::BM_SETCHECK, WPARAM(1), LPARAM(0));
    }
}

unsafe fn read_text(parent: HWND, id: i32) -> String {
    let child = windows::Win32::UI::WindowsAndMessaging::GetDlgItem(parent, id).unwrap_or_default();
    let mut buf = [0u16; 1024];
    let n = GetWindowTextW(child, &mut buf);
    String::from_utf16_lossy(&buf[..n as usize])
}

unsafe fn set_text_id(parent: HWND, id: i32, text: &str) {
    let child = windows::Win32::UI::WindowsAndMessaging::GetDlgItem(parent, id).unwrap_or_default();
    set_text_hwnd(child, text);
}

unsafe fn checked(parent: HWND, id: i32) -> bool {
    let child = windows::Win32::UI::WindowsAndMessaging::GetDlgItem(parent, id).unwrap_or_default();
    SendMessageW(
        child,
        windows::Win32::UI::WindowsAndMessaging::BM_GETCHECK,
        WPARAM(0),
        LPARAM(0),
    )
    .0 == 1
}

unsafe fn append_log(text: &str) {
    with_state(|state| {
        let mut current = [0u16; 8192];
        let n = GetWindowTextW(hwnd_from(state.log), &mut current);
        let mut value = String::from_utf16_lossy(&current[..n as usize]);
        if !value.is_empty() {
            value.push_str("\r\n");
        }
        value.push_str(text);
        set_text_hwnd(hwnd_from(state.log), &value);
    });
}

fn append_log_safe(text: &str) {
    unsafe { append_log(text) }
}

unsafe fn set_text_hwnd(hwnd: HWND, text: &str) {
    let wide = wide(text);
    let _ = SetWindowTextW(hwnd, PCWSTR(wide.as_ptr()));
}

unsafe fn message(hwnd: HWND, text: &str) {
    let _ = MessageBoxW(
        hwnd,
        PCWSTR(wide(text).as_ptr()),
        PCWSTR(wide(PRODUCT_NAME).as_ptr()),
        MB_OK | MB_ICONWARNING,
    );
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide_local(buf: &[u16]) -> String {
    let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn menu_id(id: i32) -> HMENU {
    HMENU(id as isize as *mut core::ffi::c_void)
}

#[allow(dead_code)]
fn _font_hint(hwnd: HWND) {
    unsafe {
        SendMessageW(hwnd, WM_SETFONT, WPARAM(0), LPARAM(1));
    }
}

#[allow(dead_code)]
fn _brush_ty(_: HBRUSH) {}
