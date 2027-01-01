//! Authenticode verification for responder-supplied Random Access Memory (RAM) plug-ins.

use super::to_wide;
use crate::core::hash::sha256_file;
use crate::core::ram::{SignatureInspection, SignatureStatus};
use std::path::Path;
use std::process::Command;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
const CERT_E_UNTRUSTEDROOT: i32 = 0x800B0109u32 as i32;

fn allowed_publishers_for(path: &Path) -> &'static [&'static str] {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.contains("dumpit") || name.contains("magnet") {
        &["Magnet Forensics"]
    } else if name.contains("ramcapturer") || name.contains("belkasoft") {
        &["Belkasoft"]
    } else if name.contains("winpmem") {
        &["Velocidex", "Google LLC", "Google Inc"]
    } else if name.contains("ftk") {
        &["AccessData", "Exterro"]
    } else {
        &[]
    }
}

pub fn verify_authenticode(path: &Path) -> SignatureStatus {
    inspect_authenticode(path).status
}

pub fn inspect_authenticode(path: &Path) -> SignatureInspection {
    let status_code = winverify(path);
    let (publisher, version, policy_status) = query_signature_details(path);
    let allowlisted = hash_is_allowlisted(path);
    let publisher_ok = publisher
        .as_deref()
        .map(|subject| publisher_allowed(path, subject))
        .unwrap_or(false);

    let status = match status_code {
        0 if policy_status.as_deref() == Some("NotTrusted")
            || policy_status.as_deref() == Some("UnknownError") =>
        {
            SignatureStatus::Invalid
        }
        0 if publisher_ok || allowlisted => SignatureStatus::Valid,
        0 => SignatureStatus::Invalid,
        CERT_E_UNTRUSTEDROOT => SignatureStatus::TestSigned,
        TRUST_E_NOSIGNATURE => SignatureStatus::Unsigned,
        _ => SignatureStatus::Invalid,
    };
    let policy_note = if status == SignatureStatus::Valid {
        "Cache-only Authenticode verification succeeded and the publisher or hash allowlist matched.".into()
    } else {
        format!(
            "Authenticode policy refused this file. WinVerifyTrust={status_code}; publisher={:?}; allowlisted={allowlisted}.",
            publisher
        )
    };
    SignatureInspection {
        status,
        publisher_subject: publisher,
        file_version: version,
        policy_note,
    }
}

fn winverify(path: &Path) -> i32 {
    let wide = to_wide(&path.to_string_lossy());
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: windows::core::PWSTR::null(),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: Default::default(),
        pSignatureSettings: std::ptr::null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut _,
        )
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut _,
        );
    }
    status
}

fn query_signature_details(path: &Path) -> (Option<String>, Option<String>, Option<String>) {
    let script = format!(
        "$s = Get-AuthenticodeSignature -FilePath '{}'; $v = (Get-Item -LiteralPath '{}').VersionInfo.FileVersion; [pscustomobject]@{{ Status = [string]$s.Status; Publisher = [string]$s.SignerCertificate.Subject; Version = [string]$v }} | ConvertTo-Json -Compress",
        path.display().to_string().replace('\'', "''"),
        path.display().to_string().replace('\'', "''")
    );
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output();
    let Ok(output) = output else {
        return (None, None, None);
    };
    if !output.status.success() {
        return (None, None, None);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let value: serde_json::Value = serde_json::from_str(text.trim()).unwrap_or(serde_json::json!({}));
    (
        value
            .get("Publisher")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        value
            .get("Version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        value
            .get("Status")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    )
}

fn publisher_allowed(path: &Path, subject: &str) -> bool {
    allowed_publishers_for(path)
        .iter()
        .any(|allowed| subject.to_ascii_lowercase().contains(&allowed.to_ascii_lowercase()))
}

fn hash_is_allowlisted(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let allowlist = parent.join("allowlist.sha256");
    let Ok(text) = std::fs::read_to_string(allowlist) else {
        return false;
    };
    let Ok(hash) = sha256_file(path) else {
        return false;
    };
    text.lines().any(|line| {
        let token = line.split_whitespace().next().unwrap_or("");
        token.eq_ignore_ascii_case(&hash)
    })
}
