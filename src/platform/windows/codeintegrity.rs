//! Microsoft-Windows-CodeIntegrity/Operational block event capture.

use std::process::Command;

pub fn recent_block_events() -> Vec<String> {
    let output = Command::new("wevtutil")
        .args([
            "qe",
            "Microsoft-Windows-CodeIntegrity/Operational",
            "/q:*[System[(EventID=3077 or EventID=3076)]]",
            "/c:40",
            "/rd:true",
            "/f:xml",
        ])
        .output();
    match output {
        Ok(out) => {
            if !out.status.success() {
                return vec![format!(
                    "Microsoft-Windows-CodeIntegrity/Operational query failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )];
            }
            let text = String::from_utf8_lossy(&out.stdout);
            text.split("<Event ")
                .skip(1)
                .filter(|chunk| event_id_matches(chunk))
                .map(|chunk| chunk.chars().take(800).collect::<String>())
                .collect()
        }
        Err(err) => vec![format!(
            "Unable to query Microsoft-Windows-CodeIntegrity/Operational: {err}"
        )],
    }
}

fn event_id_matches(chunk: &str) -> bool {
    chunk.contains("<EventID>3077</EventID>") || chunk.contains("<EventID>3076</EventID>")
}
