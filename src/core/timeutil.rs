//! Coordinated Universal Time (UTC) helpers.

use chrono::{DateTime, FixedOffset, NaiveDateTime, SecondsFormat, TimeZone, Utc};

pub fn utc_now_iso8601() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn utc_now() -> DateTime<Utc> {
    Utc::now()
}

/// Convert a Windows Management Instrumentation (WMI) CreationDate to UTC.
/// Format: `yyyyMMddHHmmss.ffffff±UUU` where UUU is minutes from UTC.
pub fn wmi_creation_date_to_utc(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 22 {
        return None;
    }
    let datetime = &trimmed[..14];
    let sign_index = trimmed[14..]
        .find(['+', '-'])
        .map(|i| i + 14)?;
    let offset_minutes: i32 = trimmed[sign_index..].parse().ok()?;
    let naive = NaiveDateTime::parse_from_str(datetime, "%Y%m%d%H%M%S").ok()?;
    let offset = FixedOffset::east_opt(offset_minutes * 60)?;
    let local = offset.from_local_datetime(&naive).single()?;
    Some(
        local
            .with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Millis, true),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wmi_creation_date_converts_to_utc() {
        let utc = wmi_creation_date_to_utc("20261231120000.000000-360").unwrap();
        assert!(utc.starts_with("2026-12-31T18:00:00"));
    }
}
