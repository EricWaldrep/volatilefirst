//! Command-Line Interface (CLI) parser and entrypoint.

use crate::core::runner::{run_collection, CollectionConfig, EXIT_ERROR};
use crate::core::verify::verify_case_dir;
use crate::error::{Result, VfError};
use crate::platform::default_platform;
use crate::version::{COMPANY, PRODUCT_NAME, TAGLINE, WEBSITE};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser, Clone)]
#[command(
    name = "volatilefirst",
    version,
    about = "VolatileFirst: Volatile evidence first. Designed for a court-oriented collection record.",
    long_about = "VolatileFirst is a standalone live-response collector from The Waldrep Company LLC. It is not Digital Forensics and Incident Response (DFIR) Toolkit."
)]
pub struct Cli {
    /// Launch the native Windows Graphical User Interface (GUI).
    #[arg(long)]
    pub gui: bool,

    /// Force Command-Line Interface (CLI) mode.
    #[arg(long)]
    pub cli: bool,

    #[command(flatten)]
    pub collect: CollectArgs,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand, Clone)]
pub enum Commands {
    /// Run a collection in Command-Line Interface (CLI) mode.
    Collect(CollectArgs),
    /// Launch the native Graphical User Interface (GUI).
    Gui,
    /// Verify a packaged case folder against manifest.json and SHA256SUMS.
    Verify {
        /// Case folder that contains manifest.json.
        case_dir: PathBuf,
    },
}

#[derive(Debug, Parser, Clone, Default)]
pub struct CollectArgs {
    /// Output folder on Universal Serial Bus (USB) or other non-system media.
    #[arg(long, short = 'o')]
    pub output: Option<PathBuf>,

    /// Folder that holds responder-supplied Random Access Memory (RAM) plug-ins.
    #[arg(long)]
    pub plugins: Option<PathBuf>,

    /// Examiner name recorded in Scientific Working Group on Digital Evidence (SWGDE) metadata.
    #[arg(long)]
    pub examiner: Option<String>,

    /// Case identifier recorded in the case summary and manifests.
    #[arg(long)]
    pub case_id: Option<String>,

    /// Legal authority or warrant reference.
    #[arg(long)]
    pub legal_authority: Option<String>,

    /// Agency name.
    #[arg(long)]
    pub agency: Option<String>,

    /// Collection location.
    #[arg(long)]
    pub location: Option<String>,

    /// Exhibit identifier.
    #[arg(long)]
    pub exhibit_id: Option<String>,

    /// Examiner reference-clock note.
    #[arg(long)]
    pub reference_clock_note: Option<String>,

    /// Examiner reference-clock offset in seconds.
    #[arg(long)]
    pub reference_clock_offset_seconds: Option<i64>,

    /// Person or agency transferring custody.
    #[arg(long)]
    pub custody_transferred_from: Option<String>,

    /// Person or agency receiving custody.
    #[arg(long)]
    pub custody_transferred_to: Option<String>,

    /// Custody transfer time in Coordinated Universal Time (UTC).
    #[arg(long)]
    pub custody_transfer_utc: Option<String>,

    /// Custody transfer notes.
    #[arg(long)]
    pub custody_transfer_notes: Option<String>,

    /// Capture clipboard text. Off by default because clipboard contents can contain private data.
    #[arg(long)]
    pub capture_clipboard: bool,

    /// Image decrypted logical volumes after volatile collection. Requires --image-source.
    #[arg(long)]
    pub image_volumes: bool,

    /// Specific volume, device, or file source to image. May be repeated.
    #[arg(long = "image-source")]
    pub image_sources: Vec<String>,

    /// Split raw image segment size in bytes.
    #[arg(long)]
    pub segment_size: Option<u64>,

    /// Image already-existing Volume Shadow Copy Service (VSS) snapshots. Never creates a snapshot.
    #[arg(long)]
    pub existing_vss: bool,

    /// Export Encrypting File System (EFS) flagged files at the logical file level.
    #[arg(long)]
    pub export_efs: bool,

    /// Use an Exterro Forensic Toolkit (FTK) Imager plug-in for Expert Witness Format (E01) output if present.
    #[arg(long)]
    pub ftk_e01: bool,

    /// Allow writing collection output to the target operating system drive. Logged as a warning.
    #[arg(long)]
    pub allow_system_drive_output: bool,

    /// Include BitLocker recovery passwords in the encryption report. Off by default.
    #[arg(long)]
    pub include_bitlocker_recovery_passwords: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchMode {
    Gui,
    Cli,
    Verify,
    Help,
}

pub fn resolve_mode(cli: &Cli, argv_len: usize) -> LaunchMode {
    if matches!(cli.command, Some(Commands::Gui)) || cli.gui {
        return LaunchMode::Gui;
    }
    if matches!(cli.command, Some(Commands::Verify { .. })) {
        return LaunchMode::Verify;
    }
    if cli.cli || matches!(cli.command, Some(Commands::Collect(_))) {
        return LaunchMode::Cli;
    }
    if argv_len <= 1 {
        #[cfg(windows)]
        {
            return LaunchMode::Gui;
        }
        #[cfg(not(windows))]
        {
            return LaunchMode::Help;
        }
    }
    LaunchMode::Cli
}

pub fn collect_args_from(cli: &Cli) -> CollectArgs {
    match &cli.command {
        Some(Commands::Collect(args)) => args.clone(),
        _ => cli.collect.clone(),
    }
}

pub fn config_from_args(args: &CollectArgs) -> Result<CollectionConfig> {
    let output = args.output.clone().ok_or_else(|| {
        VfError::msg("Command-Line Interface (CLI) mode requires --output pointing at Universal Serial Bus (USB) or other non-system media.")
    })?;
    let examiner = args
        .examiner
        .clone()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| VfError::msg("Examiner name is required. Pass --examiner."))?;
    let case_id = args
        .case_id
        .clone()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| VfError::msg("Case identifier is required. Pass --case-id."))?;
    Ok(CollectionConfig {
        output_dir: output,
        plugins_dir: args.plugins.clone(),
        examiner,
        case_id,
        legal_authority: args.legal_authority.clone(),
        agency: args.agency.clone(),
        location: args.location.clone(),
        exhibit_id: args.exhibit_id.clone(),
        reference_clock_note: args.reference_clock_note.clone(),
        reference_clock_offset_seconds: args.reference_clock_offset_seconds,
        custody_transferred_from: args.custody_transferred_from.clone(),
        custody_transferred_to: args.custody_transferred_to.clone(),
        custody_transfer_utc: args.custody_transfer_utc.clone(),
        custody_transfer_notes: args.custody_transfer_notes.clone(),
        capture_clipboard: args.capture_clipboard,
        image_volumes: args.image_volumes,
        image_sources: args.image_sources.clone(),
        segment_size: args.segment_size,
        existing_vss: args.existing_vss,
        export_efs: args.export_efs,
        ftk_e01: args.ftk_e01,
        allow_system_drive_output: args.allow_system_drive_output,
        include_bitlocker_recovery_passwords: args.include_bitlocker_recovery_passwords,
        echo_log: true,
    })
}

pub fn entrypoint() -> Result<i32> {
    let argv: Vec<String> = std::env::args().collect();
    let parsed = Cli::parse();
    match resolve_mode(&parsed, argv.len()) {
        LaunchMode::Gui => {
            run_gui()?;
            Ok(0)
        }
        LaunchMode::Help => {
            print_banner();
            println!("Launch with --cli --output <folder> --examiner <name> --case-id <id> for command-line collection.");
            println!("Verify a case folder with: volatilefirst verify <case-dir>");
            println!("On Windows, launching with no arguments opens the Graphical User Interface (GUI).");
            println!("Run as Administrator. If you are not elevated, encryption status may be unknown.");
            Ok(0)
        }
        LaunchMode::Verify => {
            let case_dir = match parsed.command {
                Some(Commands::Verify { case_dir }) => case_dir,
                _ => {
                    return Err(VfError::msg("verify requires a case folder path."));
                }
            };
            let report = verify_case_dir(&case_dir)?;
            println!(
                "Verified {} artifacts in {}.",
                report.files_checked,
                case_dir.display()
            );
            if report.mismatches.is_empty()
                && report.missing.is_empty()
                && report.sha256sums_mismatches.is_empty()
            {
                println!("All listed files matched their recorded hashes.");
                Ok(0)
            } else {
                for item in &report.mismatches {
                    eprintln!("Hash mismatch: {item}");
                }
                for item in &report.missing {
                    eprintln!("Missing artifact: {item}");
                }
                for item in &report.sha256sums_mismatches {
                    eprintln!("SHA256SUMS mismatch: {item}");
                }
                Ok(crate::core::runner::EXIT_HASH_MISMATCH)
            }
        }
        LaunchMode::Cli => {
            print_banner();
            println!("Run as Administrator. A non-elevated session can leave encryption status unknown.");
            let args = collect_args_from(&parsed);
            let config = config_from_args(&args)?;
            let platform = default_platform();
            match run_collection(&config, platform.as_ref()) {
                Ok(report) => {
                    if report.hash_mismatch {
                        println!(
                            "Collection finished with hash mismatches. Output: {}",
                            report.output_dir.display()
                        );
                    } else if !report.incomplete_items.is_empty() {
                        println!(
                            "Collection finished with incomplete items. Output: {}",
                            report.output_dir.display()
                        );
                        for item in &report.incomplete_items {
                            println!("- {item}");
                        }
                    } else {
                        println!(
                            "Collection finished. Output: {}",
                            report.output_dir.display()
                        );
                    }
                    if report.power_off_warning {
                        println!("{}", crate::core::encryption::POWER_OFF_WARNING);
                    }
                    Ok(report.exit_code)
                }
                Err(err) => {
                    eprintln!("VolatileFirst error: {err}");
                    Ok(EXIT_ERROR)
                }
            }
        }
    }
}

fn print_banner() {
    println!("{PRODUCT_NAME}");
    println!("{TAGLINE}");
    println!("{COMPANY} {WEBSITE}");
    println!("Standalone live-response collector. Not Digital Forensics and Incident Response (DFIR) Toolkit.");
}

fn run_gui() -> Result<()> {
    #[cfg(windows)]
    {
        crate::platform::windows::gui::run_gui()
    }
    #[cfg(not(windows))]
    {
        Err(VfError::msg(
            "The native Win32 Graphical User Interface (GUI) is available only on Windows. Use --cli on this platform.",
        ))
    }
}

pub fn parse_from<I, T>(itr: I) -> std::result::Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    Cli::try_parse_from(itr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_collect_flags() {
        let cli = parse_from([
            "volatilefirst",
            "--cli",
            "--output",
            "E:\\case",
            "--examiner",
            "A. Examiner",
            "--case-id",
            "CASE-9",
            "--capture-clipboard",
            "--image-volumes",
            "--image-source",
            "C:",
            "--segment-size",
            "2147483648",
            "--allow-system-drive-output",
        ])
        .unwrap();
        assert!(cli.cli);
        assert_eq!(cli.collect.output.unwrap(), PathBuf::from("E:\\case"));
        assert!(cli.collect.capture_clipboard);
        assert!(cli.collect.image_volumes);
        assert_eq!(cli.collect.segment_size, Some(2147483648));
        assert!(cli.collect.allow_system_drive_output);
        assert!(!cli.collect.export_efs);
    }

    #[test]
    fn parses_collect_subcommand() {
        let cli = parse_from([
            "volatilefirst",
            "collect",
            "--output",
            "/mnt/usb/case",
            "--plugins",
            "/mnt/usb/plugins",
            "--examiner",
            "Pat",
            "--case-id",
            "CASE-2",
            "--existing-vss",
            "--export-efs",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Collect(args)) => {
                assert_eq!(args.output.unwrap(), PathBuf::from("/mnt/usb/case"));
                assert!(args.existing_vss);
                assert!(args.export_efs);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn gui_flag_selects_gui_mode() {
        let cli = parse_from(["volatilefirst", "--gui"]).unwrap();
        assert_eq!(resolve_mode(&cli, 2), LaunchMode::Gui);
    }

    #[test]
    fn clipboard_defaults_off() {
        let cli = parse_from([
            "volatilefirst",
            "--cli",
            "--output",
            "E:\\x",
            "--examiner",
            "Pat",
            "--case-id",
            "CASE-1",
        ])
        .unwrap();
        assert!(!cli.collect.capture_clipboard);
    }
}
