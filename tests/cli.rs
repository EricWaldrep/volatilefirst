use std::path::PathBuf;
use volatilefirst::cli::{config_from_args, parse_from, resolve_mode, Commands, LaunchMode};

#[test]
fn cli_parsing_covers_gui_cli_and_collection_flags() {
    let gui = parse_from(["volatilefirst", "--gui"]).unwrap();
    assert_eq!(resolve_mode(&gui, 2), LaunchMode::Gui);

    let cli = parse_from([
        "volatilefirst",
        "--cli",
        "--output",
        "E:\\cases\\1",
        "--plugins",
        "E:\\plugins",
        "--examiner",
        "Pat",
        "--case-id",
        "2026-001",
        "--image-source",
        "C:",
        "--ftk-e01",
        "--include-bitlocker-recovery-passwords",
    ])
    .unwrap();
    assert_eq!(resolve_mode(&cli, 8), LaunchMode::Cli);
    let config = config_from_args(&cli.collect).unwrap();
    assert_eq!(config.output_dir, PathBuf::from("E:\\cases\\1"));
    assert_eq!(config.plugins_dir, Some(PathBuf::from("E:\\plugins")));
    assert_eq!(config.examiner, "Pat");
    assert_eq!(config.case_id, "2026-001");
    assert_eq!(config.image_sources, vec!["C:".to_string()]);
    assert!(config.ftk_e01);
    assert!(config.include_bitlocker_recovery_passwords);
    assert!(!config.capture_clipboard);

    let sub = parse_from([
        "volatilefirst",
        "collect",
        "--output",
        "/usb/case",
        "--examiner",
        "Pat",
        "--case-id",
        "CASE-1",
        "--existing-vss",
    ])
    .unwrap();
    match sub.command {
        Some(Commands::Collect(args)) => {
            assert!(args.existing_vss);
            assert!(config_from_args(&args).is_ok());
        }
        other => panic!("unexpected {other:?}"),
    }

    let missing = parse_from(["volatilefirst", "--cli"]).unwrap();
    assert!(config_from_args(&missing.collect).is_err());

    let missing_identity = parse_from(["volatilefirst", "--cli", "--output", "E:\\cases\\1"]).unwrap();
    assert!(config_from_args(&missing_identity.collect).is_err());
}
