use tempfile::tempdir;
use volatilefirst::core::hash::sha256_bytes;
use volatilefirst::core::imager::{
    image_block_source, image_file, reconstruct_split_hash, FaultInjectSource, FileBlockSource,
    ImageRequest,
};

#[test]
fn fat32_split_raw_and_bad_sector_logging() {
    let dir = tempdir().unwrap();
    let source = dir.path().join("disk.bin");
    let data: Vec<u8> = (0..12_000).map(|i| (i % 199) as u8).collect();
    std::fs::write(&source, &data).unwrap();

    let split_req = ImageRequest {
        source_label: "FAT32-volume".into(),
        dest_dir: dir.path().join("split"),
        dest_stem: "volume-C".into(),
        segment_size: Some(4096),
        block_size: 1024,
        file_system: Some("FAT32".into()),
        free_bytes: Some(10_000_000),
    };
    let split = image_file(&source, &split_req).unwrap();
    assert!(split.split);
    assert!(split.segments.len() > 1);
    assert!(split.segments[0].path.to_string_lossy().ends_with(".001"));
    assert_eq!(
        reconstruct_split_hash(&split.segments).unwrap(),
        sha256_bytes(&data)
    );

    let inner = FileBlockSource::open(&source).unwrap();
    let mut faulty = FaultInjectSource::new(inner, vec![(2048, 1024)]);
    let fault_req = ImageRequest {
        source_label: "fault".into(),
        dest_dir: dir.path().join("fault"),
        dest_stem: "volume-D".into(),
        segment_size: None,
        block_size: 1024,
        file_system: Some("NTFS".into()),
        free_bytes: Some(10_000_000),
    };
    let report = image_block_source(&mut faulty, &fault_req).unwrap();
    assert!(report.incomplete);
    assert!(!report.bad_sectors.is_empty());
    assert_eq!(report.bad_sectors[0].byte_offset, 2048);
    assert!(report.bad_sectors.iter().all(|s| s.length == 512 || s.length == 1024));
    let imaged = std::fs::read(&report.segments[0].path).unwrap();
    assert_eq!(&imaged[..2048], &data[..2048]);
    assert!(imaged[2048..3072].iter().all(|b| *b == 0));
    assert_eq!(&imaged[3072..], &data[3072..]);
    assert_eq!(
        report.destination_sha256.as_deref(),
        Some(report.acquisition_sha256.as_str())
    );
}
