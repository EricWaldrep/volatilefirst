//! Read-only split-raw logical volume imager with bad-sector logging.

use crate::core::fsutil::create_new_file;
use crate::core::hash::sha256_file;
use crate::core::swgde::LIVE_IMAGING_DISCLOSURE;
use crate::core::timeutil::utc_now_iso8601;
use crate::error::{Result, VfError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const DEFAULT_BLOCK_SIZE: usize = 64 * 1024;
pub const SECTOR_RETRY_BYTES: usize = 512;
pub const FAT32_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024 - 1;
pub const DEFAULT_FAT32_SEGMENT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const PREFERRED_FILESYSTEM_NOTE: &str = "New Technology File System (NTFS) or Extended File Allocation Table (exFAT) is preferred for collection media. File Allocation Table 32-bit (FAT32) has a 4 gigabyte (GB) file size limit, so VolatileFirst automatically splits raw images on FAT32.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BadSectorRecord {
    pub byte_offset: u64,
    pub length: u64,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageSegment {
    pub path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImagingReport {
    pub source: String,
    pub started_utc: String,
    pub ended_utc: String,
    pub bytes_read: u64,
    pub acquisition_sha256: String,
    pub destination_sha256: Option<String>,
    pub acquisition_matches_destination: Option<bool>,
    pub hash_method: String,
    pub segments: Vec<ImageSegment>,
    pub bad_sectors: Vec<BadSectorRecord>,
    pub incomplete: bool,
    pub incomplete_reason: Option<String>,
    pub split: bool,
    pub segment_size: Option<u64>,
    pub file_system: Option<String>,
    pub live_smear_disclosure: String,
    pub notes: Vec<String>,
}

pub trait BlockSource {
    fn len(&mut self) -> Result<u64>;
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize>;
}

pub struct FileBlockSource {
    file: File,
    len: u64,
}

impl FileBlockSource {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).map_err(|e| VfError::io_path(path, e))?;
        let len = file.metadata().map_err(|e| VfError::io_path(path, e))?.len();
        Ok(Self { file, len })
    }
}

impl BlockSource for FileBlockSource {
    fn len(&mut self) -> Result<u64> {
        Ok(self.len)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read(buf)
    }
}

/// Fault-injected source used by validation tests.
pub struct FaultInjectSource<S: BlockSource> {
    inner: S,
    fail_offsets: Vec<(u64, u64)>,
}

impl<S: BlockSource> FaultInjectSource<S> {
    pub fn new(inner: S, fail_offsets: Vec<(u64, u64)>) -> Self {
        Self {
            inner,
            fail_offsets,
        }
    }

    fn fails(&self, offset: u64, length: u64) -> bool {
        let end = offset.saturating_add(length);
        self.fail_offsets.iter().any(|(start, len)| {
            let fail_end = start.saturating_add(*len);
            offset < fail_end && end > *start
        })
    }
}

impl<S: BlockSource> BlockSource for FaultInjectSource<S> {
    fn len(&mut self) -> Result<u64> {
        self.inner.len()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.fails(offset, buf.len() as u64) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "injected bad sector",
            ));
        }
        self.inner.read_at(offset, buf)
    }
}

#[derive(Debug, Clone)]
pub struct ImageRequest {
    pub source_label: String,
    pub dest_dir: PathBuf,
    pub dest_stem: String,
    pub segment_size: Option<u64>,
    pub block_size: usize,
    pub file_system: Option<String>,
    pub free_bytes: Option<u64>,
}

pub fn is_fat32(file_system: Option<&str>) -> bool {
    file_system
        .map(|fs| {
            let u = fs.to_ascii_uppercase();
            u.contains("FAT32") || u == "FAT" || u.contains("MSDOS") || u.contains("VFAT")
        })
        .unwrap_or(false)
}

pub fn choose_segment_size(
    requested: Option<u64>,
    file_system: Option<&str>,
    source_len: u64,
) -> Option<u64> {
    if let Some(size) = requested {
        if size > 0 {
            if is_fat32(file_system) && size > FAT32_MAX_FILE_BYTES {
                return Some(FAT32_MAX_FILE_BYTES);
            }
            return Some(size);
        }
    }
    if is_fat32(file_system) && source_len > FAT32_MAX_FILE_BYTES {
        return Some(DEFAULT_FAT32_SEGMENT_BYTES);
    }
    if is_fat32(file_system) {
        // Still split if a single file would exceed the FAT32 limit; otherwise keep one file
        // unless the source is large enough to approach the limit.
        if source_len > FAT32_MAX_FILE_BYTES {
            return Some(DEFAULT_FAT32_SEGMENT_BYTES);
        }
    }
    None
}

pub fn precheck_destination(
    source_len: u64,
    free_bytes: Option<u64>,
    file_system: Option<&str>,
) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    if is_fat32(file_system) {
        notes.push(PREFERRED_FILESYSTEM_NOTE.to_string());
    }
    if let Some(fs) = file_system {
        let upper = fs.to_ascii_uppercase();
        if upper.contains("NTFS") || upper.contains("EXFAT") {
            notes.push(format!(
                "Destination file system {fs} is suitable for large forensic images."
            ));
        }
    }
    if let Some(free) = free_bytes {
        if free < source_len {
            return Err(VfError::msg(format!(
                "Destination free space ({free} bytes) is smaller than the source size ({source_len} bytes)."
            )));
        }
        notes.push(format!(
            "Destination free space pre-check passed: {free} bytes free for a {source_len} byte source."
        ));
    } else {
        notes.push("Destination free space could not be queried; imaging will proceed with caution.".into());
    }
    Ok(notes)
}

struct SegmentWriter {
    dest_dir: PathBuf,
    stem: String,
    split: bool,
    segment_size: u64,
    current_index: u32,
    current_written: u64,
    current_file: Option<File>,
    current_path: Option<PathBuf>,
    finished: Vec<PathBuf>,
}

impl SegmentWriter {
    fn new(dest_dir: PathBuf, stem: String, segment_size: Option<u64>) -> Self {
        Self {
            dest_dir,
            stem,
            split: segment_size.is_some(),
            segment_size: segment_size.unwrap_or(u64::MAX),
            current_index: 0,
            current_written: 0,
            current_file: None,
            current_path: None,
            finished: Vec::new(),
        }
    }

    fn segment_path(&self, index: u32) -> PathBuf {
        if self.split {
            self.dest_dir
                .join(format!("{}.{:03}", self.stem, index + 1))
        } else {
            self.dest_dir.join(format!("{}.raw", self.stem))
        }
    }

    fn open_next(&mut self) -> Result<()> {
        if let Some(mut file) = self.current_file.take() {
            file.flush()?;
            file.sync_all()?;
        }
        if let Some(path) = self.current_path.take() {
            self.finished.push(path);
        }
        let path = self.segment_path(self.current_index);
        let file = create_new_file(&path)?;
        self.current_file = Some(file);
        self.current_path = Some(path);
        self.current_written = 0;
        self.current_index += 1;
        Ok(())
    }

    fn write_all(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            if self.current_file.is_none() || self.current_written >= self.segment_size {
                self.open_next()?;
            }
            let remaining_in_segment = (self.segment_size - self.current_written) as usize;
            let chunk = data.len().min(remaining_in_segment);
            self.current_file
                .as_mut()
                .unwrap()
                .write_all(&data[..chunk])?;
            self.current_written += chunk as u64;
            data = &data[chunk..];
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<PathBuf>> {
        if let Some(mut file) = self.current_file.take() {
            file.flush()?;
            file.sync_all()?;
        }
        if let Some(path) = self.current_path.take() {
            self.finished.push(path);
        }
        Ok(self.finished)
    }
}

pub fn image_block_source<S: BlockSource>(
    source: &mut S,
    request: &ImageRequest,
) -> Result<ImagingReport> {
    std::fs::create_dir_all(&request.dest_dir)
        .map_err(|e| VfError::io_path(&request.dest_dir, e))?;
    let started = utc_now_iso8601();
    let source_len = source.len()?;
    let mut notes = precheck_destination(source_len, request.free_bytes, request.file_system.as_deref())?;
    notes.push(LIVE_IMAGING_DISCLOSURE.to_string());
    notes.push("Source opened read-only. VolatileFirst does not issue write input/output controls to the evidence volume.".into());

    let segment_size = choose_segment_size(
        request.segment_size,
        request.file_system.as_deref(),
        source_len,
    );
    if segment_size.is_some() {
        notes.push(format!(
            "Split raw imaging enabled with segment size {} bytes. Segments use .001, .002 numbering.",
            segment_size.unwrap()
        ));
    }

    let mut writer = SegmentWriter::new(
        request.dest_dir.clone(),
        request.dest_stem.clone(),
        segment_size,
    );
    let mut hasher = Sha256::new();
    let mut bad_sectors = Vec::new();
    let mut offset = 0u64;
    let block_size = if request.block_size == 0 {
        DEFAULT_BLOCK_SIZE
    } else {
        request.block_size
    };
    let mut buf = vec![0u8; block_size];
    let mut incomplete = false;
    let mut incomplete_reason = None;

    while offset < source_len {
        let remaining = (source_len - offset) as usize;
        let want = remaining.min(block_size);
        let slice = &mut buf[..want];
        match source.read_at(offset, slice) {
            Ok(0) => {
                incomplete = true;
                incomplete_reason = Some(format!(
                    "Source returned end of data at byte offset {offset} before the reported length {source_len}."
                ));
                break;
            }
            Ok(n) => {
                hasher.update(&slice[..n]);
                writer.write_all(&slice[..n])?;
                offset += n as u64;
            }
            Err(err) => {
                incomplete = true;
                if incomplete_reason.is_none() {
                    incomplete_reason = Some(
                        "One or more source reads failed. Unreadable sectors were retried at 512-byte granularity, then zero-filled.".into(),
                    );
                }
                let recovered = retry_bad_block(source, offset, slice, &mut bad_sectors, &err)?;
                hasher.update(&recovered);
                writer.write_all(&recovered)?;
                offset += want as u64;
            }
        }
    }

    let paths = writer.finish()?;
    let ended = utc_now_iso8601();
    let acquisition_sha256 = hex::encode(hasher.finalize());
    let mut segments = Vec::new();
    for path in paths {
        let sha256 = sha256_file(&path)?;
        let size_bytes = std::fs::metadata(&path)
            .map_err(|e| VfError::io_path(&path, e))?
            .len();
        segments.push(ImageSegment {
            path,
            sha256,
            size_bytes,
        });
    }
    let destination_sha256 = match reconstruct_split_hash(&segments) {
        Ok(hash) => Some(hash),
        Err(err) => {
            incomplete = true;
            incomplete_reason = Some(format!(
                "Destination reconstruction hash failed: {err}"
            ));
            None
        }
    };
    let acquisition_matches_destination = destination_sha256
        .as_ref()
        .map(|dest| dest.eq_ignore_ascii_case(&acquisition_sha256));
    if acquisition_matches_destination == Some(false) {
        incomplete = true;
        incomplete_reason = Some(
            "Streaming acquisition hash did not match the reconstructed destination hash.".into(),
        );
    }
    if destination_sha256.is_none() {
        incomplete = true;
    }

    Ok(ImagingReport {
        source: request.source_label.clone(),
        started_utc: started,
        ended_utc: ended,
        bytes_read: offset,
        acquisition_sha256,
        destination_sha256,
        acquisition_matches_destination,
        hash_method: "streaming-acquisition".into(),
        segments,
        bad_sectors,
        incomplete,
        incomplete_reason,
        split: segment_size.is_some(),
        segment_size,
        file_system: request.file_system.clone(),
        live_smear_disclosure: LIVE_IMAGING_DISCLOSURE.to_string(),
        notes,
    })
}

fn retry_bad_block<S: BlockSource>(
    source: &mut S,
    offset: u64,
    slice: &mut [u8],
    bad_sectors: &mut Vec<BadSectorRecord>,
    original_error: &std::io::Error,
) -> Result<Vec<u8>> {
    let mut recovered = vec![0u8; slice.len()];
    let mut local = 0usize;
    while local < slice.len() {
        let chunk = (slice.len() - local).min(SECTOR_RETRY_BYTES);
        let sector_offset = offset + local as u64;
        match source.read_at(sector_offset, &mut recovered[local..local + chunk]) {
            Ok(n) if n == chunk => {}
            Ok(n) => {
                recovered[local + n..local + chunk].fill(0);
                bad_sectors.push(BadSectorRecord {
                    byte_offset: sector_offset + n as u64,
                    length: (chunk - n) as u64,
                    error: "short read during 512-byte retry".into(),
                });
            }
            Err(err) => {
                recovered[local..local + chunk].fill(0);
                bad_sectors.push(BadSectorRecord {
                    byte_offset: sector_offset,
                    length: chunk as u64,
                    error: format!("{original_error}; 512-byte retry failed: {err}"),
                });
            }
        }
        local += chunk;
    }
    Ok(recovered)
}

pub fn image_file(source: &Path, request: &ImageRequest) -> Result<ImagingReport> {
    let mut block = FileBlockSource::open(source)?;
    image_block_source(&mut block, request)
}

pub fn reconstruct_split_hash(segments: &[ImageSegment]) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    for segment in segments {
        let mut file = File::open(&segment.path).map_err(|e| VfError::io_path(&segment.path, e))?;
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| VfError::io_path(&segment.path, e))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn fat32_split_creates_numbered_segments() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("volume.bin");
        let data: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        std::fs::write(&source, &data).unwrap();
        let dest = dir.path().join("out");
        let request = ImageRequest {
            source_label: source.display().to_string(),
            dest_dir: dest.clone(),
            dest_stem: "volume-X".into(),
            segment_size: Some(4096),
            block_size: 1024,
            file_system: Some("FAT32".into()),
            free_bytes: Some(1_000_000),
        };
        let report = image_file(&source, &request).unwrap();
        assert!(report.split);
        assert!(report.segments.len() >= 3);
        assert!(report.segments[0]
            .path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".001"));
        assert!(report.segments[1]
            .path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".002"));
        let reconstructed = reconstruct_split_hash(&report.segments).unwrap();
        assert_eq!(reconstructed, report.acquisition_sha256);
        assert_eq!(reconstructed, crate::core::hash::sha256_bytes(&data));
    }

    #[test]
    fn bad_sector_is_zero_filled_and_offset_logged() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("volume.bin");
        let data = vec![0xABu8; 8192];
        std::fs::write(&source, &data).unwrap();
        let inner = FileBlockSource::open(&source).unwrap();
        let mut faulty = FaultInjectSource::new(inner, vec![(4096, 4096)]);
        let dest = dir.path().join("out");
        let request = ImageRequest {
            source_label: "faulty".into(),
            dest_dir: dest,
            dest_stem: "volume-Y".into(),
            segment_size: None,
            block_size: 4096,
            file_system: Some("NTFS".into()),
            free_bytes: Some(1_000_000),
        };
        let report = image_block_source(&mut faulty, &request).unwrap();
        assert!(report.incomplete);
        assert!(!report.bad_sectors.is_empty());
        assert_eq!(report.bad_sectors[0].byte_offset, 4096);
        assert!(report.bad_sectors.iter().all(|s| s.length <= 4096));
        let imaged = std::fs::read(&report.segments[0].path).unwrap();
        assert_eq!(&imaged[..4096], &data[..4096]);
        assert!(imaged[4096..].iter().all(|b| *b == 0));
    }

    #[test]
    fn insufficient_free_space_fails_precheck() {
        let err = precheck_destination(1000, Some(10), Some("NTFS")).unwrap_err();
        assert!(err.to_string().contains("free space"));
    }
}
