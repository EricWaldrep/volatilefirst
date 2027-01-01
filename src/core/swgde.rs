//! Scientific Working Group on Digital Evidence (SWGDE) metadata and disclosures.

use crate::core::types::HardwareIdentity;
use crate::version::{COMPANY, PRODUCT_NAME, PRODUCT_VERSION, TAGLINE, WEBSITE};
use serde::{Deserialize, Serialize};

pub const LIVE_COLLECTION_DISCLOSURE: &str = "Scientific Working Group on Digital Evidence (SWGDE) Data Integrity v2.0 disclosure: Running any live collector on a running Windows host unavoidably alters volatile memory and operating system execution artifacts such as Prefetch and Amcache. VolatileFirst records this limitation in the collection log, manifests, and case summary so the alteration is disclosed rather than concealed.";

pub const LIVE_IMAGING_DISCLOSURE: &str = "Live logical volume imaging is non-atomic. File system smear can occur because files and metadata may change while sectors are read. FSCTL_LOCK_VOLUME fails on a live operating system volume, so a locked consistent snapshot is not available from the running system volume. VolatileFirst never creates a new Volume Shadow Copy Service (VSS) snapshot by default because creating one writes to the target disk.";

pub const ZERO_WRITE_POLICY: &str = "Default policy: VolatileFirst redirects collection output to the responder-selected destination, which must not be the target operating system drive. Operating system and driver side effects from running a live collector are disclosed separately. Target-disk output writes are refused unless the responder passes --allow-system-drive-output.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwgdeAcquisitionMetadata {
    pub product_name: String,
    pub product_version: String,
    pub product_tagline: String,
    pub company: String,
    pub website: String,
    pub self_sha256: String,
    pub staging_usb_path: String,
    pub usb_capacity_bytes: Option<u64>,
    pub usb_free_bytes: Option<u64>,
    pub usb_file_system: Option<String>,
    pub usb_volume_serial: Option<String>,
    pub usb_volume_label: Option<String>,
    pub usb_drive_type: Option<String>,
    pub usb_volume_model: Option<String>,
    pub hardware: HardwareIdentity,
    pub examiner: String,
    pub case_id: String,
    pub legal_authority: Option<String>,
    pub agency: Option<String>,
    pub location: Option<String>,
    pub exhibit_id: Option<String>,
    pub reference_clock_note: Option<String>,
    pub reference_clock_offset_seconds: Option<i64>,
    pub custody_transferred_from: Option<String>,
    pub custody_transferred_to: Option<String>,
    pub custody_transfer_utc: Option<String>,
    pub custody_transfer_notes: Option<String>,
    pub collection_started_utc: String,
    pub collection_ended_utc: String,
    pub live_collection_disclosure: String,
    pub zero_write_policy: String,
    pub system_drive_output_override: bool,
}

impl SwgdeAcquisitionMetadata {
    pub fn new_partial(
        self_sha256: String,
        staging_usb_path: String,
        examiner: String,
        case_id: String,
        collection_started_utc: String,
        system_drive_output_override: bool,
    ) -> Self {
        Self {
            product_name: PRODUCT_NAME.to_string(),
            product_version: PRODUCT_VERSION.to_string(),
            product_tagline: TAGLINE.to_string(),
            company: COMPANY.to_string(),
            website: WEBSITE.to_string(),
            self_sha256,
            staging_usb_path,
            usb_capacity_bytes: None,
            usb_free_bytes: None,
            usb_file_system: None,
            usb_volume_serial: None,
            usb_volume_label: None,
            usb_drive_type: None,
            usb_volume_model: None,
            hardware: HardwareIdentity::default(),
            examiner,
            case_id,
            legal_authority: None,
            agency: None,
            location: None,
            exhibit_id: None,
            reference_clock_note: None,
            reference_clock_offset_seconds: None,
            custody_transferred_from: None,
            custody_transferred_to: None,
            custody_transfer_utc: None,
            custody_transfer_notes: None,
            collection_started_utc,
            collection_ended_utc: String::new(),
            live_collection_disclosure: LIVE_COLLECTION_DISCLOSURE.to_string(),
            zero_write_policy: ZERO_WRITE_POLICY.to_string(),
            system_drive_output_override,
        }
    }
}
