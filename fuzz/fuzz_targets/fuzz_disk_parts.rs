#![no_main]
#![forbid(unsafe_code)]

use bt_disk::parts::PartStore;
use bt_disk::path::{validate_internal_filename, validate_relative_path};
use bt_disk::{DiskError, IoBackendKind, StorageBackend, TorrentStorageLayout};
use bt_metainfo::TorrentId;
use libfuzzer_sys::fuzz_target;

struct FuzzPartsBackend<'a> {
    bytes: &'a [u8],
}

impl StorageBackend for FuzzPartsBackend<'_> {
    fn io_backend_kind(&self) -> IoBackendKind {
        IoBackendKind::Simulated
    }

    fn open_fds(&self) -> usize {
        0
    }

    fn ensure_save_root(&self, _save_path: &str, _create: bool) -> Result<(), DiskError> {
        Ok(())
    }

    fn check_missing_files(&self, _layout: &TorrentStorageLayout) -> Result<bool, DiskError> {
        Ok(false)
    }

    fn file_exists_confined(
        &self,
        _layout: &TorrentStorageLayout,
        _file_idx: usize,
    ) -> Result<bool, DiskError> {
        Ok(false)
    }

    fn write_slices(
        &self,
        _layout: &TorrentStorageLayout,
        _file_idx: usize,
        _file_offset: u64,
        _slices: &[&[u8]],
    ) -> Result<(), DiskError> {
        Ok(())
    }

    fn read_exact(
        &self,
        _layout: &TorrentStorageLayout,
        _file_idx: usize,
        _file_offset: u64,
        _dst: &mut [u8],
    ) -> Result<(), DiskError> {
        Err(DiskError::MissingFiles("fuzz".to_owned()))
    }

    fn read_internal(
        &self,
        _torrent: TorrentId,
        _save_path: &str,
        _file_name: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, DiskError> {
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        if off >= self.bytes.len() {
            return Ok(0);
        }
        let avail = self.bytes.len().saturating_sub(off);
        let take = avail.min(dst.len());
        if let (Some(src), Some(out)) = (
            self.bytes.get(off..off.saturating_add(take)),
            dst.get_mut(..take),
        ) {
            out.copy_from_slice(src);
        }
        Ok(take)
    }

    fn write_internal(
        &self,
        _torrent: TorrentId,
        _save_path: &str,
        _file_name: &str,
        _offset: u64,
        _data: &[u8],
    ) -> Result<(), DiskError> {
        Ok(())
    }

    fn internal_len(
        &self,
        _torrent: TorrentId,
        _save_path: &str,
        _file_name: &str,
    ) -> Result<Option<u64>, DiskError> {
        Ok(Some(u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)))
    }

    fn close_torrent_fds(&self, _torrent: TorrentId) {}

    fn delete_torrent_files(
        &self,
        _layout: &TorrentStorageLayout,
        _part_file_name: &str,
    ) -> Result<(), DiskError> {
        Ok(())
    }

    fn move_torrent_files(
        &self,
        _layout: &TorrentStorageLayout,
        _new_root: &str,
        _part_file_name: &str,
    ) -> Result<(), DiskError> {
        Ok(())
    }

    fn create_symlink(
        &self,
        _layout: &TorrentStorageLayout,
        _link_rel: &str,
        _target: &str,
    ) -> Result<(), DiskError> {
        Ok(())
    }

    fn ensure_empty_files(&self, _layout: &TorrentStorageLayout) -> Result<(), DiskError> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let backend = FuzzPartsBackend { bytes: data };

    // 1. Fixed piece_length = 16_384.
    let store_fixed = PartStore::new(TorrentId(1), 16_384);
    let mut buf = [0_u8; 64];
    let _ = store_fixed.read_part(&backend, "/fuzz", 0, 0, 64);
    let _ = store_fixed.try_read_if_present(&backend, "/fuzz", 0, 0, &mut buf);

    // 2. Header-matched piece_length (from bytes 8..12) so deep directory/slot validation is hit.
    if let Some(pl_bytes) = data.get(8..12)
        && let Ok(pl_arr) = <[u8; 4]>::try_from(pl_bytes)
    {
        let piece_len = u32::from_le_bytes(pl_arr).clamp(1, 16 * 1024 * 1024);
        let piece = u32::from(data.get(12).copied().unwrap_or(0));
        let offset = u32::from(data.get(13).copied().unwrap_or(0)).min(piece_len);
        let store_dyn = PartStore::new(TorrentId(2), piece_len);
        let _ = store_dyn.read_part(&backend, "/fuzz", piece, offset, 64);
        let _ = store_dyn.try_read_if_present(&backend, "/fuzz", piece, offset, &mut buf);
    }

    // 3. Relative path & internal filename confinement parsers.
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = validate_relative_path(text);
        let _ = validate_internal_filename(text);
    }
});
