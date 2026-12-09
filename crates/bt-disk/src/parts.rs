//! Per-torrent virtual `.parts` boundary store using linked 4 KiB directory blocks
//! through the pooled `StorageBackend`.

use std::collections::{HashMap, HashSet};

use parking_lot::Mutex;

use bt_metainfo::TorrentId;

use crate::DiskError;
use crate::backend::StorageBackend;

const PART_HEADER_MAGIC: &[u8; 8] = b"BTPARTS1";
const PART_CONT_MAGIC: &[u8; 8] = b"BTPDIR01";
const DIR_BLOCK_SIZE: u64 = 4096;
const DIR_HEADER_LEN: u64 = 32;
const DIR_ENTRY_LEN: u64 = 16;
const ENTRIES_PER_DIR_BLOCK: u32 = 254; // 32 + 254 * 16 = 4096

#[derive(Debug)]
struct PartIndexState {
    loaded: bool,
    piece_length: u32,
    dir_tail_offset: u64,
    dir_tail_count: u32,
    next_alloc_offset: u64,
    piece_slots: HashMap<u32, u64>,
}

/// Manages one torrent's `.bt_<id>.parts` virtual boundary storage.
#[derive(Debug)]
pub struct PartStore {
    torrent: TorrentId,
    file_name: String,
    state: Mutex<PartIndexState>,
}

impl PartStore {
    /// Creates a `PartStore` state tracker for `torrent`.
    #[must_use]
    pub fn new(torrent: TorrentId, piece_length: u32) -> Self {
        Self {
            torrent,
            file_name: format!(".bt_{:016x}.parts", torrent.0),
            state: Mutex::new(PartIndexState {
                loaded: false,
                piece_length,
                dir_tail_offset: 0,
                dir_tail_count: 0,
                next_alloc_offset: DIR_BLOCK_SIZE,
                piece_slots: HashMap::new(),
            }),
        }
    }

    /// Returns the per-torrent `.parts` file name inside `save_path`.
    #[must_use]
    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    /// Resets in-memory index after `delete_files`.
    pub fn reset(&self) {
        let mut st = self.state.lock();
        st.loaded = false;
        st.dir_tail_offset = 0;
        st.dir_tail_count = 0;
        st.next_alloc_offset = DIR_BLOCK_SIZE;
        st.piece_slots.clear();
    }

    /// Writes `data` at `(piece, offset)` into `.parts`.
    pub fn write_part(
        &self,
        backend: &dyn StorageBackend,
        save_path: &str,
        piece: u32,
        offset: u32,
        data: &[u8],
    ) -> Result<(), DiskError> {
        let mut st = self.state.lock();
        let end_in_piece = u64::from(offset)
            .checked_add(u64::try_from(data.len()).map_err(|_| DiskError::InvalidOffset)?)
            .ok_or(DiskError::InvalidOffset)?;
        if end_in_piece > u64::from(st.piece_length) {
            return Err(DiskError::InvalidOffset);
        }
        if data.is_empty() {
            return Ok(());
        }

        if !st.loaded {
            self.load_or_init_locked(backend, save_path, &mut st, true)?;
        }

        let payload_base = if let Some(&existing) = st.piece_slots.get(&piece) {
            existing
        } else {
            self.allocate_piece_slot_locked(backend, save_path, &mut st, piece)?
        };

        let abs_offset = payload_base
            .checked_add(u64::from(offset))
            .ok_or(DiskError::InvalidOffset)?;
        backend.write_internal(self.torrent, save_path, &self.file_name, abs_offset, data)
    }

    /// Reads `len` bytes from `(piece, offset)` in `.parts`.
    pub fn read_part(
        &self,
        backend: &dyn StorageBackend,
        save_path: &str,
        piece: u32,
        offset: u32,
        len: u32,
    ) -> Result<Vec<u8>, DiskError> {
        let mut st = self.state.lock();
        let end_in_piece = u64::from(offset)
            .checked_add(u64::from(len))
            .ok_or(DiskError::InvalidOffset)?;
        if end_in_piece > u64::from(st.piece_length) {
            return Err(DiskError::InvalidOffset);
        }
        let len_usize = usize::try_from(len).map_err(|_| DiskError::InvalidOffset)?;
        if len_usize == 0 {
            return Ok(Vec::new());
        }

        if !st.loaded {
            self.load_or_init_locked(backend, save_path, &mut st, false)?;
        }

        let Some(&payload_base) = st.piece_slots.get(&piece) else {
            return Err(DiskError::MissingFiles(format!(
                "piece {piece} has no data in {}",
                self.file_name
            )));
        };

        let abs_offset = payload_base
            .checked_add(u64::from(offset))
            .ok_or(DiskError::InvalidOffset)?;
        let mut out = vec![0_u8; len_usize];
        let read_n = backend.read_internal(
            self.torrent,
            save_path,
            &self.file_name,
            abs_offset,
            &mut out,
        )?;
        if read_n != out.len() {
            return Err(DiskError::Io {
                kind: std::io::ErrorKind::UnexpectedEof,
                message: format!(
                    "truncated read in {} (got {read_n}, expected {})",
                    self.file_name,
                    out.len()
                ),
            });
        }
        Ok(out)
    }

    /// Reads boundary bytes if `piece` has an entry in `.parts`; returns `Ok(false)` if absent.
    pub fn try_read_if_present(
        &self,
        backend: &dyn StorageBackend,
        save_path: &str,
        piece: u32,
        offset: u32,
        dst: &mut [u8],
    ) -> Result<bool, DiskError> {
        if dst.is_empty() {
            return Ok(true);
        }
        let mut st = self.state.lock();
        let end_in_piece = u64::from(offset)
            .checked_add(u64::try_from(dst.len()).map_err(|_| DiskError::InvalidOffset)?)
            .ok_or(DiskError::InvalidOffset)?;
        if end_in_piece > u64::from(st.piece_length) {
            return Err(DiskError::InvalidOffset);
        }

        if !st.loaded {
            match self.load_or_init_locked(backend, save_path, &mut st, false) {
                Ok(()) => {}
                Err(DiskError::MissingFiles(_)) => return Ok(false),
                Err(err) => return Err(err),
            }
        }

        let Some(&payload_base) = st.piece_slots.get(&piece) else {
            return Ok(false);
        };
        let abs_offset = payload_base
            .checked_add(u64::from(offset))
            .ok_or(DiskError::InvalidOffset)?;
        dst.fill(0);
        let read_n =
            backend.read_internal(self.torrent, save_path, &self.file_name, abs_offset, dst)?;
        if read_n != dst.len() {
            return Err(DiskError::Io {
                kind: std::io::ErrorKind::UnexpectedEof,
                message: format!(
                    "truncated read in {} (got {read_n}, expected {})",
                    self.file_name,
                    dst.len()
                ),
            });
        }
        Ok(true)
    }

    fn load_or_init_locked(
        &self,
        backend: &dyn StorageBackend,
        save_path: &str,
        st: &mut PartIndexState,
        create_if_missing: bool,
    ) -> Result<(), DiskError> {
        let existing_len = backend.internal_len(self.torrent, save_path, &self.file_name)?;
        match existing_len {
            None => {
                if !create_if_missing {
                    return Err(DiskError::MissingFiles(self.file_name.clone()));
                }
                let header = encode_dir_header(PART_HEADER_MAGIC, st.piece_length, 0, 0);
                let mut block = vec![0_u8; 4096];
                if let Some(prefix) = block.get_mut(..32) {
                    prefix.copy_from_slice(&header);
                }
                backend.write_internal(self.torrent, save_path, &self.file_name, 0, &block)?;
                st.loaded = true;
                st.dir_tail_offset = 0;
                st.dir_tail_count = 0;
                st.next_alloc_offset = DIR_BLOCK_SIZE;
                st.piece_slots.clear();
                Ok(())
            }
            Some(file_len) => {
                st.piece_slots.clear();
                let mut cur_dir_offset = 0_u64;
                let mut max_end = DIR_BLOCK_SIZE.max(file_len);
                let mut seen_dirs = HashSet::new();

                loop {
                    if !seen_dirs.insert(cur_dir_offset) || seen_dirs.len() > 10_000 {
                        return Err(DiskError::Io {
                            kind: std::io::ErrorKind::InvalidData,
                            message: "corrupt .parts directory chain".to_owned(),
                        });
                    }
                    if cur_dir_offset != 0 && cur_dir_offset < DIR_BLOCK_SIZE {
                        return Err(DiskError::Io {
                            kind: std::io::ErrorKind::InvalidData,
                            message: "invalid .parts continuation offset".to_owned(),
                        });
                    }
                    if cur_dir_offset.saturating_add(DIR_HEADER_LEN) > file_len {
                        return Err(DiskError::Io {
                            kind: std::io::ErrorKind::UnexpectedEof,
                            message: "truncated .parts directory offset".to_owned(),
                        });
                    }
                    let mut block = vec![0_u8; 4096];
                    let read_n = backend.read_internal(
                        self.torrent,
                        save_path,
                        &self.file_name,
                        cur_dir_offset,
                        &mut block,
                    )?;
                    if read_n < 32 {
                        return Err(DiskError::Io {
                            kind: std::io::ErrorKind::InvalidData,
                            message: "truncated .parts directory block".to_owned(),
                        });
                    }
                    let magic = block.get(0..8).unwrap_or(&[]);
                    let expected_magic = if cur_dir_offset == 0 {
                        PART_HEADER_MAGIC.as_slice()
                    } else {
                        PART_CONT_MAGIC.as_slice()
                    };
                    if magic != expected_magic {
                        return Err(DiskError::Io {
                            kind: std::io::ErrorKind::InvalidData,
                            message: "invalid .parts magic".to_owned(),
                        });
                    }
                    let hdr_piece_length = read_u32_le(block.get(8..12))?;
                    if hdr_piece_length != st.piece_length {
                        return Err(DiskError::Io {
                            kind: std::io::ErrorKind::InvalidData,
                            message: format!(
                                ".parts piece_length mismatch: expected {}, got {hdr_piece_length}",
                                st.piece_length
                            ),
                        });
                    }
                    let count = read_u32_le(block.get(12..16))?;
                    if count > ENTRIES_PER_DIR_BLOCK {
                        return Err(DiskError::Io {
                            kind: std::io::ErrorKind::InvalidData,
                            message: format!(".parts directory count {count} exceeds block limit"),
                        });
                    }
                    let next_dir = read_u64_le(block.get(16..24))?;
                    let needed_len = usize::try_from(DIR_HEADER_LEN)
                        .unwrap_or(32)
                        .saturating_add(
                            usize::try_from(count)
                                .unwrap_or(0)
                                .saturating_mul(usize::try_from(DIR_ENTRY_LEN).unwrap_or(16)),
                        );
                    if read_n < needed_len {
                        return Err(DiskError::Io {
                            kind: std::io::ErrorKind::InvalidData,
                            message: "truncated .parts directory entries".to_owned(),
                        });
                    }

                    for idx in 0..count {
                        let start = usize::try_from(DIR_HEADER_LEN)
                            .unwrap_or(32)
                            .saturating_add(
                                usize::try_from(idx)
                                    .unwrap_or(0)
                                    .saturating_mul(usize::try_from(DIR_ENTRY_LEN).unwrap_or(16)),
                            );
                        let end = start.saturating_add(16);
                        if let Some(entry_bytes) = block.get(start..end) {
                            let piece = read_u32_le(entry_bytes.get(0..4))?;
                            let payload_off = read_u64_le(entry_bytes.get(4..12))?;
                            if payload_off < DIR_BLOCK_SIZE {
                                return Err(DiskError::Io {
                                    kind: std::io::ErrorKind::InvalidData,
                                    message: "corrupt .parts payload offset overlaps directory"
                                        .to_owned(),
                                });
                            }
                            let slot_end = payload_off
                                .checked_add(u64::from(st.piece_length))
                                .ok_or(DiskError::InvalidOffset)?;
                            st.piece_slots.insert(piece, payload_off);
                            if slot_end > max_end {
                                max_end = slot_end;
                            }
                        }
                    }

                    if next_dir == 0 {
                        st.dir_tail_offset = cur_dir_offset;
                        st.dir_tail_count = count;
                        st.next_alloc_offset = max_end;
                        st.loaded = true;
                        return Ok(());
                    }
                    cur_dir_offset = next_dir;
                }
            }
        }
    }

    fn allocate_piece_slot_locked(
        &self,
        backend: &dyn StorageBackend,
        save_path: &str,
        st: &mut PartIndexState,
        piece: u32,
    ) -> Result<u64, DiskError> {
        if st.dir_tail_count >= ENTRIES_PER_DIR_BLOCK {
            let new_dir_off = st.next_alloc_offset;
            st.next_alloc_offset = st
                .next_alloc_offset
                .checked_add(DIR_BLOCK_SIZE)
                .ok_or(DiskError::InvalidOffset)?;
            let header = encode_dir_header(PART_CONT_MAGIC, st.piece_length, 0, 0);
            let mut block = vec![0_u8; 4096];
            if let Some(prefix) = block.get_mut(..32) {
                prefix.copy_from_slice(&header);
            }
            backend.write_internal(
                self.torrent,
                save_path,
                &self.file_name,
                new_dir_off,
                &block,
            )?;
            let next_bytes = new_dir_off.to_le_bytes();
            let old_next_pos = st.dir_tail_offset.saturating_add(16);
            backend.write_internal(
                self.torrent,
                save_path,
                &self.file_name,
                old_next_pos,
                &next_bytes,
            )?;
            st.dir_tail_offset = new_dir_off;
            st.dir_tail_count = 0;
        }

        let payload_off = st.next_alloc_offset;
        st.next_alloc_offset = st
            .next_alloc_offset
            .checked_add(u64::from(st.piece_length))
            .ok_or(DiskError::InvalidOffset)?;

        let mut entry_bytes = [0_u8; 16];
        if let Some(p_dst) = entry_bytes.get_mut(0..4) {
            p_dst.copy_from_slice(&piece.to_le_bytes());
        }
        if let Some(o_dst) = entry_bytes.get_mut(4..12) {
            o_dst.copy_from_slice(&payload_off.to_le_bytes());
        }
        let slot_off = st
            .dir_tail_offset
            .saturating_add(DIR_HEADER_LEN)
            .saturating_add(u64::from(st.dir_tail_count).saturating_mul(DIR_ENTRY_LEN));
        backend.write_internal(
            self.torrent,
            save_path,
            &self.file_name,
            slot_off,
            &entry_bytes,
        )?;

        let new_count = st.dir_tail_count.saturating_add(1);
        let count_pos = st.dir_tail_offset.saturating_add(12);
        backend.write_internal(
            self.torrent,
            save_path,
            &self.file_name,
            count_pos,
            &new_count.to_le_bytes(),
        )?;

        st.dir_tail_count = new_count;
        st.piece_slots.insert(piece, payload_off);
        Ok(payload_off)
    }
}

fn encode_dir_header(
    magic: &[u8; 8],
    piece_length: u32,
    count: u32,
    next_dir_offset: u64,
) -> [u8; 32] {
    let mut out = [0_u8; 32];
    if let Some(m) = out.get_mut(0..8) {
        m.copy_from_slice(magic);
    }
    if let Some(pl) = out.get_mut(8..12) {
        pl.copy_from_slice(&piece_length.to_le_bytes());
    }
    if let Some(c) = out.get_mut(12..16) {
        c.copy_from_slice(&count.to_le_bytes());
    }
    if let Some(n) = out.get_mut(16..24) {
        n.copy_from_slice(&next_dir_offset.to_le_bytes());
    }
    out
}

fn read_u32_le(slice: Option<&[u8]>) -> Result<u32, DiskError> {
    let bytes = slice.ok_or(DiskError::InvalidOffset)?;
    let arr: [u8; 4] = bytes.try_into().map_err(|_| DiskError::InvalidOffset)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(slice: Option<&[u8]>) -> Result<u64, DiskError> {
    let bytes = slice.ok_or(DiskError::InvalidOffset)?;
    let arr: [u8; 8] = bytes.try_into().map_err(|_| DiskError::InvalidOffset)?;
    Ok(u64::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::OsStorageBackend;
    use crate::layout::OsCacheMode;

    #[test]
    fn truncated_or_corrupt_parts_header_and_payload_are_rejected() {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!("diskrete_parts_test_{pid}_{nonce}"));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let save_path = dir.to_string_lossy().into_owned();
        let backend = OsStorageBackend::new(16, OsCacheMode::Auto, false);

        let store = PartStore::new(TorrentId(9), 32_768);
        store
            .write_part(&backend, &save_path, 0, 0, b"hello")
            .unwrap_or_else(|e| panic!("write_part: {e}"));

        // Truncate payload so reading 16 bytes returns UnexpectedEof instead of zero-filled tail.
        let parts_file = dir.join(store.file_name());
        std::fs::OpenOptions::new()
            .write(true)
            .open(&parts_file)
            .and_then(|f| f.set_len(DIR_BLOCK_SIZE + 2))
            .unwrap_or_else(|e| panic!("truncate: {e}"));
        let mut dst = [0_u8; 16];
        let Err(err) = store.try_read_if_present(&backend, &save_path, 0, 0, &mut dst) else {
            panic!("truncated read must fail closed");
        };
        assert!(matches!(
            err,
            DiskError::Io {
                kind: std::io::ErrorKind::UnexpectedEof,
                ..
            }
        ));

        // Corrupt piece_length in header -> reset & reload must reject.
        store.reset();
        let mut hdr = encode_dir_header(PART_HEADER_MAGIC, 65_536, 0, 0);
        std::fs::write(&parts_file, hdr).unwrap_or_else(|e| panic!("write bad piece_len: {e}"));
        let Err(err_pl) = store.read_part(&backend, &save_path, 0, 0, 4) else {
            panic!("mismatched piece_length must be rejected");
        };
        assert!(matches!(
            err_pl,
            DiskError::Io {
                kind: std::io::ErrorKind::InvalidData,
                ..
            }
        ));

        // Out-of-range directory count (> 254) must be rejected instead of clamped.
        store.reset();
        hdr = encode_dir_header(PART_HEADER_MAGIC, 32_768, 300, 0);
        let mut full_dir = vec![0_u8; 4096];
        if let Some(p) = full_dir.get_mut(..32) {
            p.copy_from_slice(&hdr);
        }
        std::fs::write(&parts_file, &full_dir).unwrap_or_else(|e| panic!("write bad count: {e}"));
        let Err(err_cnt) = store.read_part(&backend, &save_path, 0, 0, 4) else {
            panic!("excessive directory count must be rejected");
        };
        assert!(matches!(
            err_cnt,
            DiskError::Io {
                kind: std::io::ErrorKind::InvalidData,
                ..
            }
        ));

        // Payload offset overlapping directory (< 4096) must be rejected.
        store.reset();
        hdr = encode_dir_header(PART_HEADER_MAGIC, 32_768, 1, 0);
        if let Some(p) = full_dir.get_mut(..32) {
            p.copy_from_slice(&hdr);
        }
        if let Some(e_piece) = full_dir.get_mut(32..36) {
            e_piece.copy_from_slice(&0_u32.to_le_bytes());
        }
        if let Some(e_off) = full_dir.get_mut(36..44) {
            e_off.copy_from_slice(&128_u64.to_le_bytes());
        }
        std::fs::write(&parts_file, &full_dir).unwrap_or_else(|e| panic!("write bad off: {e}"));
        let Err(err_off) = store.read_part(&backend, &save_path, 0, 0, 4) else {
            panic!("payload_off overlapping directory must be rejected");
        };
        assert!(matches!(
            err_off,
            DiskError::Io {
                kind: std::io::ErrorKind::InvalidData,
                ..
            }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
