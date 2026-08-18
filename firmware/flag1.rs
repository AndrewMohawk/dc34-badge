//! Standalone read-only Flag 1 extractor.
//!
//! This intentionally depends on the badge challenge's fixed process layout.
//! Integrate it only into the pinned extractor build; normal firmware must not
//! compile or call this module.

use num_traits::ToPrimitive;

const PAGE_SIZE: usize = 0x1000;
const FLAG_LEN: usize = 32;
const ARCHIVED_AES_OP_SIZE: usize = 268;
const ARCHIVED_STRING_LEN_32: u32 = 0xa0;

// Challenge-image layout assumptions. The mutable-borrow page is mapped at
// INCOMING_PAGE_VA in the keystore (PID 3), and Flag 1 starts at FLAG_PID3_VA.
const INCOMING_PAGE_VA: usize = 0x4000_0000;
const FLAG_PID3_VA: usize = 0x6000_4080;
// Derived from the final pinned keystore ELF's .rodata VMA, not its file
// offset. Packaging must re-check this address whenever keystore changes.
const CANARY_PID3_VA: usize = 0x0001_3a8c;
const CANARY: &[u8; FLAG_LEN] = b"Collateral is not erased - proto";

pub struct Flag1 {
    keystore_conn: xous::CID,
}

impl Flag1 {
    pub fn new(xns: &xous_names::XousNames) -> Self {
        Self {
            keystore_conn: xns
                .request_connection_blocking(keystore_api::SERVER_NAME_KEYS)
                .expect("couldn't connect to keystore"),
        }
    }

    fn read_at(&self, target_pid3_va: usize) -> Result<[u8; FLAG_LEN], xous::Error> {
        let root_start = PAGE_SIZE
            .checked_sub(ARCHIVED_AES_OP_SIZE)
            .ok_or(xous::Error::InternalError)?;
        if root_start != 0xef4 {
            return Err(xous::Error::InternalError);
        }

        let remote_domain_repr = INCOMING_PAGE_VA
            .checked_add(root_start)
            .ok_or(xous::Error::InternalError)?;
        let relative_offset = i32::try_from(target_pid3_va as i64 - remote_domain_repr as i64)
            .map_err(|_| xous::Error::InternalError)?;

        let mut mapping = xous::map_memory(
            None,
            None,
            PAGE_SIZE,
            xous::MemoryFlags::R | xous::MemoryFlags::W,
        )?;
        let send_range = mapping;

        let read_result = (|| {
            // SAFETY: map_memory returned a writable, page-aligned PAGE_SIZE
            // mapping owned by this function. The synchronous mutable borrow is
            // the only other access to it until send_message returns.
            let page = unsafe { mapping.as_slice_mut::<u8>() };
            page.fill(0);

            // ArchivedAesOp is a fixed 268-byte, four-byte-aligned root in the
            // challenge build. ArchivedString is its first field: a 32-byte
            // length word followed by a signed offset relative to the field.
            // The remaining zero bytes are valid SingleBlock and Encrypt enum
            // variants with an all-zero AES block.
            page[root_start..root_start + 4].copy_from_slice(&ARCHIVED_STRING_LEN_32.to_le_bytes());
            page[root_start + 4..root_start + 8].copy_from_slice(&relative_offset.to_le_bytes());

            let opcode = keystore_api::Opcode::AesOracle
                .to_usize()
                .filter(|opcode| *opcode == 4)
                .ok_or(xous::Error::InternalError)?;
            let response = xous::send_message(
                self.keystore_conn,
                xous::Message::new_lend_mut(
                    opcode,
                    send_range,
                    xous::MemoryAddress::new(PAGE_SIZE),
                    xous::MemorySize::new(PAGE_SIZE),
                ),
            )?;

            let used = match response {
                xous::Result::MemoryReturned(Some(used), _) => used.get(),
                _ => return Err(xous::Error::InternalError),
            };
            if used > PAGE_SIZE || used < ARCHIVED_AES_OP_SIZE {
                return Err(xous::Error::InternalError);
            }

            // Buffer::replace() writes referenced String bytes before the root.
            // Decode only the returned ArchivedString header, then copy the
            // 32-byte domain out before unmapping the page.
            let returned_root = used - ARCHIVED_AES_OP_SIZE;
            let returned_len = u32::from_le_bytes(
                page[returned_root..returned_root + 4]
                    .try_into()
                    .map_err(|_| xous::Error::InternalError)?,
            );
            if returned_len != ARCHIVED_STRING_LEN_32 {
                return Err(xous::Error::InternalError);
            }
            let returned_offset = i32::from_le_bytes(
                page[returned_root + 4..returned_root + 8]
                    .try_into()
                    .map_err(|_| xous::Error::InternalError)?,
            );
            let flag_start = (returned_root as i64)
                .checked_add(returned_offset as i64)
                .and_then(|offset| usize::try_from(offset).ok())
                .ok_or(xous::Error::InternalError)?;
            let flag_end = flag_start
                .checked_add(FLAG_LEN)
                .ok_or(xous::Error::InternalError)?;
            if flag_end > returned_root {
                return Err(xous::Error::InternalError);
            }
            page[flag_start..flag_end]
                .try_into()
                .map_err(|_| xous::Error::InternalError)
        })();

        // Always release the temporary IPC page, including on protocol errors.
        let unmap_result = xous::unmap_memory(mapping);
        match (read_result, unmap_result) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error),
            (Ok(flag), Ok(())) => Ok(flag),
        }
    }

    /// Prove the assumed receiver mapping with a known valid UTF-8 target,
    /// then read Flag 1 twice and require byte-for-byte agreement.
    pub fn read_verified(&self) -> Result<[u8; FLAG_LEN], xous::Error> {
        if self.read_at(CANARY_PID3_VA)? != *CANARY {
            return Err(xous::Error::InternalError);
        }
        let first = self.read_at(FLAG_PID3_VA)?;
        let second = self.read_at(FLAG_PID3_VA)?;
        if first != second || first == [0u8; FLAG_LEN] || first == [0xffu8; FLAG_LEN] {
            return Err(xous::Error::InternalError);
        }
        Ok(first)
    }
}
