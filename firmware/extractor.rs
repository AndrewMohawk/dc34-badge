//! Minimal K0 + Flag1 extraction loop for the pinned DC34 Xous build.

use core::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::flag1::Flag1;

const K0_HASH_PREFIX: [u8; 4] = [0xdc, 0xa9, 0xea, 0x49];

fn to_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

fn read_k0() -> Result<[u8; 32], &'static str> {
    let k0 = pddb::Pddb::new()
        .extract_k0_read_only()
        .map_err(|_| "atomic read-only dc34/k0 extraction failed")?;
    if Sha256::digest(k0)[..4] != K0_HASH_PREFIX {
        return Err("K0 failed SHA-256 prefix validation");
    }
    Ok(k0)
}

/// Emit repeated structured frames after USB serial injection is initialized.
/// The frames contain the raw recovered values and must be treated as secrets.
pub fn run(ticktimer: &ticktimer::Ticktimer) {
    println!("DC34_EXTRACT_STATUS=START");
    let names = xous_names::XousNames::new().unwrap();
    let flag1 = Flag1::new(&names)
        .read_verified()
        .map_err(|_| "Flag1 canary/double-read failed");
    let k0 = read_k0();

    if let Err(error) = &flag1 {
        println!("DC34_FLAG1_ERROR={error}");
    }
    if let Err(error) = &k0 {
        println!("DC34_K0_ERROR={error}");
    }

    for sequence in 1..=8 {
        match (&flag1, &k0) {
            (Ok(flag1), Ok(k0)) => {
                println!("DC34_EXTRACT_BEGIN={sequence}");
                println!("DC34_FLAG1={}", to_hex(flag1));
                println!("DC34_K0={}", to_hex(k0));
                println!("DC34_K0_SHA256_PREFIX=dca9ea49");
                println!("DC34_EXTRACT_END={sequence}");
            }
            _ => println!("DC34_EXTRACT_ERROR=one or more extraction paths failed"),
        }
        ticktimer.sleep_ms(1000).ok();
    }
}
