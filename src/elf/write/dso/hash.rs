use super::writer::ByteWriter;
use crate::{
    DsoBuildError, Result,
    elf::{ElfLayout, hash::sysv_hash},
};
use alloc::vec;

#[inline]
pub(super) fn dynsym_bucket_count(symbol_count: usize) -> usize {
    const PRIMES: &[usize] = &[
        1, 3, 7, 17, 37, 67, 131, 257, 521, 1031, 2053, 4099, 8209, 16411,
    ];
    let wanted = (symbol_count / 2).max(1);
    PRIMES
        .iter()
        .copied()
        .find(|prime| *prime >= wanted)
        .unwrap_or(wanted)
}

#[inline]
pub(super) fn sysv_hash_table_size(symbol_count: usize, bucket_count: usize) -> Result<usize> {
    bucket_count
        .checked_add(symbol_count)
        .and_then(|words| words.checked_add(2))
        .and_then(|words| words.checked_mul(4))
        .ok_or_else(|| {
            DsoBuildError::Overflow {
                field: "hash table",
            }
            .into()
        })
}

pub(super) fn write_sysv_hash_table<'a, L: ElfLayout>(
    dest: &mut [u8],
    symbol_count: usize,
    bucket_count: usize,
    names: impl IntoIterator<Item = &'a str>,
) {
    let mut buckets = vec![0u32; bucket_count];
    let mut chains = vec![0u32; symbol_count];

    for (idx, name) in names.into_iter().enumerate() {
        let sym_idx = idx + 1;
        let bucket = (sysv_hash(name.as_bytes()) as usize) % bucket_count;
        chains[sym_idx] = buckets[bucket];
        buckets[bucket] = sym_idx as u32;
    }

    let mut out = ByteWriter::new::<L>(dest);
    out.u32(bucket_count as u32);
    out.u32(symbol_count as u32);
    for bucket in buckets {
        out.u32(bucket);
    }
    for chain in chains {
        out.u32(chain);
    }
}
