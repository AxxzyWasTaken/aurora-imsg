//! Shared ClearADI table access and integer helpers.

pub(crate) const TABLES_BASE: usize = 0x24dcc0;
pub(crate) const CONSTS_BASE: usize = 0x1a0800;
pub(crate) const TABLES: &[u8] = include_bytes!("nacclean/clearadi_tables.bin");
pub(crate) const CONSTS: &[u8] = include_bytes!("nacclean/clearadi_consts.bin");

pub(crate) fn u32le(bytes: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("u32 input"))
}

pub(crate) fn put_u32le(bytes: &mut [u8], offset: usize, value: i32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn byte_of(value: i32, position: usize) -> usize {
    ((value as u32 >> (8 * position)) & 0xff) as usize
}

pub(crate) fn word_table(vaddr: usize, index: usize) -> i32 {
    let at = vaddr - TABLES_BASE + 4 * index;
    u32le(TABLES, at)
}

pub(crate) fn byte_table(vaddr: usize) -> &'static [u8] {
    &TABLES[vaddr - TABLES_BASE..vaddr - TABLES_BASE + 256]
}

pub(crate) fn consts16(vaddr: usize) -> &'static [u8] {
    &CONSTS[vaddr - CONSTS_BASE..vaddr - CONSTS_BASE + 16]
}

pub(crate) fn raw(vaddr: usize, len: usize) -> &'static [u8] {
    &TABLES[vaddr - TABLES_BASE..vaddr - TABLES_BASE + len]
}

pub(crate) fn rotr(value: i32, bits: u32) -> i32 {
    value.rotate_right(bits)
}

pub(crate) fn rotl(value: i32, bits: u32) -> i32 {
    value.rotate_left(bits)
}
