//! A small helper binary to generate pvmfw reserved memory config entries and data for pKVM
//! reserved memory.

use std::fs::File;
use std::io::Write;

type Token<'a> = &'a [u8; 64];

struct VmEntry {
    name: &'static [u8],
    token: Token<'static>,
    compat: &'static [u8],
}

const TRUSTY_DMA_IMPORTER_COMPAT: &[u8] = c"trusty,dma-importer-auth-token".to_bytes_with_nul();

const MEMSHARE_VM_TOKEN: &[u8; 64] = &[
    0xde, 0xad, 0xbe, 0xef, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99,
    0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99,
    0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99,
    0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99, 0x88, 0x99,
];

const WIDEVINE_VM_TOKEN: &[u8; 64] = &[
    0xde, 0xad, 0xbe, 0xee, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2,
    0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2,
    0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2,
    0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2, 0xa1, 0xb2,
];

const ENTRIES: &[VmEntry] = &[
    VmEntry {
        name: c"trusty_memshare_vm".to_bytes_with_nul(),
        token: MEMSHARE_VM_TOKEN,
        compat: TRUSTY_DMA_IMPORTER_COMPAT,
    },
    VmEntry {
        name: c"trusty_widevine_vm".to_bytes_with_nul(),
        token: WIDEVINE_VM_TOKEN,
        compat: TRUSTY_DMA_IMPORTER_COMPAT,
    },
];

fn tokens_payload() -> Vec<u8> {
    let mut payload = Vec::new();
    for entry in ENTRIES {
        payload.extend_from_slice(entry.token);
    }
    payload
}

fn main() {
    let mut rmem = Vec::new();
    let mut payload = Vec::new();

    let entry_count = u32::try_from(ENTRIES.len()).expect("entry count fits in u32");
    rmem.extend(entry_count.to_ne_bytes());

    let mut current_offset = 0_u32;
    let mut headers = Vec::new();

    for entry in ENTRIES {
        let name_len = u32::try_from(entry.name.len()).expect("name len fits in u32");
        let token_len = u32::try_from(entry.token.len()).expect("token len fits in u32");
        let compat_len = u32::try_from(entry.compat.len()).expect("compat len fits in u32");

        let name_offset = current_offset;
        let rmem_offset = name_offset.strict_add(name_len);
        let compat_offset = rmem_offset.strict_add(token_len);
        let flags = 0_u32;

        headers.extend(name_offset.to_ne_bytes());
        headers.extend(rmem_offset.to_ne_bytes());
        headers.extend(token_len.to_ne_bytes());
        headers.extend(compat_offset.to_ne_bytes());
        headers.extend(flags.to_ne_bytes());

        payload.extend_from_slice(entry.name);
        payload.extend_from_slice(entry.token);
        payload.extend_from_slice(entry.compat);

        current_offset = compat_offset.strict_add(compat_len);
    }

    rmem.extend(headers);
    rmem.extend(payload);

    let mut file = File::create("rmem.bin").unwrap();
    file.write_all(&rmem).unwrap();

    let tokens = tokens_payload();
    let mut tokens_file = File::create("memshare_vms_tokens.bin").unwrap();
    tokens_file.write_all(&tokens).unwrap();
}
