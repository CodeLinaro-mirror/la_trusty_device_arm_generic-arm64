//! A small helper binary to generate pvmfw reserved memory config entries. Currently
//! Generates a single binary with a single entry suitable for the AOSP example memshare_vm.

use std::fs::File;
use std::io::Write;

const MEMSHARE_TOKEN: &[u8; 64] = include_bytes!("memshare_vm_token");
const MEMSHARE_VM_NAME: &[u8] = c"trusty_memshare_vm".to_bytes_with_nul();
const TRUSTY_DMA_IMPORTER_COMPAT: &[u8] = c"trusty,dma-importer-auth-token".to_bytes_with_nul();

fn memshare_payload() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(MEMSHARE_VM_NAME);
    payload.extend_from_slice(MEMSHARE_TOKEN);
    payload.extend_from_slice(TRUSTY_DMA_IMPORTER_COMPAT);

    payload
}

fn main() {
    let mut rmem = Vec::new();

    let entry_count = 1_u32;
    let payload = memshare_payload();
    let name_offset = 0_u32;
    let rmem_offset = u32::try_from(MEMSHARE_VM_NAME.len()).expect("vm name len fits in u32");
    let rmem_size = u32::try_from(MEMSHARE_TOKEN.len()).expect("rmem len fits in u32");
    let compat_offset = rmem_offset.strict_add(rmem_size);
    let flags = 0_u32;

    // A single reserved memory entry with a 64 byte auth token for the memshare VM.
    rmem.extend(entry_count.to_ne_bytes());
    rmem.extend(name_offset.to_ne_bytes());
    rmem.extend(rmem_offset.to_ne_bytes());
    rmem.extend(rmem_size.to_ne_bytes());
    rmem.extend(compat_offset.to_ne_bytes());
    rmem.extend(flags.to_ne_bytes());
    rmem.extend(payload);

    let mut file = File::create("rmem.bin").unwrap();
    file.write_all(&rmem).unwrap();
}
