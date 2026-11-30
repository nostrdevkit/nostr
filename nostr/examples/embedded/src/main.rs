// Copyright (c) 2022-2023 Yuki Kishimoto
// Copyright (c) 2023-2025 Rust Nostr Developers
// Distributed under the MIT software license

#![no_std]
#![no_main]

extern crate alloc;
extern crate nostr;

use core::convert::Infallible;
use core::panic::PanicInfo;

use alloc_cortex_m::CortexMHeap;
use cortex_m_rt::entry;
use cortex_m_semihosting::{debug, hprintln};
use rand::{TryRng, TryCryptoRng};
use secp256k1::Secp256k1;
use nostr::key::{Keys, SecretKey};
use nostr::nips::nip19::{FromBech32, ToBech32};

// this is the allocator the application will use
#[global_allocator]
static ALLOCATOR: CortexMHeap = CortexMHeap::empty();

const HEAP_SIZE: usize = 1024 * 256; // 256 KB

struct FakeRng;

impl TryRng for FakeRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(57)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(57)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for i in dst {
            *i = 57;
        }
        Ok(())
    }
}

impl TryCryptoRng for FakeRng {}


#[entry]
fn main() -> ! {
    hprintln!("heap size {}\n", HEAP_SIZE);

    unsafe { ALLOCATOR.init(cortex_m_rt::heap_start() as usize, HEAP_SIZE) }

    let secp = Secp256k1::new();

    // Restore from bech32 secret key
    let secret_key =
        SecretKey::from_bech32("nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99")
            .unwrap();
    let keys = Keys::new_with_ctx(&secp, secret_key);
    hprintln!("Restored keys from bech32:");
    print_keys(&keys);

    // Generate new random keys
    let keys = Keys::generate_with_rng(&secp, &mut FakeRng);
    hprintln!("\nRandom keys (using FakeRng):");
    print_keys(&keys);

    // exit QEMU
    // NOTE do not run this on hardware; it can corrupt OpenOCD state
    debug::exit(debug::EXIT_SUCCESS);

    loop {}
}

fn print_keys(keys: &Keys) {
    hprintln!(
        "- Secret Key (hex): {}",
        keys.secret_key().to_secret_hex()
    );
    hprintln!("- Public Key (hex): {}", keys.public_key());
    hprintln!(
        "- Secret Key (bech32): {}",
        keys.secret_key().to_bech32().unwrap()
    );
    hprintln!(
        "- Public Key (bech32): {}",
        keys.public_key().to_bech32().unwrap()
    );
}

#[inline(never)]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    hprintln!("panic {:?}", info.message());
    debug::exit(debug::EXIT_FAILURE);
    loop {}
}
