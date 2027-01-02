//! Runs one short demonstration of the simulated key holder.
#![forbid(unsafe_code)]

use segl_keyholder::loss::{Disk, DiskKind};
use segl_keyholder::sim::*;

fn main() {
    println!("TEST ONLY: simulated key holder with a published test key.");
    println!("Stand-ins: brainpoolP384r1 and {NOISE}. Not for real disks.");
    let sim = Simulator::paired();
    let mut host = sim.connect(&sim.host).expect("host");
    println!("State: {:?}", host.status().expect("status"));
    {
        let mut loader = sim.connect(&sim.loader).expect("loader");
        loader.load(TEST_PASSWORD, TEST_SECRET).expect("load");
    }
    println!("Key loaded. The loading device can be removed.");
    let secret = [0x5a_u8; 64];
    let msg = encrypt(TEST_PUBLIC, &secret).expect("encrypt");
    let got = host.decrypt(&msg).expect("decrypt");
    println!("Disk secret decrypted: {}", got[..] == secret[..]);
    let mut disk = Disk::new(DiskKind::Data, None).expect("disk");
    disk.unlock().expect("unlock");
    sim.event(Event::Alarm);
    println!(
        "Simulated alarm. State: {:?}",
        host.status().expect("status")
    );
    println!("Decryption refused: {}", host.decrypt(&msg).is_err());
    for n in 1..=2 {
        let present = host.status() == Ok(State::Loaded);
        println!("Check {n}: action {:?}", disk.check(present));
    }
}
