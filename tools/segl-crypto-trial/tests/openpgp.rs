//! Trial of sequoia-openpgp with its Botan backend.
use openpgp::cert::prelude::*;
use openpgp::crypto::mpi;
use openpgp::packet::key::{Key4, PrimaryRole, PublicParts};
use openpgp::parse::stream::*;
use openpgp::parse::Parse;
use openpgp::policy::StandardPolicy;
use openpgp::serialize::stream::{Message, Signer};
use openpgp::serialize::SerializeInto;
use openpgp::types::*;
use openpgp::{Cert, KeyHandle, Packet, Result};
use segl_crypto_trial::unhex;
use sequoia_openpgp as openpgp;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output};

const MSG: &[u8] = b"segl trial message";

struct Helper(Cert);

impl VerificationHelper for Helper {
    fn get_certs(&mut self, _: &[KeyHandle]) -> Result<Vec<Cert>> {
        Ok(vec![self.0.clone()])
    }
    fn check(&mut self, structure: MessageStructure) -> Result<()> {
        let mut good = 0;
        for layer in structure {
            match layer {
                MessageLayer::SignatureGroup { results } => {
                    for r in results {
                        let r = r.map_err(|e| openpgp::Error::BadSignature(e.to_string()))?;
                        assert_eq!(r.sig.pk_algo(), PublicKeyAlgorithm::ECDSA);
                        good += 1;
                    }
                }
                _ => return Err(openpgp::Error::InvalidOperation("unexpected layer".into()).into()),
            }
        }
        if good == 1 {
            Ok(())
        } else {
            Err(openpgp::Error::InvalidOperation("expected one signature".into()).into())
        }
    }
}

fn verify(cert: &Cert, msg: &[u8], sig: &[u8]) -> bool {
    let p = StandardPolicy::new();
    let run = || -> Result<()> {
        DetachedVerifierBuilder::from_bytes(sig)?
            .with_policy(&p, None, Helper(cert.clone()))?
            .verify_bytes(msg)
    };
    run()
        .map_err(|e| eprintln!("sequoia refused: {e:#}"))
        .is_ok()
}

fn sign(cert: &Cert, msg: &[u8]) -> Vec<u8> {
    let p = StandardPolicy::new();
    let key = cert
        .keys()
        .with_policy(&p, None)
        .secret()
        .for_signing()
        .next()
        .unwrap();
    let pair = key.key().clone().into_keypair().unwrap();
    let mut out = Vec::new();
    let mut s = Signer::new(Message::new(&mut out), pair)
        .unwrap()
        .hash_algo(HashAlgorithm::SHA512)
        .unwrap()
        .detached()
        .build()
        .unwrap();
    s.write_all(msg).unwrap();
    s.finalize().unwrap();
    out
}

fn assert_brainpool(cert: &Cert) {
    match cert.primary_key().key().mpis() {
        mpi::PublicKey::ECDSA { curve, .. } => assert_eq!(*curve, Curve::BrainpoolP512),
        other => panic!("unexpected key {other:?}"),
    }
}

struct Gpg(PathBuf);

impl Gpg {
    fn new() -> Gpg {
        let dir = std::env::temp_dir().join(format!("segl-trial-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        Gpg(dir)
    }
    fn run(&self, args: &[&str]) -> Output {
        Command::new("gpg")
            .env("GNUPGHOME", &self.0)
            .current_dir(&self.0)
            .args([
                "--batch",
                "--no-tty",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
            ])
            .args(args)
            .output()
            .unwrap()
    }
    fn ok(&self, args: &[&str]) -> Vec<u8> {
        let o = self.run(args);
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        o.stdout
    }
    fn put(&self, name: &str, data: &[u8]) {
        std::fs::write(self.0.join(name), data).unwrap();
    }
}

impl Drop for Gpg {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .env("GNUPGHOME", &self.0)
            .args(["--kill", "all"])
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn linked_version() {
    let v = botan_old::Version::current().unwrap();
    println!("backend: {}", openpgp::crypto::backend());
    assert_eq!((v.major, v.minor, v.patch), (3, 7, 1));
}

#[test]
fn gnupg_and_sequoia_accept_each_other() {
    let gpg = Gpg::new();
    gpg.put("msg", MSG);
    gpg.put("other", b"other");

    // GnuPG makes a key and signs. Sequoia verifies, then signs with the same key.
    gpg.ok(&[
        "--quick-gen-key",
        "gpg-test",
        "brainpoolP512r1",
        "sign",
        "never",
    ]);
    let public = Cert::from_bytes(&gpg.ok(&["--export", "gpg-test"])).unwrap();
    assert_brainpool(&public);
    let sig = gpg.ok(&[
        "--local-user",
        "gpg-test",
        "--digest-algo",
        "SHA512",
        "-o",
        "-",
        "--detach-sign",
        "msg",
    ]);
    assert!(verify(&public, MSG, &sig));
    assert!(!verify(&public, b"other", &sig));

    let secret = Cert::from_bytes(&gpg.ok(&["--export-secret-keys", "gpg-test"])).unwrap();
    gpg.put("sig", &sign(&secret, MSG));
    gpg.ok(&["--verify", "sig", "msg"]);
    assert!(!gpg.run(&["--verify", "sig", "other"]).status.success());

    // Sequoia makes a key and signs. GnuPG verifies.
    let spec = PublicKeyAlgorithmSpecification::brainpoolp512_for_signing();
    assert!(spec.is_supported());
    let (cert, _) = CertBuilder::new()
        .set_profile(openpgp::Profile::RFC4880)
        .unwrap()
        .add_userid("sequoia-test")
        .set_primary_key_flags(KeyFlags::empty().set_certification().set_signing())
        .set_signing_algorithm(spec)
        .generate()
        .unwrap();
    assert_brainpool(&cert);
    gpg.put("cert", &cert.to_vec().unwrap());
    gpg.ok(&["--import", "cert"]);
    gpg.put("sig2", &sign(&cert, MSG));
    gpg.ok(&["--verify", "sig2", "msg"]);
    assert!(!gpg.run(&["--verify", "sig2", "other"]).status.success());
}

/// RFC 9580 appendix A.1 and A.2. This is an Ed25519 vector, the only kind of
/// signature vector in that appendix.
#[test]
fn rfc9580_ed25519_vector() {
    let key = unhex("98330453f35f0b16092b06010401da470f010107403f098994bdd916ed4053197934e4a87c80733a1280d62f8010992e43ee3b2406");
    let sig = unhex("885e040016080006050255f95f95000a09108cfde12197965a9af62200ff56f90cca98e2102637bd983fdb16c131dfd27ed82bf4dde5606e0d756aed33660100d09c4fa11527f038e0f57f2201d82f2ea2c9033265fa6ceb489e854bae61b404");
    let Packet::PublicKey(key) = Packet::from_bytes(&key).unwrap() else {
        panic!()
    };
    assert_eq!(
        key.fingerprint().to_hex(),
        "C959BDBAFA32A2F89A153B678CFDE12197965A9A"
    );
    let Packet::Signature(sig) = Packet::from_bytes(&sig).unwrap() else {
        panic!()
    };
    sig.verify_message(&key, b"OpenPGP").unwrap();
    assert!(sig.verify_message(&key, b"OpenPGq").is_err());
}

/// Raw ECDSA vectors checked through Sequoia's key verification.
#[test]
fn wycheproof_ecdsa_through_sequoia() {
    let (mut count, mut skipped) = (0, 0);
    for line in include_str!("vectors/ecdsa-brainpoolP512r1.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let f: Vec<&str> = line.split(' ').collect();
        let sig = unhex(f[4]);
        if sig.len() != 128 {
            // OpenPGP stores r and s separately, so these cases have no equivalent.
            assert_eq!(f[1], "invalid");
            skipped += 1;
            continue;
        }
        let key: Key4<PublicParts, PrimaryRole> = Key4::new(
            std::time::SystemTime::now(),
            PublicKeyAlgorithm::ECDSA,
            mpi::PublicKey::ECDSA {
                curve: Curve::BrainpoolP512,
                q: mpi::MPI::new(&unhex(f[2])),
            },
        )
        .unwrap();
        let key: openpgp::packet::Key<PublicParts, PrimaryRole> = key.into();
        let sig = mpi::Signature::ECDSA {
            r: mpi::MPI::new(&sig[..64]),
            s: mpi::MPI::new(&sig[64..]),
        };
        let ok = key
            .verify(&sig, HashAlgorithm::SHA512, &unhex(f[3]))
            .is_ok();
        assert_eq!(ok, f[1] == "valid", "vector {}", f[0]);
        count += 1;
    }
    assert_eq!((count, skipped), (319, 18));
}
