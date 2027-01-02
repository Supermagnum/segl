//! Simulated key holder. TEST ONLY.
//!
//! Two stand-ins differ from the draft cipher set:
//! - The OpenPGP test key uses brainpoolP384r1, because rPGP lacks P512r1.
//! - The connection uses Noise_XX_25519_ChaChaPoly_BLAKE2b. It has no
//!   brainpoolP512r1 and no FrodoKEM, so it does not meet `DK4`.

use pgp::composed::{
    DecryptionOptions, Deserializable, Message, MessageBuilder, SignedPublicKey, SignedSecretKey,
    TheRing,
};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{KeyDetails, Password};
use snow::{Builder, HandshakeState, TransportState};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;
use zeroize::Zeroizing;

pub const TEST_SECRET: &[u8] = include_bytes!("../../../tests/keys/keyholder/keyholder-a.sec.asc");
pub const TEST_PUBLIC: &[u8] = include_bytes!("../../../tests/keys/keyholder/keyholder-a.pub.asc");
pub const OTHER_SECRET: &[u8] = include_bytes!("../../../tests/keys/keyholder/keyholder-b.sec.asc");
pub const OTHER_PUBLIC: &[u8] = include_bytes!("../../../tests/keys/keyholder/keyholder-b.pub.asc");
pub const TEST_PASSWORD: &[u8] = b"segl-test-password";
pub const TEST_FINGERPRINT: &str = "2CA1E1371CA27CAD999604BAA6A63722EDA55438";

pub const NOISE: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2b";
const PROLOGUE: &[u8] = b"segl-keyholder test-only v0";
const MAX_FRAME: usize = 16384;

pub const CMD_STATUS: u8 = 1;
pub const CMD_LOAD: u8 = 2;
pub const CMD_DECRYPT: u8 = 3;
pub const CMD_LOCK: u8 = 4;
pub const OK: u8 = 0;
pub const REFUSED: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Empty = 0,
    Paired = 1,
    Loaded = 2,
    Erased = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    PowerLoss,
    PowerOn,
    Reset,
    Alarm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Refused,
    Closed,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Error {
        Error::Closed
    }
}

impl From<snow::Error> for Error {
    fn from(_: snow::Error) -> Error {
        Error::Closed
    }
}

fn builder() -> Builder<'static> {
    Builder::new(NOISE.parse().expect("fixed Noise name"))
        .prologue(PROLOGUE)
        .expect("prologue")
}

/// A throwaway identity for the test connection, made at each start.
pub struct Identity {
    pub public: Vec<u8>,
    private: Zeroizing<Vec<u8>>,
}

impl Identity {
    pub fn generate() -> Identity {
        let k = builder().generate_keypair().expect("random source");
        Identity {
            public: k.public,
            private: Zeroizing::new(k.private),
        }
    }
}

pub fn read_frame(s: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    s.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut buf = vec![0; len];
    s.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn write_frame(s: &mut impl Write, data: &[u8]) -> io::Result<()> {
    if data.is_empty() || data.len() > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    s.write_all(&(data.len() as u32).to_le_bytes())?;
    s.write_all(data)
}

fn hs_send(h: &mut HandshakeState, s: &mut UnixStream) -> Result<(), Error> {
    let mut buf = [0; 256];
    let n = h.write_message(&[], &mut buf)?;
    Ok(write_frame(s, &buf[..n])?)
}

fn hs_recv(h: &mut HandshakeState, s: &mut UnixStream) -> Result<(), Error> {
    let mut buf = [0; 256];
    h.read_message(&read_frame(s)?, &mut buf)?;
    Ok(())
}

struct Link {
    s: UnixStream,
    t: TransportState,
}

impl Link {
    fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        let mut buf = vec![0; data.len() + 16];
        let n = self.t.write_message(data, &mut buf)?;
        Ok(write_frame(&mut self.s, &buf[..n])?)
    }

    fn recv(&mut self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let frame = read_frame(&mut self.s)?;
        let mut buf = Zeroizing::new(vec![0; frame.len()]);
        let n = self.t.read_message(&frame, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        let _ = self.s.shutdown(std::net::Shutdown::Both);
    }
}

/// Makes the OpenPGP message for a disk secret.
pub fn encrypt(public: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let (key, _) = SignedPublicKey::from_reader_single(public).ok()?;
    key.verify_bindings().ok()?;
    let mut rng = rand::rng();
    let mut b = MessageBuilder::from_bytes("", data.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::Camellia256);
    b.encrypt_to_key(&mut rng, key.public_subkeys.first()?)
        .ok()?;
    b.to_vec(&mut rng).ok()
}

fn open_key(password: &[u8], data: &[u8], allowed: &str) -> Option<SignedSecretKey> {
    let (mut key, _) = SignedSecretKey::from_reader_single(data).ok()?;
    if format!("{:X}", key.fingerprint()) != allowed || key.secret_subkeys.is_empty() {
        return None;
    }
    key.verify_bindings().ok()?;
    let pw = Password::from(password);
    if !key.primary_key.secret_params().is_encrypted() {
        return None;
    }
    key.primary_key.remove_password(&pw).ok()?;
    for sub in &mut key.secret_subkeys {
        if !sub.key.secret_params().is_encrypted() {
            return None;
        }
        sub.key.remove_password(&pw).ok()?;
    }
    Some(key)
}

fn open_message(key: &SignedSecretKey, data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (msg, _) = Message::from_reader(data).ok()?;
    if !msg.is_encrypted() {
        return None;
    }
    let pw = Password::empty();
    let ring = TheRing {
        secret_keys: vec![key],
        key_passwords: vec![&pw],
        decrypt_options: DecryptionOptions::new().enable_gnupg_aead(),
        ..Default::default()
    };
    let (mut msg, _) = msg.decrypt_the_ring(ring, true).ok()?;
    if msg.is_compressed() {
        msg = msg.decompress().ok()?;
    }
    if !msg.is_literal() {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(66));
    (&mut msg).take(65).read_to_end(&mut out).ok()?;
    (out.len() == 64).then_some(out)
}

struct Pairing {
    loader: Vec<u8>,
    host: Vec<u8>,
    fingerprint: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Loader,
    Host,
}

pub struct KeyHolder {
    identity: Identity,
    pairing: Option<Pairing>,
    key: Option<Box<SignedSecretKey>>,
    state: State,
    powered: bool,
    alarmed: bool,
    boot: u64,
}

impl Default for KeyHolder {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyHolder {
    pub fn new() -> KeyHolder {
        KeyHolder {
            identity: Identity::generate(),
            pairing: None,
            key: None,
            state: State::Empty,
            powered: true,
            alarmed: false,
            boot: 0,
        }
    }

    /// The simulator accepts only the fixed test key.
    pub fn pair(&mut self, loader: &[u8], host: &[u8], fingerprint: &str) -> Result<(), Error> {
        if self.state != State::Empty || loader == host || fingerprint != TEST_FINGERPRINT {
            return Err(Error::Refused);
        }
        self.pairing = Some(Pairing {
            loader: loader.to_vec(),
            host: host.to_vec(),
            fingerprint: fingerprint.into(),
        });
        self.state = State::Paired;
        Ok(())
    }

    pub fn state(&self) -> State {
        self.state
    }

    fn erase(&mut self) {
        self.key = None; // rPGP wipes secret key material on drop
        if self.pairing.is_some() {
            self.state = State::Erased;
        }
    }

    pub fn event(&mut self, e: Event) {
        match e {
            Event::Alarm => {
                if self.powered {
                    self.erase();
                    self.alarmed = true;
                }
            }
            Event::PowerLoss | Event::PowerOn | Event::Reset => {
                if e == Event::Reset && !self.powered {
                    return;
                }
                self.key = None;
                self.boot += 1;
                self.alarmed = false;
                self.powered = e != Event::PowerLoss;
                if self.pairing.is_some() {
                    self.state = State::Paired;
                }
            }
        }
    }

    fn role(&self, peer: &[u8]) -> Option<Role> {
        let p = self.pairing.as_ref()?;
        if p.loader == peer {
            Some(Role::Loader)
        } else if p.host == peer {
            Some(Role::Host)
        } else {
            None
        }
    }

    /// `None` closes the connection.
    fn handle(&mut self, role: Role, req: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (&cmd, body) = req.split_first()?;
        let refused = Some(Zeroizing::new(vec![REFUSED]));
        let done = match cmd {
            CMD_STATUS => body.is_empty(),
            CMD_LOAD => role == Role::Loader && self.load(body),
            CMD_LOCK => {
                let ok = body.is_empty() && self.state == State::Loaded;
                if ok {
                    self.erase();
                }
                ok
            }
            CMD_DECRYPT => {
                let key = match (&self.key, role) {
                    (Some(k), Role::Host) => k,
                    _ => return refused,
                };
                return match open_message(key, body) {
                    Some(secret) => {
                        let mut r = Zeroizing::new(Vec::with_capacity(65));
                        r.push(OK);
                        r.extend_from_slice(&secret);
                        Some(r)
                    }
                    None => refused,
                };
            }
            _ => return None,
        };
        if done {
            Some(Zeroizing::new(vec![OK, self.state as u8]))
        } else {
            refused
        }
    }

    fn load(&mut self, body: &[u8]) -> bool {
        if self.alarmed || !matches!(self.state, State::Paired | State::Erased) || body.len() < 2 {
            return false;
        }
        let n = u16::from_le_bytes([body[0], body[1]]) as usize;
        let (Some(p), Some(rest)) = (&self.pairing, body.get(2..)) else {
            return false;
        };
        if n > rest.len() {
            return false;
        }
        let (pw, key) = rest.split_at(n);
        match open_key(pw, key, &p.fingerprint) {
            Some(k) => {
                self.key = Some(Box::new(k));
                self.state = State::Loaded;
                true
            }
            None => false,
        }
    }
}

fn lock(h: &Mutex<KeyHolder>) -> MutexGuard<'_, KeyHolder> {
    h.lock().unwrap_or_else(|e| e.into_inner())
}

fn serve(h: &Mutex<KeyHolder>, mut s: UnixStream) -> Result<(), Error> {
    let (mut hs, boot) = {
        let g = lock(h);
        if !g.powered {
            return Err(Error::Closed);
        }
        (
            builder()
                .local_private_key(&g.identity.private)?
                .build_responder()?,
            g.boot,
        )
    };
    hs_recv(&mut hs, &mut s)?;
    hs_send(&mut hs, &mut s)?;
    hs_recv(&mut hs, &mut s)?;
    let role = lock(h)
        .role(hs.get_remote_static().ok_or(Error::Closed)?)
        .ok_or(Error::Closed)?;
    let mut link = Link {
        s,
        t: hs.into_transport_mode()?,
    };
    link.send(&[OK])?; // confirms that the peer is accepted
    loop {
        let req = link.recv()?;
        let reply = {
            let mut g = lock(h);
            if g.boot != boot || !g.powered {
                return Err(Error::Closed);
            }
            g.handle(role, &req).ok_or(Error::Closed)?
        };
        link.send(&reply)?;
    }
}

pub struct Simulator {
    holder: Arc<Mutex<KeyHolder>>,
    pub holder_public: Vec<u8>,
    pub loader: Identity,
    pub host: Identity,
}

impl Simulator {
    pub fn paired() -> Simulator {
        let (loader, host) = (Identity::generate(), Identity::generate());
        let mut h = KeyHolder::new();
        h.pair(&loader.public, &host.public, TEST_FINGERPRINT)
            .expect("fresh key holder");
        Simulator {
            holder_public: h.identity.public.clone(),
            holder: Arc::new(Mutex::new(h)),
            loader,
            host,
        }
    }

    /// A local socket that stands in for the USB or serial cable.
    pub fn socket(&self) -> UnixStream {
        let (a, b) = UnixStream::pair().expect("socket pair");
        let h = self.holder.clone();
        thread::spawn(move || {
            let _ = serve(&h, b);
        });
        a
    }

    pub fn connect(&self, who: &Identity) -> Result<Client, Error> {
        Client::connect(self.socket(), who, &self.holder_public)
    }

    pub fn event(&self, e: Event) {
        lock(&self.holder).event(e);
    }

    pub fn holds_key(&self) -> bool {
        lock(&self.holder).key.is_some()
    }
}

pub struct Client(Link);

impl Client {
    pub fn connect(mut s: UnixStream, me: &Identity, holder: &[u8]) -> Result<Client, Error> {
        s.set_read_timeout(Some(Duration::from_secs(20)))?;
        let mut hs = builder()
            .local_private_key(&me.private)?
            .build_initiator()?;
        hs_send(&mut hs, &mut s)?;
        hs_recv(&mut hs, &mut s)?;
        if hs.get_remote_static() != Some(holder) {
            return Err(Error::Closed);
        }
        hs_send(&mut hs, &mut s)?;
        let mut link = Link {
            s,
            t: hs.into_transport_mode()?,
        };
        if link.recv()?[..] != [OK] {
            return Err(Error::Closed);
        }
        Ok(Client(link))
    }

    pub fn raw(&mut self, req: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0.send(req)?;
        self.0.recv()
    }

    fn call(&mut self, req: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let r = self.raw(req)?;
        match r.first() {
            Some(&OK) => Ok(Zeroizing::new(r[1..].to_vec())),
            Some(&REFUSED) => Err(Error::Refused),
            _ => Err(Error::Closed),
        }
    }

    fn state(&mut self, req: &[u8]) -> Result<State, Error> {
        match self.call(req)?[..] {
            [0] => Ok(State::Empty),
            [1] => Ok(State::Paired),
            [2] => Ok(State::Loaded),
            [3] => Ok(State::Erased),
            _ => Err(Error::Closed),
        }
    }

    pub fn status(&mut self) -> Result<State, Error> {
        self.state(&[CMD_STATUS])
    }

    pub fn lock(&mut self) -> Result<State, Error> {
        self.state(&[CMD_LOCK])
    }

    pub fn load(&mut self, password: &[u8], key: &[u8]) -> Result<State, Error> {
        let n = u16::try_from(password.len()).map_err(|_| Error::Refused)?;
        let mut req = Zeroizing::new(Vec::with_capacity(3 + password.len() + key.len()));
        req.push(CMD_LOAD);
        req.extend_from_slice(&n.to_le_bytes());
        req.extend_from_slice(password);
        req.extend_from_slice(key);
        self.state(&req)
    }

    pub fn decrypt(&mut self, msg: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let r = self.call(&[&[CMD_DECRYPT], msg].concat())?;
        if r.len() == 64 {
            Ok(r)
        } else {
            Err(Error::Closed)
        }
    }
}
