//! Android chat send.
//!
//! The shell used to seal the text box with the key `0, 1, …, 31` and label
//! the result end-to-end encrypted over Tor. It then decrypted that same
//! ciphertext and showed it as a peer message. This module is the send path
//! instead. The shell passes the text and renders the line this module
//! returns. It does not pass a key.
//!
//! A contact session is a directional double ratchet bootstrapped from a
//! signed, onion-bound contact link and this process's long-term identity.
//! Send refuses until that session exists and the user has confirmed the
//! security code. [`AndroidChat::submit`] seals and holds the frame.
//! [`AndroidChat::flush_held`] then hands held frames to a loopback Tor
//! SOCKS proxy. A SOCKS accept is not a delivery receipt. [`AndroidChat::listen`]
//! publishes the local onion on loopback ControlPort `9051` after SAFECOOKIE.
//! A reply can arrive only while that listener stays up. ControlPort down,
//! a missing cookie, Extreme, and a published name that is not this device's
//! onion all refuse, and nothing is published.
//!
//! [`AndroidChat::export`] is the plaintext encoding the shell wraps with the
//! Android Keystore before `chat.enc`. This crate does not write that file.
//! The encoding holds the identity seed, the local onion key, the contact
//! link, the ratchet and the held ciphertext, then an HMAC-SHA256. The MAC
//! key is HKDF from the seed, so a torn or flipped file fails closed and is
//! not installed. Message plaintext is not in the encoding. Extreme and a
//! strict posture set the session ephemeral: export is empty, and the shell
//! deletes the file without loading it.
//!
//! Limits, on purpose: one contact at a time; the send path is not a relay
//! and does not publish a per-contact queue onion; a peer can open a frame
//! only after bootstrapping from this device's contact link (`my-contact`).
//! The listener is the introduction onion only. The
//! Keystore key is the one the app already uses for other books, and it
//! does not ask for a biometric. A kill after the ratchet advances and
//! before the shell finishes the write can restore the previous blob and
//! reuse a message key. Two live copies of the same blob can reuse keys if
//! both send.

use std::collections::VecDeque;

use hkdf::Hkdf;
use ring::hmac;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::android_tor::{
    first_reachable_socks, isolation_for_peer, send_sealed_frame, FlushReport, SOCKS_HOST,
    SOCKS_PORTS,
};
use crate::contact_link::{
    bootstrap_ratchet_from_signed_link, format_bound_contact_link, parse_signed_contact_link,
    sas_fingerprint, SignedContact,
};
use crate::hidden_service::{start_hidden_service_with_key, HiddenService};
use crate::longterm_identity::LongTermIdentity;
use crate::onion_binding::{generate_onion_identity, onion_host_for_key};
use crate::padding::{pad, unpad};
use crate::ratchet::{build_wire_aad_v3, encrypt_with_key, DoubleRatchet, MAX_SKIPPED_KEYS};
use crate::session_persist::MAX_PENDING_FRAMES;
use crate::wire::{
    check_plaintext_send_size, frame_v3_sealed, is_sealed_hint, unframe_v3, MAX_FRAMED_V3_BYTES,
};

/// Held sealed frames. Same cap as the desktop outgoing queue.
pub const MAX_OUTBOUND: usize = MAX_PENDING_FRAMES;

/// A pasted link longer than this is refused before it is parsed.
pub const MAX_LINK_BYTES: usize = 1024;

/// Shown once when the chat screen opens. No transport claim.
pub const STARTUP_LINE: &str =
    "Type my-contact to share this device's signed link. Type listen to publish this device's onion. Paste a signed contact link to add one contact. Chat is sealed only after you confirm the security code.";

/// The decoy screen must not touch the contact session. The shell asks first.
pub const DECOY_LINE: &str = "Not sent. The decoy screen does not send.";

const LINE_NO_IDENTITY: &str = "Not sent. This device has no identity.";
const LINE_NO_SESSION: &str = "Not sent. No contact session.";
const LINE_LINK_REFUSED: &str = "Contact link refused. Nothing was sent.";
const LINE_ADDED: &str = "Contact added. Unverified. Nothing was sent.";
const LINE_CONFIRMED: &str = "Security code confirmed for this contact. Nothing was sent yet.";
const LINE_ALREADY: &str = "This contact is already confirmed. Nothing was sent.";
const LINE_OTHER: &str =
    "A contact is already loaded. Wipe before adding another. Nothing was sent.";
const LINE_VERIFY_NONE: &str =
    "Nothing to confirm. Paste a signed contact link first. Nothing was sent.";
const LINE_NEED_CONFIRM: &str = "Not sent. Confirm the security code first.";
const LINE_TOO_LONG: &str = "Not sent. The message is too long.";
const LINE_QUEUE_FULL: &str = "Not sent. The held queue is full.";
const LINE_SEAL_FAILED: &str = "Not sent. Sealing failed. Nothing was queued.";
const LINE_SEAL_LOST: &str = "Not sent. The contact session was dropped. Nothing was queued.";
const LINE_NOT_A_CONTACT: &str = "Not sent. This build accepts a signed contact link only.";
const LINE_POSTURE: &str = "Not sent. This device refuses it.";
const HELD_NOTICE: &str =
    "Sealed for the contact. Held on this device. Tor SOCKS on loopback did not accept it.";
const HANDED_NOTICE: &str =
    "Handed to the local Tor SOCKS proxy. This is not a delivery receipt. This device is not listening, so a reply cannot arrive yet.";
const HANDED_LISTENING_NOTICE: &str =
    "Handed to the local Tor SOCKS proxy. This is not a delivery receipt. This device is listening, so a reply can arrive while listen stays up.";
const LINE_RETRY_NONE: &str = "No held frames. Nothing was sent.";
/// Retry command answer. The shell flushes after this line.
pub const LINE_RETRY: &str = "Trying held frames.";
const LINE_MY_CONTACT: &str =
    "Your signed contact link is in the notice. This device is not listening, so a reply cannot arrive yet.";
const LINE_MY_CONTACT_LISTENING: &str =
    "Your signed contact link is in the notice. This device is listening, so a reply can arrive while listen stays up.";
const LINE_MY_CONTACT_FAIL: &str = "Contact link unavailable. Nothing was sent.";
const LINE_LISTEN_OK: &str =
    "Listening on this device's onion. A reply can arrive while this stays up.";
const LINE_LISTEN_ALREADY: &str = "Already listening. Nothing new was published.";
const LINE_LISTEN_REFUSED: &str =
    "Listen refused. Tor ControlPort on loopback did not publish this onion. Nothing was published.";
const LINE_LISTEN_MISMATCH: &str =
    "Listen refused. Tor published a different onion. The listener was dropped.";
const LINE_LISTEN_EXTREME: &str = "Listen refused on this profile. Nothing was published.";
/// Loopback ControlPort. The host is never resolved through DNS.
const CONTROL_HOST: &str = "127.0.0.1";
const CONTROL_PORT: u16 = 9051;

/// Shown when a confirmed session was restored from the wrapped file.
const RESTORED_VERIFIED: &str =
    "Contact session restored on this device. Held frames stay until Tor SOCKS accepts them.";

/// Shown when an unconfirmed contact was restored from the wrapped file.
const RESTORED_UNVERIFIED: &str =
    "Contact restored on this device. Confirm the security code before sending. Nothing is delivered.";

/// Encoding magic for the current blob. Not a secret.
const BLOB_MAGIC: &[u8] = b"HCACT2";
/// Previous blob. Load accepts it and mints a local onion key.
const BLOB_MAGIC_V1: &[u8] = b"HCACT1";
/// Longest `ED25519-V3:` spec stored in the blob.
const MAX_ONION_KEY_BYTES: usize = 128;
const MAC_LEN: usize = 32;
/// HKDF salt for the blob MAC key. Domain-separated from the identity seed.
const MAC_SALT: &[u8] = b"HashChat-android-chat-v1";

/// Largest ratchet slice accepted. Honest state is the fixed header plus at
/// most [`MAX_SKIPPED_KEYS`] skipped message keys.
pub const MAX_RATCHET_BYTES: usize = 256 + MAX_SKIPPED_KEYS * (4 + 32);

/// Largest blob [`AndroidChat::load`] will parse.
pub const MAX_CHAT_BLOB: usize = BLOB_MAGIC.len()
    + 1
    + 32
    + 2
    + MAX_ONION_KEY_BYTES
    + 2
    + MAX_LINK_BYTES
    + 4
    + MAX_RATCHET_BYTES
    + 2
    + MAX_OUTBOUND * (2 + MAX_FRAMED_V3_BYTES)
    + MAC_LEN;

const MIN_CHAT_BLOB: usize = BLOB_MAGIC_V1.len() + 1 + 32 + 2 + 2 + MAC_LEN;

const _: () = assert!(MAX_LINK_BYTES <= u16::MAX as usize);
const _: () = assert!(MAX_FRAMED_V3_BYTES <= u16::MAX as usize);
const _: () = assert!(MAX_OUTBOUND <= u16::MAX as usize);
const _: () = assert!(MAX_RATCHET_BYTES <= u32::MAX as usize);
const _: () = assert!(MAX_ONION_KEY_BYTES <= u16::MAX as usize);
const _: () = assert!(MIN_CHAT_BLOB <= MAX_CHAT_BLOB);

/// Why a blob was not installed. Labels are fixed strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatPersistError {
    /// Truncated, bad MAC, bad link, or a frame that is not sealed v3.
    Malformed,
    /// Longer than the published caps.
    TooLarge,
    /// Ephemeral session, all-zero seed, all-zero ratchet root, or the
    /// device's own contact link.
    Refused,
}

impl ChatPersistError {
    pub fn label(self) -> &'static str {
        match self {
            ChatPersistError::Malformed => "chat session is malformed",
            ChatPersistError::TooLarge => "chat session is too large",
            ChatPersistError::Refused => "chat session was refused",
        }
    }
}

/// Keys the old shell invented for the text box and the background loop.
/// A message key from the ratchet is 32 random bytes, so these sequences are
/// refused by the raw AES helper on Android.
pub fn is_stand_in_key(key: &[u8; 32]) -> bool {
    let mut sequential = [0u8; 32];
    let mut shifted = [0u8; 32];
    for i in 0..32 {
        sequential[i] = i as u8;
        shifted[i] = (i as u8).wrapping_add(7);
    }
    let hit = bool::from(key.ct_eq(&sequential)) || bool::from(key.ct_eq(&shifted));
    sequential.zeroize();
    shifted.zeroize();
    hit
}

/// Who the transcript line belongs to. `System` is a local notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatRole {
    System,
    Mine,
}

/// One answer for the text box. `line` is safe to put in the transcript
/// (no link, no onion, no security code). `notice` is a toast and may carry
/// the security code so the user can compare it.
pub struct ChatTurn {
    pub role: ChatRole,
    pub line: String,
    pub notice: String,
}

impl Drop for ChatTurn {
    fn drop(&mut self) {
        self.line.zeroize();
        self.notice.zeroize();
    }
}

enum SealError {
    /// The ratchet was put back. Nothing was queued.
    Failed,
    /// The ratchet could not be put back, so the contact was dropped.
    Lost,
}

struct HeldFrame {
    bytes: Vec<u8>,
}

impl Drop for HeldFrame {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Local onion key used to sign this device's contact link and, after
/// `listen`, to publish that same hostname.
struct LocalOnion {
    host: String,
    key: String,
}

impl Drop for LocalOnion {
    fn drop(&mut self) {
        self.host.zeroize();
        self.key.zeroize();
    }
}

impl LocalOnion {
    fn generate() -> Option<Self> {
        let (host, key) = generate_onion_identity()?;
        Self::from_parts(host, key)
    }

    fn from_parts(host: String, key: String) -> Option<Self> {
        if key.is_empty() || key.len() > MAX_ONION_KEY_BYTES {
            let mut host = host;
            let mut key = key;
            host.zeroize();
            key.zeroize();
            return None;
        }
        let derived = onion_host_for_key(key.as_bytes())?;
        if derived != host {
            let mut host = host;
            let mut key = key;
            host.zeroize();
            key.zeroize();
            return None;
        }
        Some(Self { host, key })
    }

    fn from_key(key: String) -> Option<Self> {
        let host = onion_host_for_key(key.as_bytes())?;
        Self::from_parts(host, key)
    }
}

struct LoadedContact {
    x25519: [u8; 32],
    ed25519: [u8; 32],
    onion: String,
    sas: String,
    verified: bool,
    ratchet: DoubleRatchet,
    /// The link that was checked at accept time. Export writes these bytes
    /// and load parses them again.
    link: String,
}

impl Drop for LoadedContact {
    fn drop(&mut self) {
        self.x25519.zeroize();
        self.ed25519.zeroize();
        self.onion.zeroize();
        self.sas.zeroize();
        self.link.zeroize();
    }
}

impl LoadedContact {
    fn same_keys(&self, peer: &SignedContact) -> bool {
        bool::from(self.x25519.ct_eq(&peer.x25519)) && bool::from(self.ed25519.ct_eq(&peer.ed25519))
    }

    /// Seal one plaintext under the next send-chain key. On failure the
    /// ratchet is restored from the snapshot taken before it advanced, so a
    /// failed seal does not burn a message key.
    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        let mut padded = pad(plaintext).map_err(|_| SealError::Failed)?;
        let mut snapshot = self.ratchet.to_bytes();
        let (mut msg_key, step) = self.ratchet.ratchet_send();
        let sender_dh = self.ratchet.public_key().to_bytes();
        let epoch_start = self.ratchet.epoch_start();
        let aad = build_wire_aad_v3(&[], step, epoch_start, &sender_dh);
        let sealed = encrypt_with_key(&msg_key, &padded, &aad);
        padded.zeroize();
        msg_key.zeroize();
        let ct = match sealed {
            Ok(ct) => ct,
            Err(_) => {
                let lost = match DoubleRatchet::from_bytes(&snapshot) {
                    Ok(restored) => {
                        self.ratchet = restored;
                        false
                    }
                    Err(_) => true,
                };
                snapshot.zeroize();
                return Err(if lost {
                    SealError::Lost
                } else {
                    SealError::Failed
                });
            }
        };
        snapshot.zeroize();
        Ok(frame_v3_sealed(step, epoch_start, &sender_dh, &ct))
    }
}

/// Android chat session. The shell wraps [`AndroidChat::export`] before disk.
pub struct AndroidChat {
    identity: Option<LongTermIdentity>,
    onion: Option<LocalOnion>,
    contact: Option<LoadedContact>,
    outbound: VecDeque<HeldFrame>,
    /// Live hidden service. Dropping it closes ControlPort and Tor forgets the onion.
    listener: Option<HiddenService>,
    /// Extreme or strict: [`AndroidChat::export`] is empty and [`AndroidChat::load`] refuses.
    ephemeral: bool,
}

impl AndroidChat {
    /// Fresh identity from the system CSPRNG.
    pub fn generate() -> Result<Self, &'static str> {
        let id = LongTermIdentity::generate()?;
        Self::from_identity(id).ok_or("weak identity")
    }

    /// A chat with no identity. Every submit refuses.
    pub fn empty() -> Self {
        Self {
            identity: None,
            onion: None,
            contact: None,
            outbound: VecDeque::new(),
            listener: None,
            ephemeral: false,
        }
    }

    /// Test and import constructor. An all-zero seed is refused.
    pub fn from_identity(identity: LongTermIdentity) -> Option<Self> {
        let mut seed = identity.seed_bytes();
        let weak = bool::from(seed.ct_eq(&[0u8; 32]));
        seed.zeroize();
        if weak {
            return None;
        }
        let onion = LocalOnion::generate()?;
        Some(Self {
            identity: Some(identity),
            onion: Some(onion),
            contact: None,
            outbound: VecDeque::new(),
            listener: None,
            ephemeral: false,
        })
    }

    /// Extreme or strict. Export becomes empty; load refuses. Memory is kept.
    pub fn set_ephemeral(&mut self, on: bool) {
        self.ephemeral = on;
        if on {
            self.listener = None;
        }
    }

    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    /// Startup sentence when a contact was restored. `None` when there is no contact.
    pub fn startup_hint(&self) -> Option<&'static str> {
        match self.contact.as_ref() {
            Some(contact) if contact.verified => Some(RESTORED_VERIFIED),
            Some(_) => Some(RESTORED_UNVERIFIED),
            None => None,
        }
    }

    /// Plaintext for the shell to wrap. `Some` empty means the file should be
    /// deleted (ephemeral, or no identity). `None` means leave an existing
    /// file alone: there is a session that this function will not encode.
    pub fn export(&self) -> Option<Zeroizing<Vec<u8>>> {
        if self.ephemeral || self.identity.is_none() {
            return Some(Zeroizing::new(Vec::new()));
        }
        encode_session(self)
    }

    /// Replace this session with a blob from [`AndroidChat::export`].
    /// On error the session is unchanged. Ephemeral sessions refuse.
    pub fn load(&mut self, raw: &[u8]) -> Result<(), ChatPersistError> {
        if self.ephemeral {
            return Err(ChatPersistError::Refused);
        }
        let decoded = decode_session(raw)?;
        self.listener = None;
        self.identity = Some(decoded.identity);
        self.onion = Some(decoded.onion);
        self.contact = decoded.contact;
        self.outbound = decoded.outbound;
        Ok(())
    }

    /// True while the introduction onion is published.
    pub fn listening(&self) -> bool {
        self.listener.is_some()
    }

    /// Static X25519 public of the process identity, if there is one.
    pub fn x25519_public(&self) -> Option<[u8; 32]> {
        self.identity.as_ref().map(|id| id.x25519_public_bytes())
    }

    pub fn outbound_len(&self) -> usize {
        self.outbound.len()
    }

    /// Next held frame, oldest first. The caller owns the bytes.
    pub fn take_outbound(&mut self) -> Option<Vec<u8>> {
        let mut held = self.outbound.pop_front()?;
        Some(std::mem::take(&mut held.bytes))
    }

    /// Hand held frames to loopback Tor SOCKS on the default ports.
    pub fn flush_held(&mut self) -> FlushReport {
        self.flush_held_via(SOCKS_HOST, &SOCKS_PORTS)
    }

    /// Hand held frames through `host`:`ports`. A non-loopback host is
    /// refused and the queue is left unchanged. Oldest frame first; the
    /// flush stops at the first SOCKS failure so order is kept.
    pub fn flush_held_via(&mut self, host: &str, ports: &[u16]) -> FlushReport {
        let held_now = self.outbound.len();
        if held_now == 0 || !self.contact_verified() {
            return FlushReport {
                handed: 0,
                held: held_now,
                tor_down: false,
            };
        }
        let Some(port) = first_reachable_socks(host, ports) else {
            return FlushReport {
                handed: 0,
                held: held_now,
                tor_down: true,
            };
        };
        let Some(identity) = self.identity.as_ref() else {
            return FlushReport {
                handed: 0,
                held: held_now,
                tor_down: false,
            };
        };
        let Some(contact) = self.contact.as_ref() else {
            return FlushReport {
                handed: 0,
                held: held_now,
                tor_down: false,
            };
        };
        let mut seed = identity.seed_bytes();
        let contact_id = hex_lower(&contact.x25519);
        let isol = isolation_for_peer(&contact_id, &seed);
        seed.zeroize();
        let mut onion = contact.onion.clone();
        let mut handed = 0usize;
        while let Some(front) = self.outbound.front() {
            let mut frame = front.bytes.clone();
            match send_sealed_frame(host, port, &onion, &frame, &isol) {
                Ok(()) => {
                    if self
                        .outbound
                        .front()
                        .is_some_and(|held| held.bytes == frame)
                    {
                        let _ = self.take_outbound();
                    }
                    handed += 1;
                }
                Err(_) => {
                    frame.zeroize();
                    break;
                }
            }
            frame.zeroize();
        }
        onion.zeroize();
        FlushReport {
            handed,
            held: self.outbound.len(),
            tor_down: false,
        }
    }

    /// Rewrite a submit turn after [`AndroidChat::flush_held`]. The sealed
    /// plaintext is taken from the held-line prefix so the transcript can
    /// say whether that frame left the queue. Counts only otherwise.
    pub fn describe_flush(
        &self,
        turn: &ChatTurn,
        report: FlushReport,
        sealed_text: &str,
    ) -> ChatTurn {
        if turn.role == ChatRole::Mine {
            if report.held == 0 && report.handed > 0 {
                return ChatTurn {
                    role: ChatRole::Mine,
                    line: format!("(handed to Tor) {sealed_text}"),
                    notice: if self.listening() {
                        HANDED_LISTENING_NOTICE.to_string()
                    } else {
                        HANDED_NOTICE.to_string()
                    },
                };
            }
            return ChatTurn {
                role: ChatRole::Mine,
                line: format!("(held on this device) {sealed_text}"),
                notice: HELD_NOTICE.to_string(),
            };
        }
        if turn.line == LINE_RETRY {
            let notice = if report.tor_down {
                "Tor SOCKS on loopback did not answer. Held frames stay here.".to_string()
            } else if report.held == 0 {
                format!(
                    "Handed {} frame(s) to the local Tor SOCKS proxy. This is not a delivery receipt.",
                    report.handed
                )
            } else {
                format!(
                    "Handed {} frame(s) to Tor SOCKS. {} still held.",
                    report.handed, report.held
                )
            };
            return system(LINE_RETRY, &notice);
        }
        ChatTurn {
            role: turn.role,
            line: turn.line.clone(),
            notice: turn.notice.clone(),
        }
    }

    /// Drop the contact, the held frames and the identity. A new identity is
    /// generated when the CSPRNG works. The old static key is not kept.
    pub fn wipe(&mut self) {
        let ephemeral = self.ephemeral;
        self.contact = None;
        self.outbound.clear();
        self.listener = None;
        self.identity = LongTermIdentity::generate().ok();
        self.onion = self.identity.as_ref().and_then(|_| LocalOnion::generate());
        if self.onion.is_none() {
            self.identity = None;
        }
        self.ephemeral = ephemeral;
    }

    /// True when a contact is loaded and the security code was confirmed.
    pub fn contact_verified(&self) -> bool {
        self.contact.as_ref().is_some_and(|c| c.verified)
    }

    /// This device's onion-bound contact link. The shell may show it so a
    /// peer can add this identity. It is not written to the transcript.
    pub fn own_contact_link(&self) -> Option<String> {
        let identity = self.identity.as_ref()?;
        let onion = self.onion.as_ref()?;
        format_bound_contact_link(identity, &onion.host, onion.key.as_bytes()).ok()
    }

    /// Long-press security line. Carries the security code when a contact is
    /// loaded. Does not carry the onion or the contact link.
    pub fn security_line(&self) -> String {
        if self.identity.is_none() {
            return "No identity on this device. Chat is not encrypted to a contact, and nothing is sent.".to_string();
        }
        let Some(contact) = self.contact.as_ref() else {
            return "No contact session. Chat is not end-to-end encrypted, and nothing is sent."
                .to_string();
        };
        let n = self.outbound.len();
        if contact.verified {
            format!(
                "Security code {}. Verified on this device. {} sealed frames are held here until Tor SOCKS accepts them.",
                contact.sas, n
            )
        } else {
            format!(
                "Security code {}. Not verified. Nothing is sealed until you confirm it. Nothing has been sent.",
                contact.sas
            )
        }
    }

    /// Handle one text-box line.
    ///
    /// `posture_refuses` is the shell's answer from the shared device-posture
    /// gate and the strict-environment check. When it is set, nothing is
    /// parsed, bound or sealed.
    pub fn submit(&mut self, raw: &str, posture_refuses: bool) -> ChatTurn {
        let text = raw.trim();
        if text.is_empty() {
            return system("", "");
        }
        if posture_refuses {
            return system(LINE_POSTURE, "");
        }
        if self.identity.is_none() {
            return system(LINE_NO_IDENTITY, "");
        }
        if has_ascii_prefix(text, "hashchat://contact/") {
            return self.accept_link(text);
        }
        if has_ascii_prefix(text, "hashchat://") {
            return system(LINE_NOT_A_CONTACT, "");
        }
        if is_command(text, "my-contact") {
            return self.my_contact();
        }
        if is_command(text, "retry") {
            return self.retry_line();
        }
        if is_command(text, "listen") {
            return self.listen();
        }
        if text.eq_ignore_ascii_case("verify") && self.contact.as_ref().is_none_or(|c| !c.verified)
        {
            return self.confirm();
        }
        self.seal_text(text)
    }

    fn my_contact(&self) -> ChatTurn {
        match self.own_contact_link() {
            Some(link) if self.listening() => system(LINE_MY_CONTACT_LISTENING, &link),
            Some(link) => system(LINE_MY_CONTACT, &link),
            None => system(LINE_MY_CONTACT_FAIL, ""),
        }
    }

    /// Publish this device's introduction onion on loopback ControlPort.
    ///
    /// Fail-closed: Extreme, a missing identity, a down ControlPort, a
    /// refused cookie, and a ServiceID that is not this device's onion all
    /// leave the listener empty. The onion and the key are not logged.
    fn listen(&mut self) -> ChatTurn {
        if self.ephemeral {
            return system(LINE_LISTEN_EXTREME, "");
        }
        if self.listener.is_some() {
            return system(LINE_LISTEN_ALREADY, "");
        }
        let Some(onion) = self.onion.as_ref() else {
            return system(LINE_NO_IDENTITY, "");
        };
        let expected = onion.host.clone();
        let mut key = onion.key.as_bytes().to_vec();
        let started = start_hidden_service_with_key(CONTROL_HOST, CONTROL_PORT, Some(&key));
        key.zeroize();
        match started {
            Ok((service, mut returned)) => {
                returned.zeroize();
                if service.onion != expected {
                    drop(service);
                    return system(LINE_LISTEN_MISMATCH, "");
                }
                self.listener = Some(service);
                system(LINE_LISTEN_OK, "")
            }
            Err(_) => system(LINE_LISTEN_REFUSED, ""),
        }
    }

    /// Open frames that arrived on the published onion.
    ///
    /// A frame that does not open is dropped. The ratchet moves only when
    /// the frame opens. Plaintext is returned for the shell to show; it is
    /// not logged here.
    pub fn poll_inbound(&mut self) -> Option<String> {
        loop {
            let mut frame = self.listener.as_ref()?.try_recv()?;
            let opened = self.open_inbound(&frame);
            frame.zeroize();
            if opened.is_some() {
                return opened;
            }
        }
    }

    fn open_inbound(&mut self, frame: &[u8]) -> Option<String> {
        let parsed = unframe_v3(frame).ok()?;
        if !is_sealed_hint(&parsed.hint) {
            return None;
        }
        let contact = self.contact.as_mut()?;
        if !contact.verified {
            return None;
        }
        let aad = build_wire_aad_v3(
            &parsed.hint,
            parsed.step,
            parsed.epoch_start,
            &parsed.sender_dh,
        );
        let remote = x25519_dalek::PublicKey::from(parsed.sender_dh);
        let (mut padded, _) = contact
            .ratchet
            .try_recv_decrypt_epoch(
                &remote,
                parsed.step,
                parsed.epoch_start,
                &parsed.ciphertext,
                &aad,
            )
            .ok()?;
        let plain = unpad(&padded);
        padded.zeroize();
        let mut bytes = plain.ok()?;
        let text = String::from_utf8(bytes.clone()).ok();
        bytes.zeroize();
        let text = text?;
        if text.chars().any(|c| c.is_control()) {
            return None;
        }
        Some(text)
    }

    fn retry_line(&self) -> ChatTurn {
        if !self.contact_verified() {
            return system(LINE_NEED_CONFIRM, "");
        }
        if self.outbound.is_empty() {
            return system(LINE_RETRY_NONE, "");
        }
        system(LINE_RETRY, "")
    }

    fn confirm(&mut self) -> ChatTurn {
        let Some(contact) = self.contact.as_mut() else {
            return system(LINE_VERIFY_NONE, "");
        };
        if contact.verified {
            return system(LINE_ALREADY, "");
        }
        contact.verified = true;
        let notice = confirm_notice(&contact.sas);
        system(LINE_CONFIRMED, &notice)
    }

    fn accept_link(&mut self, text: &str) -> ChatTurn {
        if text.len() > MAX_LINK_BYTES {
            return system(LINE_LINK_REFUSED, "Nothing was encrypted.");
        }
        let peer = match parse_signed_contact_link(text) {
            Ok(peer) => peer,
            Err(_) => return system(LINE_LINK_REFUSED, "Nothing was encrypted."),
        };
        if !peer.onion_bound {
            return system(LINE_LINK_REFUSED, "Nothing was encrypted.");
        }
        let mine = match self.identity.as_ref() {
            Some(id) => id.x25519_public_bytes(),
            None => return system(LINE_NO_IDENTITY, ""),
        };
        if bool::from(mine.ct_eq(&peer.x25519)) {
            return system(LINE_LINK_REFUSED, "Nothing was encrypted.");
        }
        if self.contact.is_some() {
            let same = self
                .contact
                .as_ref()
                .is_some_and(|c| c.same_keys(&peer) && c.onion == peer.onion);
            if !same {
                return system(LINE_OTHER, "");
            }
            return self.confirm();
        }
        let boot = {
            let Some(identity) = self.identity.as_ref() else {
                return system(LINE_NO_IDENTITY, "");
            };
            bootstrap_ratchet_from_signed_link(identity, text)
        };
        let (ratchet, sas) = match boot {
            Ok(pair) => pair,
            Err(_) => return system(LINE_LINK_REFUSED, "Nothing was encrypted."),
        };
        let notice = bind_notice(&sas);
        self.contact = Some(LoadedContact {
            x25519: peer.x25519,
            ed25519: peer.ed25519,
            onion: peer.onion,
            sas,
            verified: false,
            ratchet,
            link: text.to_string(),
        });
        system(LINE_ADDED, &notice)
    }

    fn seal_text(&mut self, text: &str) -> ChatTurn {
        let (verified, sas) = match self.contact.as_ref() {
            Some(contact) => (contact.verified, contact.sas.clone()),
            None => {
                return system(
                    LINE_NO_SESSION,
                    "Paste a signed contact link. Nothing was encrypted to a contact.",
                )
            }
        };
        if !verified {
            let notice = format!(
                "Compare the security code {sas}, then type verify or paste the same link again."
            );
            return system(LINE_NEED_CONFIRM, &notice);
        }
        if check_plaintext_send_size(text.as_bytes()).is_err() {
            return system(LINE_TOO_LONG, "");
        }
        if self.outbound.len() >= MAX_OUTBOUND {
            return system(LINE_QUEUE_FULL, "");
        }
        let sealed = {
            let Some(contact) = self.contact.as_mut() else {
                return system(LINE_NO_SESSION, "");
            };
            contact.seal(text.as_bytes())
        };
        match sealed {
            Ok(frame) => {
                self.outbound.push_back(HeldFrame { bytes: frame });
                ChatTurn {
                    role: ChatRole::Mine,
                    line: format!("(held on this device) {text}"),
                    notice: HELD_NOTICE.to_string(),
                }
            }
            Err(SealError::Failed) => system(LINE_SEAL_FAILED, ""),
            Err(SealError::Lost) => {
                self.contact = None;
                system(LINE_SEAL_LOST, "")
            }
        }
    }
}

struct DecodedSession {
    identity: LongTermIdentity,
    onion: LocalOnion,
    contact: Option<LoadedContact>,
    outbound: VecDeque<HeldFrame>,
}

fn mac_key(seed: &[u8; 32]) -> ([u8; 32], hmac::Key) {
    let mut key_bytes = [0u8; 32];
    let hk = Hkdf::<Sha256>::new(Some(MAC_SALT), seed);
    hk.expand(b"mac", &mut key_bytes).expect("HKDF mac expand");
    let key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
    (key_bytes, key)
}

fn chat_mac(seed: &[u8; 32], covered: &[u8]) -> [u8; 32] {
    let (mut key_bytes, key) = mac_key(seed);
    let tag = hmac::sign(&key, covered);
    key_bytes.zeroize();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn chat_mac_ok(seed: &[u8; 32], covered: &[u8], tag: &[u8]) -> bool {
    let (mut key_bytes, key) = mac_key(seed);
    let ok = hmac::verify(&key, covered, tag).is_ok();
    key_bytes.zeroize();
    ok
}

fn scrub(buf: &mut Vec<u8>) {
    buf.zeroize();
}

fn encode_session(chat: &AndroidChat) -> Option<Zeroizing<Vec<u8>>> {
    let id = chat.identity.as_ref()?;
    let onion = chat.onion.as_ref()?;
    let mut seed = id.seed_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(BLOB_MAGIC);
    let verified = chat.contact.as_ref().is_some_and(|c| c.verified);
    body.push(u8::from(verified));
    body.extend_from_slice(&seed);
    let Ok(key_len) = u16::try_from(onion.key.len()) else {
        seed.zeroize();
        scrub(&mut body);
        return None;
    };
    if onion.key.is_empty() || onion.key.len() > MAX_ONION_KEY_BYTES {
        seed.zeroize();
        scrub(&mut body);
        return None;
    }
    body.extend_from_slice(&key_len.to_be_bytes());
    body.extend_from_slice(onion.key.as_bytes());

    if let Some(contact) = chat.contact.as_ref() {
        let parsed = parse_signed_contact_link(&contact.link).ok();
        let bound = parsed.as_ref().is_some_and(|peer| peer.onion_bound);
        if !bound || contact.link.len() > MAX_LINK_BYTES {
            seed.zeroize();
            scrub(&mut body);
            return None;
        }
        let Ok(link_len) = u16::try_from(contact.link.len()) else {
            seed.zeroize();
            scrub(&mut body);
            return None;
        };
        body.extend_from_slice(&link_len.to_be_bytes());
        body.extend_from_slice(contact.link.as_bytes());
        let ratchet = contact.ratchet.to_bytes();
        if ratchet.is_empty() || ratchet.len() > MAX_RATCHET_BYTES {
            seed.zeroize();
            scrub(&mut body);
            return None;
        }
        let Ok(ratchet_len) = u32::try_from(ratchet.len()) else {
            seed.zeroize();
            scrub(&mut body);
            return None;
        };
        body.extend_from_slice(&ratchet_len.to_be_bytes());
        body.extend_from_slice(&ratchet);
        if chat.outbound.len() > MAX_OUTBOUND || (!contact.verified && !chat.outbound.is_empty()) {
            seed.zeroize();
            scrub(&mut body);
            return None;
        }
        let Ok(nframes) = u16::try_from(chat.outbound.len()) else {
            seed.zeroize();
            scrub(&mut body);
            return None;
        };
        body.extend_from_slice(&nframes.to_be_bytes());
        for frame in &chat.outbound {
            if frame.bytes.is_empty() || frame.bytes.len() > MAX_FRAMED_V3_BYTES {
                seed.zeroize();
                scrub(&mut body);
                return None;
            }
            let sealed = unframe_v3(&frame.bytes)
                .ok()
                .is_some_and(|parsed| is_sealed_hint(&parsed.hint));
            if !sealed {
                seed.zeroize();
                scrub(&mut body);
                return None;
            }
            let Ok(flen) = u16::try_from(frame.bytes.len()) else {
                seed.zeroize();
                scrub(&mut body);
                return None;
            };
            body.extend_from_slice(&flen.to_be_bytes());
            body.extend_from_slice(&frame.bytes);
        }
    } else if !chat.outbound.is_empty() {
        seed.zeroize();
        scrub(&mut body);
        return None;
    } else {
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
    }

    let tag = chat_mac(&seed, &body);
    seed.zeroize();
    body.extend_from_slice(&tag);
    Some(Zeroizing::new(body))
}

fn decode_session(raw: &[u8]) -> Result<DecodedSession, ChatPersistError> {
    if raw.len() > MAX_CHAT_BLOB {
        return Err(ChatPersistError::TooLarge);
    }
    if raw.len() < MIN_CHAT_BLOB {
        return Err(ChatPersistError::Malformed);
    }
    let v2 = raw.starts_with(BLOB_MAGIC);
    let v1 = raw.starts_with(BLOB_MAGIC_V1);
    if !v2 && !v1 {
        return Err(ChatPersistError::Malformed);
    }
    let magic_len = if v2 {
        BLOB_MAGIC.len()
    } else {
        BLOB_MAGIC_V1.len()
    };
    let mac_at = raw.len() - MAC_LEN;
    let covered = &raw[..mac_at];
    let tag = &raw[mac_at..];
    let mut reader = BlobReader {
        raw: covered,
        pos: magic_len,
    };
    let flags = reader.u8()?;
    if flags > 1 {
        return Err(ChatPersistError::Malformed);
    }
    let verified = flags == 1;
    let mut seed = [0u8; 32];
    seed.copy_from_slice(reader.take(32)?);
    if bool::from(seed.ct_eq(&[0u8; 32])) {
        seed.zeroize();
        return Err(ChatPersistError::Refused);
    }
    if !chat_mac_ok(&seed, covered, tag) {
        seed.zeroize();
        return Err(ChatPersistError::Malformed);
    }
    let identity = LongTermIdentity::from_seed(seed);
    seed.zeroize();

    let onion = if v2 {
        let key_len = reader.u16()? as usize;
        if key_len == 0 {
            return Err(ChatPersistError::Malformed);
        }
        if key_len > MAX_ONION_KEY_BYTES {
            return Err(ChatPersistError::TooLarge);
        }
        let key_bytes = reader.take(key_len)?.to_vec();
        let key = match String::from_utf8(key_bytes) {
            Ok(key) => key,
            Err(err) => {
                let mut bytes = err.into_bytes();
                bytes.zeroize();
                return Err(ChatPersistError::Malformed);
            }
        };
        match LocalOnion::from_key(key) {
            Some(onion) => onion,
            None => return Err(ChatPersistError::Malformed),
        }
    } else {
        match LocalOnion::generate() {
            Some(onion) => onion,
            None => return Err(ChatPersistError::Refused),
        }
    };

    let link_len = reader.u16()? as usize;
    if link_len > MAX_LINK_BYTES {
        return Err(ChatPersistError::TooLarge);
    }
    if link_len == 0 {
        if verified || reader.u16()? != 0 || reader.pos != covered.len() {
            return Err(ChatPersistError::Malformed);
        }
        return Ok(DecodedSession {
            identity,
            onion,
            contact: None,
            outbound: VecDeque::new(),
        });
    }

    let link_owned = reader.take(link_len)?.to_vec();
    let link = match String::from_utf8(link_owned) {
        Ok(link) => Scrub(link),
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            return Err(ChatPersistError::Malformed);
        }
    };
    let peer = match parse_signed_contact_link(&link) {
        Ok(peer) if peer.onion_bound => peer,
        _ => {
            return Err(ChatPersistError::Malformed);
        }
    };
    let mut mine = identity.x25519_public_bytes();
    let own = bool::from(mine.ct_eq(&peer.x25519));
    mine.zeroize();
    if own {
        return Err(ChatPersistError::Refused);
    }

    let ratchet_len = reader.u32()? as usize;
    if ratchet_len == 0 {
        return Err(ChatPersistError::Malformed);
    }
    if ratchet_len > MAX_RATCHET_BYTES {
        return Err(ChatPersistError::TooLarge);
    }
    let ratchet_bytes = reader.take(ratchet_len)?;
    let ratchet = match DoubleRatchet::from_bytes(ratchet_bytes) {
        Ok(ratchet) => ratchet,
        Err(_) => {
            return Err(ChatPersistError::Malformed);
        }
    };
    let canonical = ratchet.to_bytes();
    let ratchet_ok =
        ratchet.skipped_key_count() <= MAX_SKIPPED_KEYS && canonical.len() == ratchet_len;
    if !ratchet_ok {
        return Err(ChatPersistError::Malformed);
    }
    let (mut root, _, _) = ratchet.export_state();
    let zero_root = bool::from(root.ct_eq(&[0u8; 32]));
    root.zeroize();
    if zero_root {
        return Err(ChatPersistError::Refused);
    }

    let nframes = reader.u16()? as usize;
    if nframes > MAX_OUTBOUND {
        return Err(ChatPersistError::TooLarge);
    }
    if nframes > 0 && !verified {
        return Err(ChatPersistError::Malformed);
    }
    let mut outbound = VecDeque::with_capacity(nframes);
    for _ in 0..nframes {
        let flen = reader.u16()? as usize;
        if flen == 0 {
            return Err(ChatPersistError::Malformed);
        }
        if flen > MAX_FRAMED_V3_BYTES {
            return Err(ChatPersistError::TooLarge);
        }
        let mut frame = reader.take(flen)?.to_vec();
        let sealed = unframe_v3(&frame)
            .ok()
            .is_some_and(|parsed| is_sealed_hint(&parsed.hint));
        if !sealed {
            frame.zeroize();
            return Err(ChatPersistError::Malformed);
        }
        outbound.push_back(HeldFrame { bytes: frame });
    }
    if reader.pos != covered.len() {
        return Err(ChatPersistError::Malformed);
    }
    let sas = sas_fingerprint(&peer.ed25519, &peer.x25519, &peer.onion);
    Ok(DecodedSession {
        identity,
        onion,
        contact: Some(LoadedContact {
            x25519: peer.x25519,
            ed25519: peer.ed25519,
            onion: peer.onion,
            sas,
            verified,
            ratchet,
            link: link.into_inner(),
        }),
        outbound,
    })
}

/// Zeroizes a contact link on every return, including `?`.
struct Scrub(String);

impl Drop for Scrub {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Scrub {
    fn into_inner(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl std::ops::Deref for Scrub {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

struct BlobReader<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> BlobReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ChatPersistError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.raw.len())
            .ok_or(ChatPersistError::Malformed)?;
        let slice = &self.raw[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ChatPersistError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ChatPersistError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, ChatPersistError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

fn system(line: &str, notice: &str) -> ChatTurn {
    ChatTurn {
        role: ChatRole::System,
        line: line.to_string(),
        notice: notice.to_string(),
    }
}

fn confirm_notice(sas: &str) -> String {
    format!(
        "Security code {sas} is confirmed on this device. The next message is sealed, then handed to Tor only if loopback SOCKS accepts it."
    )
}

fn is_command(text: &str, name: &str) -> bool {
    let trimmed = text.strip_prefix(':').unwrap_or(text);
    trimmed.eq_ignore_ascii_case(name)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn bind_notice(sas: &str) -> String {
    format!(
        "Compare this security code out of band: {sas}. Paste the same link again, or type verify, once it matches. Nothing was sent."
    )
}

/// ASCII prefix check. A boundary that is not a character boundary does not match.
fn has_ascii_prefix(text: &str, prefix: &str) -> bool {
    match text.get(..prefix.len()) {
        Some(head) => head.eq_ignore_ascii_case(prefix),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contact_link::{
        bootstrap_ratchet_from_signed_link, format_bound_contact_link, format_signed_contact_link,
        parse_signed_contact_link, sas_for_signed,
    };
    use crate::onion_binding::test_support::onion_and_key;
    use crate::padding::unpad;
    use crate::ratchet::build_wire_aad_v3;
    use crate::wire::{is_sealed_hint, unframe_v3, MAX_PLAINTEXT_SEND_BYTES};
    use x25519_dalek::PublicKey as X25519Public;

    fn chat_with(seed: [u8; 32]) -> AndroidChat {
        AndroidChat::from_identity(LongTermIdentity::from_seed(seed)).unwrap()
    }

    fn bound_link(seed: [u8; 32], onion_seed: u8) -> (LongTermIdentity, String, String) {
        let id = LongTermIdentity::from_seed(seed);
        let (onion, key) = onion_and_key(onion_seed);
        let link = format_bound_contact_link(&id, &onion, key.as_bytes()).unwrap();
        (id, link, onion)
    }

    fn open_on(ratchet: &mut DoubleRatchet, frame: &[u8]) -> Vec<u8> {
        let parsed = unframe_v3(frame).unwrap();
        assert!(is_sealed_hint(&parsed.hint));
        let aad = build_wire_aad_v3(
            &parsed.hint,
            parsed.step,
            parsed.epoch_start,
            &parsed.sender_dh,
        );
        let (padded, _) = ratchet
            .try_recv_decrypt_epoch(
                &X25519Public::from(parsed.sender_dh),
                parsed.step,
                parsed.epoch_start,
                &parsed.ciphertext,
                &aad,
            )
            .unwrap();
        unpad(&padded).unwrap()
    }

    #[test]
    fn stand_in_keys_match_the_old_shell() {
        let mut sequential = [0u8; 32];
        let mut shifted = [0u8; 32];
        for i in 0..32 {
            sequential[i] = i as u8;
            shifted[i] = (i as u8).wrapping_add(7);
        }
        assert!(is_stand_in_key(&sequential));
        assert!(is_stand_in_key(&shifted));
        assert!(!is_stand_in_key(&[0u8; 32]));
        assert!(!is_stand_in_key(&[9u8; 32]));
        assert!(!is_stand_in_key(&[0xA5; 32]));
    }

    #[test]
    fn zero_seed_is_refused() {
        assert!(AndroidChat::from_identity(LongTermIdentity::from_seed([0u8; 32])).is_none());
        let mut empty = AndroidChat::empty();
        assert_eq!(empty.submit("hello", false).line, LINE_NO_IDENTITY);
        assert_eq!(empty.outbound_len(), 0);
    }

    #[test]
    fn send_without_a_contact_does_not_seal() {
        let mut alice = chat_with([0x11; 32]);
        let turn = alice.submit("hello", false);
        assert_eq!(turn.role, ChatRole::System);
        assert_eq!(turn.line, LINE_NO_SESSION);
        assert!(!turn.line.contains("E2EE"));
        assert!(!turn.line.contains("Tor"));
        assert_eq!(alice.outbound_len(), 0);
        assert!(alice.submit("   ", false).line.is_empty());
    }

    #[test]
    fn confirmed_contact_seals_a_frame_the_peer_opens() {
        let mut alice = chat_with([0x11; 32]);
        let (bob, bob_link, onion) = bound_link([0x22; 32], 7);
        let added = alice.submit(&bob_link, false);
        assert_eq!(added.role, ChatRole::System);
        assert_eq!(added.line, LINE_ADDED);
        assert!(!added.line.contains("hashchat://"));
        assert!(!added.line.contains(&onion));
        assert!(!added.notice.contains(&onion));
        assert!(!added.notice.contains("hashchat://"));
        let parsed = parse_signed_contact_link(&bob_link).unwrap();
        assert!(added.notice.contains(&sas_for_signed(&parsed)));
        assert_eq!(alice.outbound_len(), 0);

        let early = alice.submit("hello", false);
        assert_eq!(early.line, LINE_NEED_CONFIRM);
        assert_eq!(alice.outbound_len(), 0);

        let confirmed = alice.submit("verify", false);
        assert_eq!(confirmed.line, LINE_CONFIRMED);
        let sent = alice.submit("hello", false);
        assert_eq!(sent.role, ChatRole::Mine);
        assert_eq!(sent.line, "(held on this device) hello");
        assert!(!sent.line.contains("Tor"));
        assert!(!sent.line.contains("E2EE"));
        assert!(sent.notice.contains("Held on this device"));
        let frame = alice.take_outbound().unwrap();
        assert!(alice.take_outbound().is_none());
        assert!(!frame.windows(b"hello".len()).any(|w| w == b"hello"));

        let alice_link = alice.own_contact_link().unwrap();
        let parsed_own = parse_signed_contact_link(&alice_link).unwrap();
        assert!(parsed_own.onion_bound);
        let (mut bob_ratchet, _) = bootstrap_ratchet_from_signed_link(&bob, &alice_link).unwrap();
        assert_eq!(open_on(&mut bob_ratchet, &frame), b"hello");

        let second = alice.submit("second line", false);
        assert_eq!(second.role, ChatRole::Mine);
        let frame2 = alice.take_outbound().unwrap();
        assert_eq!(open_on(&mut bob_ratchet, &frame2), b"second line");
    }

    #[test]
    fn pasting_the_same_link_again_confirms() {
        let mut alice = chat_with([0x12; 32]);
        let (_, link, _) = bound_link([0x23; 32], 9);
        alice.submit(&link, false);
        assert_eq!(alice.submit(&link, false).line, LINE_CONFIRMED);
        assert_eq!(alice.submit("ping", false).role, ChatRole::Mine);
        assert_eq!(alice.submit(&link, false).line, LINE_ALREADY);
        assert_eq!(alice.outbound_len(), 1);
    }

    #[test]
    fn a_second_contact_is_refused() {
        let mut alice = chat_with([0x13; 32]);
        let (_, bob_link, _) = bound_link([0x24; 32], 10);
        let (_, carol_link, _) = bound_link([0x25; 32], 11);
        alice.submit(&bob_link, false);
        assert_eq!(alice.submit(&carol_link, false).line, LINE_OTHER);
        alice.submit("verify", false);
        assert_eq!(alice.submit("only bob", false).role, ChatRole::Mine);
        assert_eq!(alice.outbound_len(), 1);
    }

    #[test]
    fn unbound_and_bogus_links_are_refused() {
        let mut alice = chat_with([0x14; 32]);
        let (bob, _, _) = bound_link([0x26; 32], 12);
        let (onion, _) = onion_and_key(13);
        let unbound = format_signed_contact_link(&bob, &onion).unwrap();
        assert!(!parse_signed_contact_link(&unbound).unwrap().onion_bound);
        assert_eq!(alice.submit(&unbound, false).line, LINE_LINK_REFUSED);
        assert_eq!(alice.submit("not a link", false).line, LINE_NO_SESSION);
        assert_eq!(
            alice.submit("hashchat://invite/v1/nope", false).line,
            LINE_NOT_A_CONTACT
        );
        assert_eq!(
            alice.submit(&unbound.to_ascii_uppercase(), false).line,
            LINE_LINK_REFUSED
        );
        assert_eq!(alice.outbound_len(), 0);
    }

    #[test]
    fn own_link_is_refused() {
        let mut alice = chat_with([0x31; 32]);
        let id = LongTermIdentity::from_seed([0x31; 32]);
        let (onion, key) = onion_and_key(14);
        let link = format_bound_contact_link(&id, &onion, key.as_bytes()).unwrap();
        assert_eq!(alice.submit(&link, false).line, LINE_LINK_REFUSED);
        assert!(alice.security_line().contains("No contact session"));
        assert_eq!(alice.outbound_len(), 0);
    }

    #[test]
    fn oversize_text_does_not_advance_the_session() {
        let mut alice = chat_with([0x15; 32]);
        let (_, link, _) = bound_link([0x27; 32], 15);
        alice.submit(&link, false);
        alice.submit("verify", false);
        let big = "a".repeat(MAX_PLAINTEXT_SEND_BYTES + 1);
        assert_eq!(alice.submit(&big, false).line, LINE_TOO_LONG);
        assert_eq!(alice.outbound_len(), 0);
        assert_eq!(alice.submit("fits", false).role, ChatRole::Mine);
        assert_eq!(alice.outbound_len(), 1);
    }

    #[test]
    fn a_full_queue_refuses_without_losing_the_held_frames() {
        let mut alice = chat_with([0x16; 32]);
        let (bob, link, _) = bound_link([0x28; 32], 16);
        alice.submit(&link, false);
        alice.submit("verify", false);
        for i in 0..MAX_OUTBOUND {
            let turn = alice.submit(&format!("m{i}"), false);
            assert_eq!(turn.role, ChatRole::Mine, "{i}");
        }
        assert_eq!(alice.submit("overflow", false).line, LINE_QUEUE_FULL);
        assert_eq!(alice.outbound_len(), MAX_OUTBOUND);

        let alice_link = alice.own_contact_link().unwrap();
        let (mut bob_ratchet, _) = bootstrap_ratchet_from_signed_link(&bob, &alice_link).unwrap();
        for i in 0..MAX_OUTBOUND {
            let frame = alice.take_outbound().unwrap();
            let plain = open_on(&mut bob_ratchet, &frame);
            assert_eq!(plain, format!("m{i}").into_bytes());
        }
        assert_eq!(alice.outbound_len(), 0);
    }

    #[test]
    fn wipe_drops_the_session_and_the_identity() {
        let mut alice = chat_with([0x17; 32]);
        let before = alice.x25519_public().unwrap();
        let (bob, link, _) = bound_link([0x29; 32], 18);
        alice.submit(&link, false);
        alice.submit("verify", false);
        alice.submit("before wipe", false);
        let frame = alice.take_outbound().unwrap();

        let alice_id = LongTermIdentity::from_seed([0x17; 32]);
        let (alice_onion, alice_key) = onion_and_key(19);
        let alice_link =
            format_bound_contact_link(&alice_id, &alice_onion, alice_key.as_bytes()).unwrap();
        let (mut bob_ratchet, _) = bootstrap_ratchet_from_signed_link(&bob, &alice_link).unwrap();
        assert_eq!(open_on(&mut bob_ratchet, &frame), b"before wipe");

        alice.wipe();
        let after = alice.x25519_public().expect("fresh identity");
        assert_ne!(before, after);
        assert_eq!(alice.outbound_len(), 0);
        assert_eq!(alice.submit("hi", false).line, LINE_NO_SESSION);

        alice.submit(&link, false);
        alice.submit("verify", false);
        alice.submit("after wipe", false);
        let later = alice.take_outbound().unwrap();
        assert!(open_on_result(&mut bob_ratchet, &later).is_err());
    }

    fn open_on_result(ratchet: &mut DoubleRatchet, frame: &[u8]) -> Result<Vec<u8>, &'static str> {
        let parsed = unframe_v3(frame)?;
        let aad = build_wire_aad_v3(
            &parsed.hint,
            parsed.step,
            parsed.epoch_start,
            &parsed.sender_dh,
        );
        let (padded, _) = ratchet.try_recv_decrypt_epoch(
            &X25519Public::from(parsed.sender_dh),
            parsed.step,
            parsed.epoch_start,
            &parsed.ciphertext,
            &aad,
        )?;
        unpad(&padded)
    }

    #[test]
    fn security_line_follows_the_session() {
        let mut alice = chat_with([0x18; 32]);
        assert!(alice.security_line().contains("No contact session"));
        let (_, link, _) = bound_link([0x2A; 32], 20);
        let added = alice.submit(&link, false);
        let code = added.notice.clone();
        assert!(alice.security_line().contains("Not verified"));
        assert!(alice.security_line().contains("Security code"));
        // The toast carried the code; the security line repeats it.
        let sas = code.split(':').nth(1).unwrap_or("").trim();
        let sas = sas.split('.').next().unwrap_or("").trim();
        assert!(!sas.is_empty());
        assert!(alice.security_line().contains(sas));
        alice.submit("verify", false);
        alice.submit("one", false);
        let line = alice.security_line();
        assert!(line.contains("Verified"));
        assert!(line.contains('1'));
        assert!(line.contains("held here until Tor SOCKS accepts them"));
    }

    #[test]
    fn a_refusing_posture_does_not_bind_or_seal() {
        let mut alice = chat_with([0x1A; 32]);
        let (_, link, _) = bound_link([0x2C; 32], 22);
        assert_eq!(alice.submit(&link, true).line, LINE_POSTURE);
        assert!(alice.security_line().contains("No contact session"));
        alice.submit(&link, false);
        alice.submit("verify", false);
        assert_eq!(alice.submit("secret", true).line, LINE_POSTURE);
        assert_eq!(alice.outbound_len(), 0);
        assert_eq!(alice.submit("secret", false).role, ChatRole::Mine);
        assert_eq!(alice.outbound_len(), 1);
    }

    #[test]
    fn the_word_verify_is_a_message_after_confirmation() {
        let mut alice = chat_with([0x19; 32]);
        let (_, link, _) = bound_link([0x2B; 32], 21);
        alice.submit(&link, false);
        alice.submit("VERIFY", false);
        let sent = alice.submit("verify", false);
        assert_eq!(sent.role, ChatRole::Mine);
        assert_eq!(sent.line, "(held on this device) verify");
    }

    fn resign(blob: &mut [u8]) {
        let mut seed = [0u8; 32];
        let seed_at = BLOB_MAGIC.len() + 1;
        seed.copy_from_slice(&blob[seed_at..seed_at + 32]);
        let covered = blob.len() - MAC_LEN;
        let tag = chat_mac(&seed, &blob[..covered]);
        seed.zeroize();
        blob[covered..].copy_from_slice(&tag);
    }

    fn blob_with(flags: u8, seed: &[u8; 32], after_seed: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(BLOB_MAGIC);
        body.push(flags);
        body.extend_from_slice(seed);
        let (_, key) = crate::onion_binding::generate_onion_identity().unwrap();
        body.extend_from_slice(&(u16::try_from(key.len()).unwrap()).to_be_bytes());
        body.extend_from_slice(key.as_bytes());
        body.extend_from_slice(after_seed);
        let tag = chat_mac(seed, &body);
        body.extend_from_slice(&tag);
        body
    }

    #[test]
    fn identity_roundtrip_keeps_the_static_key() {
        let alice = chat_with([0x53; 32]);
        let blob = alice.export().unwrap();
        assert!(!blob.is_empty());
        let mut fresh = AndroidChat::empty();
        fresh.load(&blob).unwrap();
        assert_eq!(fresh.x25519_public(), alice.x25519_public());
        assert!(fresh.startup_hint().is_none());
        assert_eq!(fresh.submit("hi", false).line, LINE_NO_SESSION);
        assert_eq!(fresh.export().unwrap().as_slice(), blob.as_slice());
    }

    #[test]
    fn sealed_frame_survives_export_and_the_chain_does_not_rewind() {
        let mut alice = chat_with([0x51; 32]);
        let (bob, bob_link, onion) = bound_link([0x52; 32], 31);
        alice.submit(&bob_link, false);
        assert!(alice.startup_hint().unwrap().contains("Confirm"));
        assert!(!alice.startup_hint().unwrap().contains(&onion));
        alice.submit("verify", false);
        assert!(alice.startup_hint().unwrap().contains("Held frames"));
        alice.submit("hello", false);
        let blob = alice.export().unwrap();
        assert!(!blob.windows(b"hello".len()).any(|w| w == b"hello"));
        assert!(blob
            .windows(bob_link.len())
            .any(|w| w == bob_link.as_bytes()));
        let public = alice.x25519_public();
        let own_link = alice.own_contact_link().unwrap();
        let held = alice.take_outbound().unwrap();

        let mut restored = AndroidChat::empty();
        restored.load(&blob).unwrap();
        assert_eq!(restored.x25519_public(), public);
        assert_eq!(
            restored.own_contact_link().as_deref(),
            Some(own_link.as_str())
        );
        assert_eq!(restored.outbound_len(), 1);
        assert_eq!(restored.export().unwrap().as_slice(), blob.as_slice());
        assert!(restored.security_line().contains("Verified"));
        assert!(!restored.security_line().contains(&onion));
        assert!(!restored.security_line().contains("hashchat://"));
        let frame = restored.take_outbound().unwrap();
        assert_eq!(frame, held);

        let (mut bob_ratchet, _) = bootstrap_ratchet_from_signed_link(&bob, &own_link).unwrap();
        assert_eq!(open_on(&mut bob_ratchet, &frame), b"hello");

        assert_eq!(restored.submit("next", false).role, ChatRole::Mine);
        let second = restored.take_outbound().unwrap();
        assert_eq!(open_on(&mut bob_ratchet, &second), b"next");
        assert_ne!(second, frame);
    }

    #[test]
    fn a_restored_unverified_contact_still_needs_confirm() {
        let mut alice = chat_with([0x55; 32]);
        let (_, link, _) = bound_link([0x56; 32], 33);
        alice.submit(&link, false);
        let blob = alice.export().unwrap();
        let mut fresh = AndroidChat::empty();
        fresh.load(&blob).unwrap();
        assert_eq!(fresh.submit("hello", false).line, LINE_NEED_CONFIRM);
        assert_eq!(fresh.outbound_len(), 0);
        assert_eq!(fresh.submit("verify", false).line, LINE_CONFIRMED);
        assert_eq!(fresh.submit("hello", false).role, ChatRole::Mine);
    }

    #[test]
    fn a_bad_blob_does_not_replace_the_session() {
        let mut alice = chat_with([0x54; 32]);
        let (_, link, _) = bound_link([0x57; 32], 34);
        alice.submit(&link, false);
        alice.submit("verify", false);
        alice.submit("keep", false);
        let before = alice.x25519_public();
        let blob = alice.export().unwrap();
        let mut flipped = blob.to_vec();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert_eq!(
            alice.load(&flipped).unwrap_err(),
            ChatPersistError::Malformed
        );
        assert_eq!(alice.x25519_public(), before);
        assert_eq!(alice.outbound_len(), 1);
        assert_eq!(
            alice.load(b"nope").unwrap_err(),
            ChatPersistError::Malformed
        );
        assert_eq!(alice.outbound_len(), 1);

        let mut link_flip = blob.to_vec();
        let key_len = u16::from_be_bytes([
            link_flip[BLOB_MAGIC.len() + 1 + 32],
            link_flip[BLOB_MAGIC.len() + 1 + 32 + 1],
        ]) as usize;
        let link_at = BLOB_MAGIC.len() + 1 + 32 + 2 + key_len + 2;
        link_flip[link_at] ^= 0x01;
        resign(&mut link_flip);
        let mut fresh = AndroidChat::empty();
        assert_eq!(
            fresh.load(&link_flip).unwrap_err(),
            ChatPersistError::Malformed
        );
        assert!(fresh.x25519_public().is_none());

        link_flip = blob.to_vec();
        link_flip[BLOB_MAGIC.len()] = 0;
        resign(&mut link_flip);
        assert_eq!(
            fresh.load(&link_flip).unwrap_err(),
            ChatPersistError::Malformed
        );

        let huge = vec![0u8; MAX_CHAT_BLOB + 1];
        assert_eq!(fresh.load(&huge).unwrap_err(), ChatPersistError::TooLarge);
        assert!(fresh.x25519_public().is_none());
        let _ = blob;
    }

    #[test]
    fn zero_seed_and_own_link_are_refused() {
        let mut keeper = chat_with([0x45; 32]);
        let before = keeper.x25519_public();
        let mut raw = vec![0u8; MIN_CHAT_BLOB];
        raw[..BLOB_MAGIC.len()].copy_from_slice(BLOB_MAGIC);
        assert_eq!(keeper.load(&raw).unwrap_err(), ChatPersistError::Refused);
        assert_eq!(keeper.x25519_public(), before);

        let seed = [0x44u8; 32];
        let id = LongTermIdentity::from_seed(seed);
        let (onion, key) = onion_and_key(30);
        let link = format_bound_contact_link(&id, &onion, key.as_bytes()).unwrap();
        let mut after = Vec::new();
        after.extend_from_slice(&(u16::try_from(link.len()).unwrap()).to_be_bytes());
        after.extend_from_slice(link.as_bytes());
        let own = blob_with(1, &seed, &after);
        assert_eq!(keeper.load(&own).unwrap_err(), ChatPersistError::Refused);
        assert_eq!(keeper.x25519_public(), before);
        assert_eq!(keeper.outbound_len(), 0);
    }

    #[test]
    fn ephemeral_export_is_empty_and_load_refuses() {
        let mut alice = chat_with([0x58; 32]);
        let (_, link, _) = bound_link([0x59; 32], 35);
        alice.submit(&link, false);
        alice.submit("verify", false);
        alice.submit("hidden", false);
        let saved = alice.export().unwrap();
        assert!(!saved.is_empty());
        alice.set_ephemeral(true);
        assert!(alice.is_ephemeral());
        assert!(alice.export().unwrap().is_empty());
        assert_eq!(alice.load(&saved).unwrap_err(), ChatPersistError::Refused);
        assert_eq!(alice.outbound_len(), 1);
        alice.wipe();
        assert!(alice.is_ephemeral());
        assert!(alice.export().unwrap().is_empty());
        assert!(alice.x25519_public().is_some());
    }

    #[test]
    fn my_contact_notice_carries_a_bound_link_and_the_line_does_not() {
        let mut alice = chat_with([0x61; 32]);
        let turn = alice.submit("my-contact", false);
        assert_eq!(turn.line, LINE_MY_CONTACT);
        assert!(!turn.line.contains("hashchat://"));
        assert!(!turn.line.contains(".onion"));
        let parsed = parse_signed_contact_link(&turn.notice).unwrap();
        assert!(parsed.onion_bound);
        assert_eq!(parsed.x25519, alice.x25519_public().unwrap());
        let again = alice.submit(":my-contact", false);
        assert_eq!(again.notice, turn.notice);
        let mut empty = AndroidChat::empty();
        assert_eq!(empty.submit("my-contact", false).line, LINE_NO_IDENTITY);
    }

    #[test]
    fn retry_is_not_sealed_as_a_message() {
        let mut alice = chat_with([0x62; 32]);
        let (_, link, _) = bound_link([0x63; 32], 40);
        alice.submit(&link, false);
        alice.submit("verify", false);
        assert_eq!(alice.submit("retry", false).line, LINE_RETRY_NONE);
        assert_eq!(alice.outbound_len(), 0);
        alice.submit("hello", false);
        assert_eq!(alice.submit(":retry", false).line, LINE_RETRY);
        assert_eq!(alice.outbound_len(), 1);
    }

    #[test]
    fn flush_refuses_non_loopback_and_keeps_the_queue_when_socks_is_down() {
        let mut alice = chat_with([0x64; 32]);
        let (_, link, _) = bound_link([0x65; 32], 41);
        alice.submit(&link, false);
        alice.submit("verify", false);
        alice.submit("hold me", false);
        let refused = alice.flush_held_via("8.8.8.8", &[9050]);
        assert_eq!(refused.handed, 0);
        assert_eq!(refused.held, 1);
        assert!(refused.tor_down);
        let down = alice.flush_held_via("127.0.0.1", &[1]);
        assert_eq!(down.handed, 0);
        assert_eq!(down.held, 1);
        assert!(down.tor_down);
        assert_eq!(alice.outbound_len(), 1);
        let turn = ChatTurn {
            role: ChatRole::Mine,
            line: "(held on this device) hold me".into(),
            notice: String::new(),
        };
        let shown = alice.describe_flush(&turn, down, "hold me");
        assert_eq!(shown.line, "(held on this device) hold me");
        assert!(!shown.line.contains(&link));
    }

    #[test]
    fn flush_hands_held_frames_to_loopback_socks_in_order() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let mut alice = chat_with([0x66; 32]);
        let (bob, link, onion) = bound_link([0x67; 32], 42);
        alice.submit(&link, false);
        alice.submit("verify", false);
        alice.submit("one", false);
        alice.submit("two", false);
        let own = alice.own_contact_link().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let expect_onion = format!("{onion}.onion");
        let handle = thread::spawn(move || {
            let mut frames = Vec::new();
            // One greeting probe, then one connection per frame.
            let (mut probe, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            probe.read_exact(&mut greet).unwrap();
            probe.write_all(&[0x05, 0x00]).unwrap();
            drop(probe);
            for _ in 0..2 {
                let (mut client, _) = listener.accept().unwrap();
                let mut greet = [0u8; 3];
                client.read_exact(&mut greet).unwrap();
                assert_eq!(greet, [0x05, 0x01, 0x02]);
                client.write_all(&[0x05, 0x02]).unwrap();
                let mut ver = [0u8; 1];
                client.read_exact(&mut ver).unwrap();
                let mut ulen = [0u8; 1];
                client.read_exact(&mut ulen).unwrap();
                let mut ubuf = vec![0u8; ulen[0] as usize];
                client.read_exact(&mut ubuf).unwrap();
                let mut plen = [0u8; 1];
                client.read_exact(&mut plen).unwrap();
                let mut pbuf = vec![0u8; plen[0] as usize];
                client.read_exact(&mut pbuf).unwrap();
                client.write_all(&[0x01, 0x00]).unwrap();
                let mut hdr = [0u8; 4];
                client.read_exact(&mut hdr).unwrap();
                let mut ln = [0u8; 1];
                client.read_exact(&mut ln).unwrap();
                let mut host = vec![0u8; ln[0] as usize];
                client.read_exact(&mut host).unwrap();
                let mut portb = [0u8; 2];
                client.read_exact(&mut portb).unwrap();
                assert_eq!(host, expect_onion.as_bytes());
                assert_eq!(portb, 80u16.to_be_bytes());
                client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .unwrap();
                let mut lenb = [0u8; 2];
                client.read_exact(&mut lenb).unwrap();
                let n = u16::from_be_bytes(lenb) as usize;
                let mut body = vec![0u8; n];
                client.read_exact(&mut body).unwrap();
                frames.push(body);
            }
            frames
        });

        let report = alice.flush_held_via("127.0.0.1", &[port]);
        assert_eq!(report.handed, 2);
        assert_eq!(report.held, 0);
        assert!(!report.tor_down);
        assert_eq!(alice.outbound_len(), 0);
        let frames = handle.join().unwrap();
        let (mut bob_ratchet, _) = bootstrap_ratchet_from_signed_link(&bob, &own).unwrap();
        assert_eq!(open_on(&mut bob_ratchet, &frames[0]), b"one");
        assert_eq!(open_on(&mut bob_ratchet, &frames[1]), b"two");
        let turn = ChatTurn {
            role: ChatRole::Mine,
            line: "(held on this device) two".into(),
            notice: String::new(),
        };
        let shown = alice.describe_flush(&turn, report, "two");
        assert_eq!(shown.line, "(handed to Tor) two");
        assert!(shown.notice.contains("not a delivery receipt"));
        assert!(!shown.notice.contains(&onion));
    }

    #[test]
    fn a_v1_blob_loads_and_gains_an_onion_key() {
        let seed = [0x68u8; 32];
        let mut body = Vec::new();
        body.extend_from_slice(BLOB_MAGIC_V1);
        body.push(0);
        body.extend_from_slice(&seed);
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        let tag = chat_mac(&seed, &body);
        body.extend_from_slice(&tag);
        let mut chat = AndroidChat::empty();
        chat.load(&body).unwrap();
        assert_eq!(
            chat.x25519_public(),
            Some(LongTermIdentity::from_seed(seed).x25519_public_bytes())
        );
        let link = chat.own_contact_link().unwrap();
        assert!(parse_signed_contact_link(&link).unwrap().onion_bound);
        let exported = chat.export().unwrap();
        assert!(exported.starts_with(BLOB_MAGIC));
        let mut again = AndroidChat::empty();
        again.load(&exported).unwrap();
        assert_eq!(again.own_contact_link().as_deref(), Some(link.as_str()));
    }

    #[test]
    fn listen_fails_closed_when_controlport_is_down() {
        let mut alice = chat_with([0x71; 32]);
        let turn = alice.submit("listen", false);
        assert_eq!(turn.line, LINE_LISTEN_REFUSED);
        assert!(!alice.listening());
        assert!(!turn.line.contains(".onion"));
        alice.set_ephemeral(true);
        assert_eq!(alice.submit("listen", false).line, LINE_LISTEN_EXTREME);
        assert!(!alice.listening());
    }

    #[test]
    fn a_verified_contact_can_open_a_reply_frame() {
        let mut alice = chat_with([0x72; 32]);
        let (bob, link, _) = bound_link([0x73; 32], 44);
        alice.submit(&link, false);
        alice.submit("verify", false);
        let alice_link = alice.own_contact_link().unwrap();
        let (mut bob_ratchet, _) = bootstrap_ratchet_from_signed_link(&bob, &alice_link).unwrap();
        let mut padded = pad(b"reply").unwrap();
        let (mut msg_key, step) = bob_ratchet.ratchet_send();
        let sender_dh = bob_ratchet.public_key().to_bytes();
        let epoch_start = bob_ratchet.epoch_start();
        let aad = build_wire_aad_v3(&[], step, epoch_start, &sender_dh);
        let ct = encrypt_with_key(&msg_key, &padded, &aad).unwrap();
        padded.zeroize();
        msg_key.zeroize();
        let frame = frame_v3_sealed(step, epoch_start, &sender_dh, &ct);
        assert_eq!(alice.open_inbound(&frame).as_deref(), Some("reply"));
        assert!(alice.open_inbound(&frame).is_none());
        assert!(alice.open_inbound(b"not-a-frame").is_none());
    }
}
