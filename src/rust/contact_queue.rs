//! Per-contact Tor queue onions.
//!
//! The introduction onion in a contact link is shared by everyone who received
//! that link, so two contacts can compare it and see they are talking to the
//! same person. After a contact is verified, each side generates a fresh v3
//! onion for that contact alone and sends the address inside the ratchet.
//! Later messages go to the peer's queue onion, not to the introduction onion.
//!
//! What this does not do:
//! - The contact link and the one-time invite still carry the introduction
//!   onion and the long-term identity keys. Anyone who already has that link
//!   can still match those keys.
//! - Until the peer's offer has been accepted, sends still use the
//!   introduction onion. That is the bootstrap path, not a fallback from a
//!   queue that was already agreed.
//! - A queue onion is not a second identity. SAS stays on the long-term keys.
//! - Android does not publish hidden services, so it does not use this book.
//! - There is no cover traffic here. A queue hides the shared address, not
//!   the fact that a frame was sent.
//!
//! The inbox private key is an `ED25519-V3:` expanded secret, the same blob
//! `ADD_ONION` takes. It lives in the encrypted session (blob v16) and is
//! omitted from backups, the same way relay tokens are. Extreme saves an
//! empty book.

use crate::onion_binding::{
    decode_onion_secret, encode_onion_secret, onion_public_key, v3_hostname,
};
use ed25519_dalek::hazmat::{raw_sign, ExpandedSecretKey};
use ed25519_dalek::{Signature, VerifyingKey};
use rand::RngCore;
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

/// Most queue onions one profile will publish. Each one is its own hidden
/// service. Contacts past this stay on the introduction onion.
pub const MAX_CONTACT_QUEUES: usize = 16;

const BOOK_VERSION: u8 = 1;
const HOST_LEN: usize = 56;
const OFFER_MAGIC: &[u8] = b"HCQ1";
/// `HCQ1` || hostname(56) || signature(64).
pub const OFFER_LEN: usize = 4 + HOST_LEN + 64;
const OFFER_LABEL: &[u8] = b"HashChat-contact-queue-v1";
const MAX_ID_LEN: usize = 64;
const MAX_KEY_LEN: usize = 128;
const MAX_BOOK_BYTES: usize = 8 * 1024;

const FLAG_ANNOUNCED: u8 = 1;
const FLAG_INBOX: u8 = 2;
const FLAG_PEER: u8 = 4;
const FLAG_KNOWN: u8 = FLAG_ANNOUNCED | FLAG_INBOX | FLAG_PEER;

/// What to do with a decrypted plaintext that might be a queue offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferDecision {
    /// Not a queue offer. Show it as a normal message.
    NotAnOffer,
    /// The peer's queue onion was stored. Do not show the payload.
    Stored,
    /// The peer sent the queue onion we already have.
    Unchanged,
    /// The signature was valid and the address was rejected. Do not show it.
    Refused,
}

/// Counts for `:queues` and `:evidence`. No addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueStats {
    pub inboxes: usize,
    pub peers: usize,
    pub announced: usize,
}

/// Inbox material for `ADD_ONION`. The key bytes are the secret.
///
/// `onion` is owned (`name.onion`). The entry stores only the 56-character
/// host, so there is no borrowed full address to return.
pub struct InboxMaterial<'a> {
    pub onion: String,
    pub key_spec: &'a [u8],
    pub announced: bool,
}

struct InboxSecret(Vec<u8>);

impl Drop for InboxSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

struct Entry {
    contact_id: String,
    /// Canonical 56-character host, present when we have generated an inbox.
    inbox_host: Option<String>,
    inbox_key: Option<InboxSecret>,
    /// Canonical host of the onion the peer asked us to send to.
    peer_host: Option<String>,
    announced: bool,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.contact_id.zeroize();
        if let Some(h) = self.inbox_host.as_mut() {
            h.zeroize();
        }
        if let Some(h) = self.peer_host.as_mut() {
            h.zeroize();
        }
    }
}

/// Per-contact queue state. Empty is a valid book.
#[derive(Default)]
pub struct QueueBook {
    entries: Vec<Entry>,
}

impl std::fmt::Debug for QueueBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "QueueBook(entries={})", self.entries.len())
    }
}

impl QueueBook {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        if bytes.len() > MAX_BOOK_BYTES {
            return Err("contact queue record too large");
        }
        if bytes[0] != BOOK_VERSION {
            return Err("bad contact queue version");
        }
        if bytes.len() < 3 {
            return Err("truncated contact queue record");
        }
        let n = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
        if n > MAX_CONTACT_QUEUES {
            return Err("contact queue record too large");
        }
        let mut pos = 3;
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let entry = read_entry(bytes, &mut pos)?;
            if entries
                .iter()
                .any(|e: &Entry| e.contact_id == entry.contact_id)
            {
                return Err("duplicate contact queue");
            }
            if let Some(host) = &entry.inbox_host {
                if entries
                    .iter()
                    .any(|e: &Entry| e.inbox_host.as_ref() == Some(host))
                {
                    return Err("duplicate contact queue onion");
                }
            }
            if let Some(host) = &entry.peer_host {
                if entries.iter().any(|e: &Entry| {
                    e.peer_host.as_ref() == Some(host) || e.inbox_host.as_ref() == Some(host)
                }) || entry.inbox_host.as_ref() == Some(host)
                {
                    return Err("duplicate contact queue onion");
                }
            }
            entries.push(entry);
        }
        if pos != bytes.len() {
            return Err("trailing junk in contact queue record");
        }
        Ok(Self { entries })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        out.push(BOOK_VERSION);
        out.extend_from_slice(&(self.entries.len() as u16).to_be_bytes());
        for e in &self.entries {
            write_entry(&mut out, e);
        }
        debug_assert!(out.len() <= MAX_BOOK_BYTES);
        out
    }

    pub fn stats(&self) -> QueueStats {
        QueueStats {
            inboxes: self
                .entries
                .iter()
                .filter(|e| e.inbox_host.is_some())
                .count(),
            peers: self
                .entries
                .iter()
                .filter(|e| e.peer_host.is_some())
                .count(),
            announced: self.entries.iter().filter(|e| e.announced).count(),
        }
    }

    /// Generate this contact's inbox if they do not have one yet.
    ///
    /// `external` is every onion this profile already uses for something else
    /// (the introduction onion, and each contact's link onion). A new inbox
    /// that collides with one of those, or with another queue, is discarded
    /// and generated again. `Ok(true)` means a new key was stored.
    pub fn ensure_inbox(
        &mut self,
        contact_id: &str,
        external: &[String],
    ) -> Result<bool, &'static str> {
        let contact_id = check_id(contact_id)?;
        if let Some(e) = self.entries.iter().find(|e| e.contact_id == contact_id) {
            if e.inbox_host.is_some() {
                return Ok(false);
            }
        } else if self.entries.len() >= MAX_CONTACT_QUEUES {
            return Err("contact queue cap");
        }
        let (host, key) = generate_fresh(external, self)?;
        if let Some(e) = self.entries.iter_mut().find(|e| e.contact_id == contact_id) {
            e.inbox_host = Some(host);
            e.inbox_key = Some(key);
            e.announced = false;
        } else {
            self.entries.push(Entry {
                contact_id: contact_id.to_string(),
                inbox_host: Some(host),
                inbox_key: Some(key),
                peer_host: None,
                announced: false,
            });
        }
        Ok(true)
    }

    pub fn inbox(&self, contact_id: &str) -> Option<InboxMaterial<'_>> {
        let e = self.entries.iter().find(|e| e.contact_id == contact_id)?;
        let host = e.inbox_host.as_deref()?;
        let key = e.inbox_key.as_ref()?;
        Some(InboxMaterial {
            onion: format!("{host}.onion"),
            key_spec: &key.0,
            announced: e.announced,
        })
    }

    /// `name.onion` for this contact's inbox, if one has been generated.
    pub fn inbox_onion(&self, contact_id: &str) -> Option<String> {
        let host = self
            .entries
            .iter()
            .find(|e| e.contact_id == contact_id)?
            .inbox_host
            .as_deref()?;
        Some(format!("{host}.onion"))
    }

    pub fn mark_announced(&mut self, contact_id: &str) -> bool {
        let Some(e) = self.entries.iter_mut().find(|e| e.contact_id == contact_id) else {
            return false;
        };
        if e.inbox_host.is_none() {
            return false;
        }
        e.announced = true;
        true
    }

    /// Forget that offers were sent, so the next listen queues them again.
    pub fn clear_announced(&mut self) {
        for e in &mut self.entries {
            e.announced = false;
        }
    }

    pub fn is_announced(&self, contact_id: &str) -> bool {
        self.entries
            .iter()
            .any(|e| e.contact_id == contact_id && e.announced)
    }

    /// Plaintext to seal to this contact. `None` when we have no inbox yet.
    pub fn offer_payload(
        &self,
        contact_id: &str,
        our_ed25519: &[u8; 32],
        peer_ed25519: &[u8; 32],
    ) -> Option<Vec<u8>> {
        let e = self.entries.iter().find(|e| e.contact_id == contact_id)?;
        let host = e.inbox_host.as_deref()?;
        let key = e.inbox_key.as_ref()?;
        let pk = onion_public_key(host)?;
        let mut expanded = decode_onion_secret(std::str::from_utf8(&key.0).ok()?)?;
        let esk = ExpandedSecretKey::from_bytes(&expanded);
        let vk = VerifyingKey::from(&esk);
        if vk.to_bytes() != pk {
            expanded.zeroize();
            return None;
        }
        let msg = offer_message(our_ed25519, peer_ed25519, &pk);
        let sig = raw_sign::<Sha512>(&esk, &msg, &vk);
        expanded.zeroize();
        let mut out = Vec::with_capacity(OFFER_LEN);
        out.extend_from_slice(OFFER_MAGIC);
        out.extend_from_slice(host.as_bytes());
        out.extend_from_slice(&sig.to_bytes());
        Some(out)
    }

    /// Accept a decrypted payload from `contact_id`.
    ///
    /// `external` lists onions that already identify this profile or a
    /// contact (introduction addresses). An offer of one of those, or of
    /// another contact's queue, is [`OfferDecision::Refused`].
    pub fn accept_offer(
        &mut self,
        contact_id: &str,
        payload: &[u8],
        our_ed25519: &[u8; 32],
        peer_ed25519: &[u8; 32],
        external: &[String],
    ) -> OfferDecision {
        let Some(contact_id) = check_id(contact_id).ok() else {
            return OfferDecision::NotAnOffer;
        };
        let Some(host) = verified_offer_host(payload, our_ed25519, peer_ed25519) else {
            return OfferDecision::NotAnOffer;
        };
        if self
            .entries
            .iter()
            .any(|e| e.contact_id == contact_id && e.peer_host.as_deref() == Some(host))
        {
            return OfferDecision::Unchanged;
        }
        if self.address_taken(host, contact_id, external) {
            return OfferDecision::Refused;
        }
        if let Some(e) = self.entries.iter_mut().find(|e| e.contact_id == contact_id) {
            e.peer_host = Some(host.to_string());
            return OfferDecision::Stored;
        }
        if self.entries.len() >= MAX_CONTACT_QUEUES {
            return OfferDecision::Refused;
        }
        self.entries.push(Entry {
            contact_id: contact_id.to_string(),
            inbox_host: None,
            inbox_key: None,
            peer_host: Some(host.to_string()),
            announced: false,
        });
        OfferDecision::Stored
    }

    /// `name.onion` the peer gave us, if we accepted one.
    pub fn peer_onion(&self, contact_id: &str) -> Option<String> {
        let host = self
            .entries
            .iter()
            .find(|e| e.contact_id == contact_id)?
            .peer_host
            .as_deref()?;
        Some(format!("{host}.onion"))
    }

    /// Contact whose queue onion is `onion`, if we accepted it.
    pub fn contact_for_peer(&self, onion: &str) -> Option<&str> {
        let host = canonical_host(onion)?;
        self.entries
            .iter()
            .find(|e| e.peer_host.as_deref() == Some(host))
            .map(|e| e.contact_id.as_str())
    }

    /// Drop the peer's queue onion and the "offer sent" flag.
    ///
    /// Used when the contact's signed identity changes: the old offer was
    /// bound to the old key, and the old queue address must not be kept.
    pub fn forget_peer(&mut self, contact_id: &str) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.contact_id == contact_id) {
            if let Some(h) = e.peer_host.as_mut() {
                h.zeroize();
            }
            e.peer_host = None;
            e.announced = false;
        }
    }

    /// Drop this contact's queue. Returns the peer onion, if one was stored,
    /// so the caller can drop frames addressed there.
    pub fn remove(&mut self, contact_id: &str) -> Option<String> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.contact_id == contact_id)?;
        let entry = self.entries.swap_remove(pos);
        let peer = entry.peer_host.as_ref().map(|h| format!("{h}.onion"));
        drop(entry);
        peer.filter(|s| !s.is_empty())
    }

    fn address_taken(&self, host: &str, except_contact: &str, external: &[String]) -> bool {
        if external.iter().any(|o| canonical_host(o) == Some(host)) {
            return true;
        }
        self.entries.iter().any(|e| {
            e.inbox_host.as_deref() == Some(host)
                || (e.contact_id != except_contact && e.peer_host.as_deref() == Some(host))
        })
    }
}

/// Verified offer hostname (56 chars, no suffix). `None` if this is not an
/// offer from `peer_ed25519` to `our_ed25519`.
fn verified_offer_host<'a>(
    payload: &'a [u8],
    our_ed25519: &[u8; 32],
    peer_ed25519: &[u8; 32],
) -> Option<&'a str> {
    if payload.len() != OFFER_LEN || !payload.starts_with(OFFER_MAGIC) {
        return None;
    }
    let host_bytes = &payload[4..4 + HOST_LEN];
    let host = std::str::from_utf8(host_bytes).ok()?;
    if canonical_host(host)? != host {
        return None;
    }
    let pk = onion_public_key(host)?;
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&payload[4 + HOST_LEN..]);
    let vk = VerifyingKey::from_bytes(&pk).ok()?;
    let msg = offer_message(peer_ed25519, our_ed25519, &pk);
    let signature = Signature::from_bytes(&sig);
    sig.zeroize();
    vk.verify_strict(&msg, &signature).ok()?;
    Some(host)
}

fn offer_message(sender_ed: &[u8; 32], recipient_ed: &[u8; 32], onion_pk: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(OFFER_LABEL.len() + 96);
    m.extend_from_slice(OFFER_LABEL);
    m.extend_from_slice(sender_ed);
    m.extend_from_slice(recipient_ed);
    m.extend_from_slice(onion_pk);
    m
}

fn canonical_host(onion: &str) -> Option<&str> {
    // `onion_public_key` accepts a bare host or `host.onion`. The canonical
    // host is the 56-character form. Comparing through the public key rejects
    // a mixed-case or dotted spelling of the same address only after we
    // re-encode; here the caller passes a host we stored, or we check equality
    // with the re-encoded form in `verified_offer_host`.
    let trimmed = onion.trim();
    let host = trimmed.strip_suffix(".onion").unwrap_or(trimmed);
    if host.len() != HOST_LEN {
        return None;
    }
    onion_public_key(host)?;
    Some(host)
}

fn check_id(id: &str) -> Result<&str, &'static str> {
    let id = id.trim();
    if id.is_empty() || id.len() > MAX_ID_LEN {
        return Err("bad contact id");
    }
    if id.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("bad contact id");
    }
    Ok(id)
}

fn generate_fresh(
    external: &[String],
    book: &QueueBook,
) -> Result<(String, InboxSecret), &'static str> {
    for _ in 0..2 {
        let (host, key) = generate_inbox()?;
        let taken = book.address_taken(&host, "", external);
        if !taken {
            return Ok((host, key));
        }
    }
    Err("contact queue key collision")
}

fn generate_inbox() -> Result<(String, InboxSecret), &'static str> {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let mut expanded = expand_clamped(&seed);
    seed.zeroize();
    let esk = ExpandedSecretKey::from_bytes(&expanded);
    let pk = VerifyingKey::from(&esk).to_bytes();
    let host = v3_hostname(&pk);
    // The clamped bytes are what we hand to Tor. Clamping again is a no-op,
    // so a daemon that clamps on import derives this same public key.
    if expanded[0] & 7 != 0 || expanded[31] & 0b1100_0000 != 0b0100_0000 {
        expanded.zeroize();
        return Err("contact queue key generation failed");
    }
    let spec = encode_onion_secret(&expanded);
    expanded.zeroize();
    if onion_public_key(&host) != Some(pk) {
        return Err("contact queue key generation failed");
    }
    Ok((host, InboxSecret(spec.into_bytes())))
}

/// SHA-512 of the seed, with the ed25519 scalar clamp applied to the first
/// 32 bytes. This is the expanded secret Tor stores for `ED25519-V3`.
fn expand_clamped(seed: &[u8; 32]) -> [u8; 64] {
    let dig = Sha512::digest(seed);
    let mut out = [0u8; 64];
    out.copy_from_slice(&dig[..64]);
    out[0] &= 248;
    out[31] &= 63;
    out[31] |= 64;
    out
}

fn write_entry(out: &mut Vec<u8>, e: &Entry) {
    let id = e.contact_id.as_bytes();
    out.push(id.len() as u8);
    out.extend_from_slice(id);
    let mut flags = 0u8;
    if e.announced {
        flags |= FLAG_ANNOUNCED;
    }
    if e.inbox_host.is_some() {
        flags |= FLAG_INBOX;
    }
    if e.peer_host.is_some() {
        flags |= FLAG_PEER;
    }
    out.push(flags);
    if let Some(host) = &e.inbox_host {
        out.extend_from_slice(host.as_bytes());
        let key = e.inbox_key.as_ref().map(|k| k.0.as_slice()).unwrap_or(&[]);
        out.push(key.len() as u8);
        out.extend_from_slice(key);
    }
    if let Some(host) = &e.peer_host {
        out.extend_from_slice(host.as_bytes());
    }
}

fn read_entry(bytes: &[u8], pos: &mut usize) -> Result<Entry, &'static str> {
    if *pos >= bytes.len() {
        return Err("truncated contact queue record");
    }
    let id_len = bytes[*pos] as usize;
    *pos += 1;
    if id_len == 0 || id_len > MAX_ID_LEN || *pos + id_len + 1 > bytes.len() {
        return Err("truncated contact queue record");
    }
    let id = std::str::from_utf8(&bytes[*pos..*pos + id_len]).map_err(|_| "bad contact id")?;
    let id = check_id(id)?.to_string();
    *pos += id_len;
    let flags = bytes[*pos];
    *pos += 1;
    if flags & !FLAG_KNOWN != 0 || flags & (FLAG_INBOX | FLAG_PEER) == 0 {
        return Err("bad contact queue flags");
    }
    if flags & FLAG_ANNOUNCED != 0 && flags & FLAG_INBOX == 0 {
        return Err("bad contact queue flags");
    }
    let (inbox_host, inbox_key) = if flags & FLAG_INBOX != 0 {
        let (host, key) = read_inbox(bytes, pos)?;
        (Some(host), Some(key))
    } else {
        (None, None)
    };
    let peer_host = if flags & FLAG_PEER != 0 {
        Some(read_host(bytes, pos)?)
    } else {
        None
    };
    Ok(Entry {
        contact_id: id,
        inbox_host,
        inbox_key,
        peer_host,
        announced: flags & FLAG_ANNOUNCED != 0,
    })
}

fn read_host(bytes: &[u8], pos: &mut usize) -> Result<String, &'static str> {
    let end = pos
        .checked_add(HOST_LEN)
        .ok_or("truncated contact queue record")?;
    if end > bytes.len() {
        return Err("truncated contact queue record");
    }
    let host = std::str::from_utf8(&bytes[*pos..end]).map_err(|_| "bad queue onion")?;
    *pos = end;
    match canonical_host(host) {
        Some(got) if got == host => Ok(host.to_string()),
        _ => Err("bad queue onion"),
    }
}

fn read_inbox(bytes: &[u8], pos: &mut usize) -> Result<(String, InboxSecret), &'static str> {
    let host = read_host(bytes, pos)?;
    if *pos >= bytes.len() {
        return Err("truncated contact queue record");
    }
    let key_len = bytes[*pos] as usize;
    *pos += 1;
    if key_len == 0 || key_len > MAX_KEY_LEN {
        return Err("bad contact queue key");
    }
    let end = pos
        .checked_add(key_len)
        .ok_or("truncated contact queue record")?;
    if end > bytes.len() {
        return Err("truncated contact queue record");
    }
    let spec = std::str::from_utf8(&bytes[*pos..end]).map_err(|_| "bad contact queue key")?;
    *pos = end;
    let mut expanded = decode_onion_secret(spec).ok_or("bad contact queue key")?;
    let esk = ExpandedSecretKey::from_bytes(&expanded);
    let pk = VerifyingKey::from(&esk).to_bytes();
    expanded.zeroize();
    if v3_hostname(&pk) != host {
        return Err("contact queue key does not match its onion");
    }
    Ok((host, InboxSecret(spec.as_bytes().to_vec())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onion_binding::{sign_binding, verify_binding};
    use crate::padding::{pad, unpad};

    fn eds(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn generated_key_matches_the_onion_and_the_binding_verifier() {
        let mut book = QueueBook::default();
        assert!(book.ensure_inbox("c1", &[]).unwrap());
        assert!(
            !book.ensure_inbox("c1", &[]).unwrap(),
            "second call keeps the key"
        );
        let material = book.inbox("c1").unwrap();
        let announced = material.announced;
        let spec = material.key_spec.to_vec();
        drop(material);
        let ed = eds(7);
        let x = eds(8);
        let (sig, pk) = sign_binding(&spec, &ed, &x).unwrap();
        let onion = book.inbox_onion("c1").unwrap();
        assert_eq!(onion_public_key(&onion), Some(pk));
        assert!(verify_binding(&onion, &ed, &x, &sig));
        assert!(!announced);
        let raw = decode_onion_secret(std::str::from_utf8(&spec).unwrap()).unwrap();
        assert_eq!(raw[0] & 7, 0);
        assert_eq!(raw[31] & 0b1100_0000, 0b0100_0000);
    }

    #[test]
    fn two_contacts_get_different_inboxes() {
        let mut book = QueueBook::default();
        book.ensure_inbox("c1", &[]).unwrap();
        book.ensure_inbox("c2", &[]).unwrap();
        assert_ne!(book.inbox_onion("c1"), book.inbox_onion("c2"));
        let stats = book.stats();
        assert_eq!(stats.inboxes, 2);
        assert_eq!(stats.peers, 0);
        assert_eq!(stats.announced, 0);
    }

    #[test]
    fn offer_roundtrip_and_rejections() {
        let mut alice = QueueBook::default();
        let mut bob = QueueBook::default();
        alice.ensure_inbox("bob", &[]).unwrap();
        let alice_ed = eds(1);
        let bob_ed = eds(2);
        let payload = alice.offer_payload("bob", &alice_ed, &bob_ed).unwrap();
        assert_eq!(payload.len(), OFFER_LEN);
        let padded = pad(&payload).unwrap();
        assert_eq!(unpad(&padded).unwrap(), payload);

        assert_eq!(
            bob.accept_offer("alice", &payload, &bob_ed, &alice_ed, &[]),
            OfferDecision::Stored
        );
        assert_eq!(
            bob.peer_onion("alice").as_deref(),
            alice.inbox_onion("bob").as_deref()
        );
        assert_eq!(
            bob.contact_for_peer(&bob.peer_onion("alice").unwrap()),
            Some("alice")
        );
        assert_eq!(
            bob.accept_offer("alice", &payload, &bob_ed, &alice_ed, &[]),
            OfferDecision::Unchanged
        );

        let mut wrong = payload.clone();
        let last = wrong.len() - 1;
        wrong[last] ^= 0x01;
        assert_eq!(
            bob.accept_offer("alice", &wrong, &bob_ed, &alice_ed, &[]),
            OfferDecision::NotAnOffer
        );
        assert_eq!(
            bob.accept_offer("alice", &payload, &eds(9), &alice_ed, &[]),
            OfferDecision::NotAnOffer,
            "offer is bound to the recipient identity"
        );
        assert_eq!(
            bob.accept_offer("alice", &payload, &bob_ed, &eds(9), &[]),
            OfferDecision::NotAnOffer,
            "offer is bound to the sender identity"
        );
        assert_eq!(
            bob.accept_offer("alice", b"hello", &bob_ed, &alice_ed, &[]),
            OfferDecision::NotAnOffer
        );

        let onion = alice.inbox_onion("bob").unwrap();
        assert_eq!(
            bob.accept_offer(
                "carol",
                &payload,
                &bob_ed,
                &alice_ed,
                std::slice::from_ref(&onion)
            ),
            OfferDecision::Refused,
            "a second contact cannot be given an onion we already use"
        );
        // The first contact still has the address; the refused one was not stored.
        assert!(bob.peer_onion("carol").is_none());
        assert!(bob.peer_onion("alice").is_some());
    }

    #[test]
    fn a_new_offer_replaces_the_peer_onion() {
        let mut alice = QueueBook::default();
        let mut bob = QueueBook::default();
        alice.ensure_inbox("bob", &[]).unwrap();
        let payload = alice.offer_payload("bob", &eds(1), &eds(2)).unwrap();
        assert_eq!(
            bob.accept_offer("alice", &payload, &eds(2), &eds(1), &[]),
            OfferDecision::Stored
        );
        let first = bob.peer_onion("alice").unwrap();

        let mut rotated = QueueBook::default();
        rotated.ensure_inbox("bob", &[]).unwrap();
        let payload2 = rotated.offer_payload("bob", &eds(1), &eds(2)).unwrap();
        assert_ne!(rotated.inbox_onion("bob").unwrap(), first);
        assert_eq!(
            bob.accept_offer("alice", &payload2, &eds(2), &eds(1), &[]),
            OfferDecision::Stored
        );
        assert_eq!(
            bob.peer_onion("alice").as_deref(),
            rotated.inbox_onion("bob").as_deref()
        );
        assert_ne!(bob.peer_onion("alice").as_deref(), Some(first.as_str()));
    }

    #[test]
    fn book_roundtrip_announced_flag_and_remove() {
        let mut alice = QueueBook::default();
        alice.ensure_inbox("bob", &[]).unwrap();
        assert!(alice.mark_announced("bob"));
        let payload = alice.offer_payload("bob", &eds(1), &eds(2)).unwrap();
        let mut bob = QueueBook::default();
        bob.ensure_inbox("alice", &[]).unwrap();
        assert_eq!(
            bob.accept_offer("alice", &payload, &eds(2), &eds(1), &[]),
            OfferDecision::Stored
        );
        let bytes = bob.to_bytes();
        let loaded = QueueBook::from_bytes(&bytes).unwrap();
        assert_eq!(loaded.inbox_onion("alice"), bob.inbox_onion("alice"));
        assert_eq!(loaded.peer_onion("alice"), bob.peer_onion("alice"));
        assert!(!loaded.is_announced("alice"));
        assert!(!loaded.is_announced("missing"));
        assert!(QueueBook::from_bytes(&[]).unwrap().to_bytes().is_empty());
        assert!(QueueBook::from_bytes(&[9, 0, 0]).is_err());
        assert!(QueueBook::from_bytes(&bytes[..bytes.len() - 1]).is_err());

        let spec = bob.inbox("alice").unwrap().key_spec.to_vec();
        assert_eq!(
            bob.remove("alice").as_deref(),
            bob_peer_before_remove(&bytes).as_deref()
        );
        assert!(bob.inbox("alice").is_none());
        assert!(bob.peer_onion("alice").is_none());
        let left = bob.to_bytes();
        assert!(!left.windows(spec.len()).any(|w| w == spec.as_slice()));
    }

    fn bob_peer_before_remove(bytes: &[u8]) -> Option<String> {
        QueueBook::from_bytes(bytes).unwrap().peer_onion("alice")
    }

    #[test]
    fn forget_peer_clears_the_address_and_the_announced_flag() {
        let mut alice = QueueBook::default();
        alice.ensure_inbox("bob", &[]).unwrap();
        alice.mark_announced("bob");
        let payload = alice.offer_payload("bob", &eds(1), &eds(2)).unwrap();
        // Alice accepting her own offer would refuse (the inbox is hers).
        // Bob holds the peer address.
        let mut bob = QueueBook::default();
        bob.ensure_inbox("alice", &[]).unwrap();
        bob.mark_announced("alice");
        assert_eq!(
            bob.accept_offer("alice", &payload, &eds(2), &eds(1), &[]),
            OfferDecision::Stored
        );
        assert!(bob.peer_onion("alice").is_some());
        bob.forget_peer("alice");
        assert!(bob.peer_onion("alice").is_none());
        assert!(!bob.is_announced("alice"));
        assert!(bob.inbox_onion("alice").is_some(), "our inbox key stays");
    }

    #[test]
    fn the_cap_refuses_one_more_inbox() {
        let mut book = QueueBook::default();
        for i in 0..MAX_CONTACT_QUEUES {
            book.ensure_inbox(&format!("c{i}"), &[]).unwrap();
        }
        assert_eq!(
            book.ensure_inbox("overflow", &[]).unwrap_err(),
            "contact queue cap"
        );
        assert_eq!(book.stats().inboxes, MAX_CONTACT_QUEUES);
    }
}
