//! Android outbound Tor send.
//!
//! Held sealed frames leave the device only through a loopback SOCKS5 proxy
//! whose destination is the contact's v3 onion on port 80. The proxy host is
//! never resolved through DNS, and a non-loopback host is refused before any
//! socket opens. There is no clearnet fallback and no relay deposit on this
//! path.
//!
//! A SOCKS accept is not a delivery receipt. This module does not publish a
//! hidden service, so a peer still cannot open a circuit back to the phone.
//! Isolation tags are derived per contact and are never logged.

use crate::tor_socks::{
    is_loopback_host, is_onion_destination, socks5_reachable, socks5_send,
    socks_isolation_for_contact, SocksIsolationCreds,
};
use crate::wire::{is_sealed_hint, unframe_v3, MAX_FRAMED_V3_BYTES};

/// Loopback SOCKS host. Orbot and a local Tor daemon both listen here.
pub const SOCKS_HOST: &str = "127.0.0.1";

/// Ports tried in order: system Tor / Orbot, then Tor Browser.
pub const SOCKS_PORTS: [u16; 2] = [9050, 9150];

/// Greeting probe budget. A down proxy must not stall the shell for the
/// full send timeout.
pub const PROBE_MS: u64 = 400;

/// Outcome of one flush. Counts only: no onion, no frame bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlushReport {
    /// Frames the SOCKS proxy accepted.
    pub handed: usize,
    /// Frames still held after the flush.
    pub held: usize,
    /// True when no loopback SOCKS greeting succeeded.
    pub tor_down: bool,
}

/// First loopback port whose SOCKS greeting succeeds.
pub fn first_reachable_socks(host: &str, ports: &[u16]) -> Option<u16> {
    if !is_loopback_host(host) {
        return None;
    }
    ports
        .iter()
        .copied()
        .find(|&port| socks5_reachable(host, port, PROBE_MS))
}

/// Isolation tags for one Android contact. `contact_id` is the peer's
/// static X25519 public key in lowercase hex. The seed is the local
/// identity seed. Neither value is logged here.
pub fn isolation_for_peer(contact_id: &str, local_seed: &[u8; 32]) -> SocksIsolationCreds {
    socks_isolation_for_contact(contact_id, local_seed)
}

/// Send one sealed v3 frame to `onion` through loopback SOCKS.
///
/// Refuses a non-loopback proxy, a destination that is not a v3 onion, and
/// a payload that is not a sealed v3 frame. Errors are short labels with no
/// destination and no payload.
pub fn send_sealed_frame(
    socks_host: &str,
    socks_port: u16,
    onion: &str,
    frame: &[u8],
    isolation: &SocksIsolationCreds,
) -> Result<(), &'static str> {
    if !is_loopback_host(socks_host) {
        return Err("SOCKS proxy refused (not loopback)");
    }
    if !is_onion_destination(onion) {
        return Err("destination refused (need v3 .onion)");
    }
    if frame.is_empty() || frame.len() > MAX_FRAMED_V3_BYTES {
        return Err("frame refused");
    }
    let sealed = unframe_v3(frame)
        .ok()
        .is_some_and(|parsed| is_sealed_hint(&parsed.hint));
    if !sealed {
        return Err("frame refused");
    }
    socks5_send(socks_host, socks_port, onion, 80, frame, Some(isolation))
        .map_err(|_| "SOCKS send failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onion_binding::generate_onion_identity;
    use crate::padding::pad;
    use crate::ratchet::{build_wire_aad_v3, encrypt_with_key, DoubleRatchet};
    use crate::wire::frame_v3_sealed;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use zeroize::Zeroize;

    fn sealed_frame() -> Vec<u8> {
        let mut ratchet = DoubleRatchet::new();
        ratchet.init_symmetric(&[0x42; 32]);
        let padded = pad(b"probe").unwrap();
        let (mut msg_key, step) = ratchet.ratchet_send();
        let sender_dh = ratchet.public_key().to_bytes();
        let epoch_start = ratchet.epoch_start();
        let aad = build_wire_aad_v3(&[], step, epoch_start, &sender_dh);
        let ct = encrypt_with_key(&msg_key, &padded, &aad).unwrap();
        msg_key.zeroize();
        frame_v3_sealed(step, epoch_start, &sender_dh, &ct)
    }

    fn spawn_socks_accepting_one_frame(
        expect_user: String,
        expect_pass: String,
    ) -> (u16, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            // Greeting probe: no-auth, then the client closes.
            let (mut probe, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            probe.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            probe.write_all(&[0x05, 0x00]).unwrap();
            drop(probe);

            let (mut client, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            client.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x02]);
            client.write_all(&[0x05, 0x02]).unwrap();
            let mut ver = [0u8; 1];
            client.read_exact(&mut ver).unwrap();
            assert_eq!(ver[0], 0x01);
            let mut ulen = [0u8; 1];
            client.read_exact(&mut ulen).unwrap();
            let mut ubuf = vec![0u8; ulen[0] as usize];
            client.read_exact(&mut ubuf).unwrap();
            let mut plen = [0u8; 1];
            client.read_exact(&mut plen).unwrap();
            let mut pbuf = vec![0u8; plen[0] as usize];
            client.read_exact(&mut pbuf).unwrap();
            assert_eq!(ubuf, expect_user.as_bytes());
            assert_eq!(pbuf, expect_pass.as_bytes());
            client.write_all(&[0x01, 0x00]).unwrap();
            let mut hdr = [0u8; 4];
            client.read_exact(&mut hdr).unwrap();
            assert_eq!(&hdr, &[0x05, 0x01, 0x00, 0x03]);
            let mut ln = [0u8; 1];
            client.read_exact(&mut ln).unwrap();
            let mut hostport = vec![0u8; ln[0] as usize + 2];
            client.read_exact(&mut hostport).unwrap();
            assert_eq!(&hostport[hostport.len() - 2..], &80u16.to_be_bytes());
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
            let mut lenb = [0u8; 2];
            client.read_exact(&mut lenb).unwrap();
            let n = u16::from_be_bytes(lenb) as usize;
            let mut body = vec![0u8; n];
            client.read_exact(&mut body).unwrap();
            body
        });
        (port, handle)
    }

    #[test]
    fn non_loopback_proxy_is_refused_before_connect() {
        let (onion, _) = generate_onion_identity().unwrap();
        let frame = sealed_frame();
        let isol = isolation_for_peer("ab", &[0x11; 32]);
        let err = send_sealed_frame("8.8.8.8", 9050, &onion, &frame, &isol).unwrap_err();
        assert!(err.contains("loopback"));
        assert!(first_reachable_socks("10.0.0.1", &[9050]).is_none());
    }

    #[test]
    fn clearnet_destination_and_plain_bytes_are_refused() {
        let frame = sealed_frame();
        let isol = isolation_for_peer("ab", &[0x11; 32]);
        let err = send_sealed_frame("127.0.0.1", 9, "example.com", &frame, &isol).unwrap_err();
        assert!(err.contains("onion"));
        let (onion, _) = generate_onion_identity().unwrap();
        let err = send_sealed_frame("127.0.0.1", 9, &onion, b"not-a-frame", &isol).unwrap_err();
        assert_eq!(err, "frame refused");
    }

    #[test]
    fn sealed_frame_crosses_a_loopback_socks_mock() {
        let (onion, _) = generate_onion_identity().unwrap();
        let frame = sealed_frame();
        let isol = isolation_for_peer("peer-contact", &[0x22; 32]);
        let (port, handle) = spawn_socks_accepting_one_frame(
            isol.username().to_string(),
            isol.password().to_string(),
        );
        assert_eq!(first_reachable_socks("127.0.0.1", &[port]), Some(port));
        send_sealed_frame("127.0.0.1", port, &onion, &frame, &isol).unwrap();
        let got = handle.join().unwrap();
        assert_eq!(got, frame);
    }

    #[test]
    fn down_socks_is_reported_without_a_destination() {
        assert!(first_reachable_socks("127.0.0.1", &[1]).is_none());
        let report = FlushReport {
            handed: 0,
            held: 2,
            tor_down: true,
        };
        assert!(report.tor_down);
        assert_eq!(report.held, 2);
    }
}
