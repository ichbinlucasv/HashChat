# Security Policy for HashChat

HashChat is an anonymous messenger. Security is the top priority.

**Primary repository**: https://codeberg.org/ichbinlucasv/HashChat  
**Mirror**: https://github.com/ichbinlucasv/HashChat

## Supported Versions

Only the latest `main` branch is supported for security issues.

## Reporting a Vulnerability

**Please do NOT open public issues for security problems.**

Instead, report privately by:
- Opening a private security advisory on Codeberg (primary) or GitHub mirror (if available), or
- Contacting the maintainer directly (preferred for serious issues).

We take reports seriously and will respond within 48 hours.

## Maintainer validation & OPSEC reporting

When validating Tor / two-peer behavior, or reviewing bug and security reports:

- Checklist: [`docs/TWO_PEER_VALIDATION.md`](docs/TWO_PEER_VALIDATION.md)
- What `:evidence` / `:audit-status` prints (safe metadata): [`docs/VALIDATION_EVIDENCE.md`](docs/VALIDATION_EVIDENCE.md)
- What reports should include vs forbid: [`docs/OPSEC_REPORTING.md`](docs/OPSEC_REPORTING.md)
- Fill-in template: `scripts/validation-evidence-template.txt`

In the Rust TUI, `:evidence` (alias `:audit-status`) dumps **posture metadata only** — not a proof of E2EE. Prefer those lines in tickets over free-form dumps.

### Never record / never ask reporters to paste

Do **not** copy into logs, screenshots, tickets, advisories, chat, or git commits (and do **not** instruct reporters to paste):

- Tor control **cookies** / cookie file bytes / secret-bearing cookie paths
- Identity or onion **private keys** (`ED25519-V3:` blobs, etc.)
- Full **onion addresses** or raw `hashchat://` contact links
- Passphrases or passphrase hints
- **SAS** values (short or long)
- Message **bodies**, frame bytes, decrypt dumps, unredacted scrollback
- Contact names/ids that might encode secrets — use **counts** from `:evidence`

Ask for tip SHA, OS/Tor versions, reproduce steps without secrets, and `:evidence` output instead. See `docs/OPSEC_REPORTING.md`.

## Critical Rules for Contributors & Users

1. **Never commit**:
   - Anything inside `tor/hidden_service/`
   - Compiled Rust libraries (`rust-lib/`)
   - Any `.onion` private keys
   - Database files (`*.db`)

2. **Tor Hidden Services**:
   - Real `.onion` private keys must never leave your machine.
   - The `tor/torrc` in this repo is safe to share (it contains no secrets).

3. **Cryptography**:
   - All changes to `src/rust/ratchet.rs` or encryption code must be reviewed.
   - We use `ring` + `x25519-dalek` for primitives.

4. **Build Artifacts**:
   - Never commit `target/`, `dist-newstyle/`, or generated launchers.

5. **Android**:
   - Never commit native libraries built for release without stripping symbols.


## At-rest crypto (desktop)

**Default (secure path):** long-term identity seed, onion material, **contacts**,
**per-contact Double Ratchet state**, and **pending outbound frames** are wrapped with
**Argon2id(passphrase) → AES-256-GCM** into `hashchat_data/state.enc` (blob v4: identity + contacts/ratchets/pending + net prefs + disappear TTL; v1–v3 still load with defaults). Empty passphrase is refused. No raw `machine.key`
is written on this path.

**Insecure-dev only:** set `HASHCHAT_INSECURE_DEV_PERSIST=1` to use a raw
`hashchat_data/machine.key` (mode 0600) wrap — for local CI/dev, never production.
Onion / identity private material must not appear as sibling plaintext files under
`hashchat_data/` (Tor may still keep HS keys under `tor/hidden_service/` when Tor
itself persists them; prefer `DiscardPK` / passphrase-wrapped copies in app state).

**CI posture:** Forgejo `build` on push/PR runs `scripts/ci-security-gate.sh` (offline,
fail-closed) before Rust tests/TUI build — asserts Clearnet/I2P refusals + TUI
`require_messenger_transport`, insecure-dev persist opt-in only, cookie-only Tor
ControlPort AUTHENTICATE (no bare AUTHENTICATE), cargo-audit config presence (I-1),
and release-notes honesty that the `quantum` feature is not production PQ (I-8).
Forgejo then runs `cargo audit --deny warnings` with known ratatui 0.29 transitive
informational advisories ignored in `.cargo/audit.toml`. The offline gate soft-skips
audit when the tool or advisory DB is missing so local/offline runs stay deterministic.
No Tor daemon required for the gate itself.

`curve25519-dalek` 4.1.3 is the version `ed25519-dalek` 2 and `x25519-dalek` 2
pull in. RUSTSEC-2026-0620 is a wrong scalar multiply on that crate's AVX-512
backend. Version 4.1.3 compiles that backend only on nightly, and the x-only
multiply used for X25519 is not in the bug. This repository and CI build on
stable, so the bad backend is not in the binary. The advisory is listed in
`.cargo/audit.toml` until those two crates can depend on `curve25519-dalek`
5.1 or newer. Do not build the crypto crates with nightly.

A duress passphrase (`:duress set`) triggers the same wipe when typed at the unlock prompt, and `:duress set decoy` opens a new empty profile after the wipe instead of failing; see THREATMODEL.md for what that does and does not cover.

The dead-man switch (`:deadman set N`) runs the same wipe at startup if the store has not been unlocked for N days. It only fires when HashChat is started; if the program is never run again, nothing happens.

Ctrl+\ in the TUI wipes local data and quits at once, with no prompt, from any screen. `hashchat-tui --wipe` does the same without starting the UI, for use from a script or another terminal; run it from the directory that holds `hashchat_data`. Neither can reach data the filesystem has already copied elsewhere (SSD wear levelling, snapshots, backups).

`:wipe-after set N` (3 to 100) wipes after N failed unlock attempts. The count is saved before each attempt is checked, so it survives restarts and killing the process mid-attempt. It limits guessing at this program, not offline attacks on a copied `state.enc`.

Nuclear wipe (`wipe_local_sensitive` / TUI `:wipe` → `:wipe-confirm`) deletes
`state.enc` (and thus contacts/ratchets/pending) along with other local data under
`hashchat_data/` and Tor HS material under `tor/hidden_service/`. The TUI confirm
path also zeroizes in-RAM passphrase, `onion_key`, ratchet maps, and pending frame
bodies via `SessionState::wipe_memory_secure`.

Before unlinking, the wipe overwrites each file under `hashchat_data/` and
`tor/hidden_service/` once with random bytes and syncs it. That matters mostly for
the Tor hidden service key, which Tor keeps unencrypted. On SSDs, copy-on-write
filesystems and snapshots the overwrite may not reach the old blocks.

**Honest limits:** wipe is a best-effort local erase. It does not defeat kernel
implants, prior memory exfiltration, swap/core-dump residues, or forensic copies
already taken. See THREATMODEL.md.

**Durable send (H3):** prefer encrypt → durable queue commit → Tor send. A crash
after commit but before Tor ACK may resend on restart. The receiver refuses a
frame for a step it has already consumed, so a resent duplicate is dropped. Lost
or reordered frames are tolerated: keys passed over are stored (at most
`MAX_SKIP` = 200 per frame, 1000 per contact, oldest dropped first) and a late
frame opens with its stored key, which is then erased. Wire format v3 carries
the step where the sender's current DH epoch began (`epoch_start`, covered by
the AEAD associated data), so a receiver that lost a whole epoch skips exactly
the missing tail of the old chain and carries on. The skip limit still applies.
Message plaintext is padded to 512, 1024, 2048, 4096 or 8448 bytes before
sealing, so frame length shows only the size class. Contacts added after this
change use a separate chain for each direction; older ratchet state keeps working
but should be replaced by re-adding the contact. Android chat send
(2026-11-29) seals wire v3 and holds the frame; it does not transmit it. The
older ratchet copy under `android/src/main/rust/src/ratchet.rs` is a separate
slot store and is not the chat path. The Haskell client that used wire v2 was
removed on 2026-10-12.
The queue holds at most 64 frames. When it is full a send is refused before the
ratchet advances, instead of being dropped after the fact; `:retry` frees space.
Call sites that advance without commit risk losing forward-secrecy continuity
across restart.

Message logs may still use separate Argon2id envelopes under profile dirs; the
authoritative restart path for contacts/ratchets/pending is `state.enc`.

**Disappearing messages (Rust TUI):** `:disappear` / `:ttl` sets a local TTL (persisted in `state.enc` blob v4). Expiry erases UI plaintext and attempts `wipe_skipped_key` on the contact ratchet when `msg_number` is known. **TTL is not on the wire** — peers are not forced to erase. Bodies are not durably logged beyond the in-memory transcript. Extreme defaults to 1h when TTL was off.

**Android voice frames:** `voice_chain` seals each padded chunk under a fresh HKDF message key. The seed stays in the process and is wiped with the profile. It is not a contact key and not a DH ratchet. `encryptWithKey` / `decryptWithKey` (a raw AES helper, not the voice path and not the chat path) prepend a random 12-byte nonce and refuse a key that is not exactly 32 bytes, is all zeros, or is one of the old stand-in sequences `0..31` and `7..38`. A reused nonce is not used on that path.

**Android chat send:** the text box calls `chatSend`. Rust (`android_chat`) refuses until a signed, onion-bound contact link has been confirmed (paste the link, then `verify` or paste it again). The plaintext is padded and sealed as a v3 frame with an empty hint, under the directional double ratchet (64 frames). `my-contact` puts this device's own onion-bound link in the notice, not in the saved transcript. Extreme refuses that command. After a seal, `android_tor` probes loopback SOCKS on `127.0.0.1:9050` and then `9150`, and sends only to the contact's v3 onion on port 80, with per-contact isolation tags. A non-loopback proxy is refused before any connect. If SOCKS accepts the frame, the transcript says `(handed to Tor)` and the notice says that is not a delivery receipt. If SOCKS does not answer, the frame stays held. A low device posture, strict-mode failure, the decoy screen, a missing session, an unconfirmed session, a second contact, and the device's own link all refuse without sealing. Panic wipe drops the session and deletes `chat.enc`. Type `listen` to publish the introduction onion on loopback ControlPort `9051` after SAFECOOKIE. A reply can arrive only while that listener stays up. ControlPort down, a missing cookie, Extreme, and a published name that is not this device's onion all refuse. Android still does not publish a per-contact queue onion and does not speak the relay. The session is written after each accepted line: Rust exports the identity seed, the local onion key, the contact link, the ratchet and the held ciphertext under an HMAC-SHA256 keyed from the seed (`HCACT2`), and the shell wraps that blob with the Android Keystore as `chat.enc`. An older `HCACT1` blob still loads. A torn or altered blob is not installed. Extreme and strict delete the file without unwrapping it. The plaintext of a message is not in the blob. The Keystore key does not require a biometric. A kill in the gap after the ratchet moves and before that write finishes can restore the previous blob and reuse a message key. The app asks for `INTERNET` so it can reach loopback SOCKS.

**Android ratchet envelope:** `REAL-EXP-v2` stores the plaintext length outside the AES-GCM tag. Unwrap accepts that length only when the opened plaintext is exactly that many bytes plus the 16 zero bytes wrap adds. A flipped length returns an error. It does not truncate the ratchet state and it does not panic.

## Per-contact queue onions

On the desktop TUI, session blob v16 stores an `ED25519-V3` expanded secret
and the peer's queue hostname for each verified contact, at most 16.
`:listen` publishes each inbox with its own key. The offer is sealed in the
existing ratchet (`HCQ1`, the hostname, and a signature) and is not shown as
chat when the signature checks. A queue address that is not a valid v3 onion,
or a queue record that does not parse, refuses the send. There is no fallback
to the introduction onion in that case. A contact who has not offered a queue
yet still uses the introduction onion. Extreme posture writes an empty book;
memory keeps the keys until the session ends. Backups omit the book. Wipe
zeroizes it. Android does not publish these services. Details and the limits
that remain are in [`docs/CONTACT_QUEUES.md`](docs/CONTACT_QUEUES.md).

## Self-hosted relay

`hashchat-relay` is a loopback store-and-forward process. The data-processing
statement, the wire limits, and what an operator can and cannot see are in
[`docs/RELAY.md`](docs/RELAY.md). Short version: ciphertext and token hashes
only, no accounts, no program request log, create/delete/wipe not reachable
through the onion, Extreme and backups do not keep the tokens. A contact
may have up to four relay cards. Deposit tries them in order and stops at
the first that accepts. Fetch walks up to four inboxes. A relay that answers
FULL or REFUSED has already seen the slot. A card whose stored bytes do not
parse is refused and left in place. Android does not speak the relay.

## Unsafe inventory (I-5)

`hashchat-tui` contains **no** `unsafe`. All `unsafe` lives in the Rust library and
is intentional Linux hardening, not peer-facing parsers:

| Location | Role | Notes |
|---|---|---|
| `src/rust/lib.rs` | `mlock`/`mlockall`, `setrlimit`/`prctl` | Safe wrappers over libc; the C FFI exports and `static mut` ratchet store were removed with the Haskell client (2026-10-12) |
| `src/rust/emergency_scrub.rs` | `libc::signal` for SIGINT/SIGTERM flag | Handler only stores an atomic; no secret access |
| `src/rust/private_fs.rs` | `geteuid` ownership checks; test-only `mkfifo` | Production path is read-only uid check |

M-5 (FFI ratchet store) and L-8 (`unsafe extern "C"` + null checks) became moot
when the FFI was deleted on 2026-10-12. Do not add new `unsafe` in the TUI.

## Quantum feature (I-8)

The optional Cargo feature `quantum` compiles `src/rust/quantum.rs`, which is a
**stub**: every hybrid API returns an error. Enabling the feature does **not**
provide post-quantum security. Release notes and `docs/RELEASE_PROCESS.md` must
keep an explicit “not production PQ” disclaimer; the CI security gate checks this.

## Responsible Disclosure

We appreciate responsible disclosure and will credit researchers (unless they prefer anonymity).

Thank you for helping keep HashChat users safe.
