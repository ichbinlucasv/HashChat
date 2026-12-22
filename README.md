# HashChat

<p align="center">
  <img src="branding/hashchat-lockup.png" alt="HashChat" width="480"/>
</p>

> Anonymous messenger. **Rust-first** (crypto, Tor, persistence, and the long-term desktop path).
> See [SECURITY.md](SECURITY.md) before contributing.

**Repositories**
- **Primary**: https://codeberg.org/ichbinlucasv/HashChat (`codeberg-primary` is the active tip)
- **Mirror**: https://github.com/ichbinlucasv/HashChat (read-only discoverability)

New work lands on **Codeberg** first; GitHub is mirrored afterward.

---

## Direction

HashChat is moving to **maximum Rust**:

| Layer | Target |
|-------|--------|
| Crypto, Tor, persist, wipe | Rust (done / hardening) |
| Desktop client | Rust TUI (`hashchat-tui --features tui`), then Rust GUI if attack surface stays honest |
| Android | Thin UI over the same Rust crate |
| Legacy Haskell desktop | **Removed** (2026-10-12) — the project is 100% Rust |

Inspiration: SimpleX-class UX ideas, with paranoid defaults (Tor-first, no phone/account, nuclear wipe, signed contacts). Brand: black + gold (`#FFD700`), logo 2 (chat bubble / hash mark).

---

## Screenshots

### Today (real)
The real `hashchat-tui` with the new design theme (black and gold, Tor/I2P status pills, fail-closed badge, verified/unverified badges, chat bubbles). Rendered headlessly from the real `ui()` code with a demo session (fake names and keys, no real onions): `HASHCHAT_SNAPSHOT_DIR=/tmp/cells cargo test --features tui --bin hashchat-tui design_ && python3 scripts/tui_snapshot.py /tmp/cells docs/screenshots/real`.

| <img src="docs/screenshots/real/hashchat-tui-chat.png" alt="hashchat-tui: verified chat over Tor"/> | <img src="docs/screenshots/real/hashchat-tui-unverified-tor-down.png" alt="hashchat-tui: Tor down, fail-closed"/> |
|---|---|
| Verified contact, Tor ready | Tor down: fail-closed turns red, unverified banner |
| <img src="docs/screenshots/real/hashchat-tui-chat-delivery.png" alt="hashchat-tui: bubble footers with delivery state"/> | <img src="docs/screenshots/real/hashchat-tui-unlock.png" alt="hashchat-tui: unlock"/> |
| Bubble footer: real transport + sent / held / queued | Unlock card (Argon2id at rest, Tor required) |
| <img src="docs/screenshots/real/hashchat-tui-sas-grid.png" alt="hashchat-tui: SAS grid"/> | <img src="docs/screenshots/real/hashchat-tui-contact-card.png" alt="hashchat-tui: contact link card"/> |
| `:sas-grid` — compare 8 characters out of band, then `:verify` or `:block` | `:contact-card` — signed Contact Link v1 and the checks a peer runs (example link) |
| <img src="docs/screenshots/real/hashchat-tui-wipe.png" alt="hashchat-tui: wipe confirm"/> | <img src="docs/screenshots/real/hashchat-tui-delete-contact.png" alt="hashchat-tui: delete contact confirm"/> |
| `:wipe` — red, needs `:wipe-confirm` | `:delete-contact` — red, needs `:delete-contact-confirm` |
| <img src="docs/screenshots/real/hashchat-tui-duress.png" alt="hashchat-tui: duress passphrase"/> | |
| `:duress set` — masked entry | |

### Design concept (in progress)
**These are design concepts, not the current app.** They show where the UI is going; every feature shown exists in the Rust core. See [docs/DESIGN.md](docs/DESIGN.md).

| | |
|---|---|
| <img src="docs/screenshots/concept/hashchat-chat-list.png" alt="Design concept: chat"/> | <img src="docs/screenshots/concept/hashchat-verify-sas.png" alt="Design concept: SAS verification"/> |
| Chat over Tor *(design concept)* | Safety number check *(design concept)* |
| <img src="docs/screenshots/concept/hashchat-add-contact.png" alt="Design concept: add contact"/> | <img src="docs/screenshots/concept/hashchat-android.png" alt="Design concept: Android"/> |
| Signed contact link *(design concept)* | Android *(design concept)* |

---

## For users (Fedora / Ubuntu / Arch / Tails / Qubes)

1. Clone the primary repo and use branch `codeberg-primary`:
   ```bash
   git clone https://codeberg.org/ichbinlucasv/HashChat.git
   cd HashChat
   git checkout codeberg-primary
   ```
2. Install or build the **Rust** desktop:
   ```bash
   ./install.sh
   # or: cargo build --release --locked --bin hashchat-tui --features tui
   ```
3. `./run-tui` or `make tui` (uses `./target/release/hashchat-tui`; prints audio + Tor status).
4. Unlock / create identity with a passphrase (Argon2id-wrapped at rest)
5. `:listen`, exchange signed `hashchat://` contacts, chat over Tor

**Tor is required** for the default path (SOCKS + ControlPort `9051` with cookie authentication). Auth is SAFECOOKIE only, and the cookie must be at a [trusted system path](docs/TOR_HOST_SETUP.md#trusted-cookie-paths-and-hashchat_tor_cookie_file) readable by your user; for a non-standard location set `HASHCHAT_TOR_COOKIE_FILE=/abs/path`, or `:listen` refuses to start. Do not paste ControlPort cookies or onion keys into issues or chats. No silent clearnet fallback.

See [INSTALL.md](INSTALL.md) for Fedora / Ubuntu / Arch / Tails / Qubes walkthroughs, Flatpak, and packaging notes.

**Two-peer Tor validation (maintainers):** follow [`docs/TWO_PEER_VALIDATION.md`](docs/TWO_PEER_VALIDATION.md). Capture OPSEC-safe posture with `:evidence` (alias `:audit-status`); see [`docs/VALIDATION_EVIDENCE.md`](docs/VALIDATION_EVIDENCE.md) for what prints vs what must never appear in tickets. Fill-in: `scripts/validation-evidence-template.txt`. Rust `hashchat-tui` only.

**v0.2 Linux preview readiness (maintainers):** see [`docs/V0_2_PREVIEW_CHECKLIST.md`](docs/V0_2_PREVIEW_CHECKLIST.md).

**Transport default:** Tor (fail-closed). Explicit modes live in Rust `net_mode` (`Tor` / `I2P` / `Clearnet`, DNS preference separate). Only Tor send/listen is implemented; I2P and clearnet return a clear refusal and do **not** open messenger sockets. Extreme posture locks Tor-only. TUI: `:mode` / env `HASHCHAT_NET_MODE`, `HASHCHAT_DNS`, `HASHCHAT_POSTURE`. Prefs (mode / DNS / posture) persist inside the encrypted session blob (v3+); env applies at cold start / new identity, and the loaded blob wins after unlock. Under Extreme posture, contacts, ratchets, the pending queue, block/mute/verify lists, open invites, relay tokens, and per-contact queue keys are deliberately **not** durably persisted.

---

## What works today (honest)

**Core**
- Rust ratchet + AEAD (speculative receive; AAD-bound frames)
- Signed contact links + SAS fingerprint (`docs/CONTACT_LINK_V1.md`)
- Tor SOCKS / ControlPort path (fail-closed cookie auth; loopback proxy policy)
- Self-hosted relays (`hashchat-relay`, TUI `:relay`; see `docs/RELAY.md`): up to four per contact, with failover in the order they were added. `:relay poll on` fetches in the background (off until you ask; not cover traffic). Android does not speak the relay yet.
- Per-contact queue onions on the desktop TUI (`:listen` after `:verify`, `:queues`; see `docs/CONTACT_QUEUES.md`). Later messages leave the introduction onion. The contact link still shares that onion and the long-term keys. Android does not publish these services.
- Passphrase-wrapped persistence for identity, contacts, ratchets, pending queue
- Panic wipe of local sensitive state

**Clients**
- Desktop: **Rust TUI** (`hashchat-tui --features tui`, black + gold) — **only recommended** path; two-peer: `:listen` → `:my-contact` / `:add-contact` → Tor SOCKS
- Android shell over the Rust library. The text box seals for one confirmed contact. After a seal, Rust hands the frame to loopback Tor SOCKS when a local proxy answers. Type `listen` to publish this device's onion on loopback ControlPort `9051` after SAFECOOKIE. A reply can arrive only while that listener stays up. The session survives a restart under the Keystore wrap. Extreme and strict do not keep that file. Android still does not publish a per-contact queue onion and does not speak the relay.

**Brand / packaging**
- Logo 2 lockup + Flatpak hicolor icons (`branding/`, `flatpak/icons/hicolor/`)
- Distro scripts: `install.sh`, `install-fedora.sh`, `install-ubuntu.sh`, `install-arch.sh`
- Flatpak app-id `org.hashchat.HashChat` (host Tor still required)

Threat model and limits: [THREATMODEL.md](THREATMODEL.md).

---

## Build

```bash
# Rust library / tests
cargo test --lib
cargo build --release --locked

# Native Rust TUI (only recommended desktop)
cargo build --release --locked --bin hashchat-tui --features tui
./target/release/hashchat-tui

# Self-hosted relay (loopback; publishes a v3 onion when Tor's ControlPort answers)
cargo build --release --locked --bin hashchat-relay
./target/release/hashchat-relay --help
# or: ./run-tui
# or: make tui && make run-tui

# Flatpak / Nix
nix build .#hashchat-tui
# nix build .#hashchat-flatpak
```

Android Rust libs: `./build-android.sh` (needs NDK / `cargo-ndk`).

---

## Security

This is security-critical software.

- Read [SECURITY.md](SECURITY.md) and [THREATMODEL.md](THREATMODEL.md)
- Do not commit Tor private material or local `hashchat_data/`
- Prefer `./install.sh` / documented Nix paths; never echo secrets in scripts or logs
- Report vulnerabilities privately — do not open a public issue with exploit detail

---

## Support HashChat

Privacy and anonymity are always free; paying never unlocks privacy, only comfort
features. See [docs/SUPPORT.md](docs/SUPPORT.md) (plans, pay-what-you-want) and
[docs/HOW_TO_PAY.md](docs/HOW_TO_PAY.md) (Monero, Bitcoin, Lightning). In the TUI: `:support`.

## Licence

See [LICENSE](LICENSE).

## Why HashChat

<img src="docs/screenshots/marketing/01_no_servers.png" width="32%"/> <img src="docs/screenshots/marketing/02_your_keys.png" width="32%"/> <img src="docs/screenshots/marketing/03_refuse_watched.png" width="32%"/> 
