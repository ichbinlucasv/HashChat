# HashChat Roadmap

Goal: Build a usable anonymous messenger with a **Rust-first** stack (crypto, Tor, desktop TUI), with focus on security, forward secrecy, and metadata resistance. The legacy Haskell desktop was removed on 2026-10-12; the project is 100% Rust.

**We have moved from "build the foundations" to "polish to production".**

## What Is Actually Done (as of this build)

### Core security (implemented)
- Real Double Ratchet in Rust (KDF chains, DH ratcheting, skipped keys, zeroize on drop)
- Bidirectional Tor v3 hidden services with proper sender-header framing
- Encrypted persistence (Argon2id + AES-GCM) for ratchets, messages, and groups
- Panic wipe (multi-pass + Rust zeroize + kernel anti-forensics + mlock)
- Dynamic Security Posture with real environment inspection + action refusals
- Burner profiles + plausible deniability decoy profiles with automatic wipe on switch
- Disappearing messages tied to ratchet key erasure
- Wave 8: ContactAddress + ConnectionRequest (public-only QR links hashchat://contact/v1/...), full TUI wiring (:my-contact / :add-contact in Brick TUI + CLI; the Haskell/Brick client was later removed on 2026-10-12), safer parser, export of helpers
- Wave 8: Generalized SOCKS5/ProxyConfig transport (sendOverProxy) with I2P + bridge/pluggable notes + call-site updates; hardened CI audit (no || true) + pre-tag demo-pass scan
- Wave 8: THREATMODEL update on remaining gaps (placeholder pubkey in QR, last gated demo-pass surface, no per-profile proxy yet, evidence logs required for tags)

### Desktop / Android UX (both platforms)
- Full contact actions: Block, Mute, Delete, Report, View security info, Disappearing timer
- Multi-member groups with sender-key forward secrecy + member management + QR join
- Voice messages: per-chunk ratchet streaming + playback with seek bars (Android RecyclerView + TUI)
- Burner switching (p/n), decoy mode (D), prominent panic wipe (w)
- Black + #FFD700 gold theme on both TUI and Android

### Android (Production Direction)
- RecyclerView chat + dedicated group member management screen
- Hardware-backed Android Keystore + optional BiometricPrompt for ratchet unlock
- QR scanning + group join flow
- Background Tor receiver thread

### Distribution & Reproducibility
- Pure-Nix reproducible Flatpak (`nix build .#hashchat-flatpak`)
- Nix cross-compile path for Android Rust libraries
- Qubes/Tails disposable VM build scripts that enforce `clean-security.sh` + anti-forensics

## Current phase: polish toward a complete preview (high priority)

Significant progress has been made on most items below. This document is kept honest and up to date.

### Immediate Polish Items (Critical Remaining)
0. **Haskell desktop retirement** — **Done (2026-10-12).** All five removal criteria in INSTALL.md are met: criterion 4 by the removal commits on `codeberg-primary` (tree, Cabal/GHC tooling, `haskell-parity` CI job, `HASHCHAT_ALLOW_HASKELL` hatch and Haskell-only C FFI deleted; `cargo test --lib`, release TUI build, clippy and CI security gate green), criterion 5 by explicit approval from the maintainer, Lucas, on 2026-10-12.
1. **Remove legacy dead code** — Massive stubFunction block in Main.hs removed (done in this pass).
2. **Android "demo-pass" hardening** — **Done for group sender keys (2026-10-15).** Demo-pass excised earlier (Wave 10). Group list and group sender-key book now persist via Android Keystore wrap (`groups.enc` + `group_sender_keys.enc`); Rust owns the books (`groupBook*` / `groupSenderKeyBook*`), chain keys are random at create, no passphrase on disk.
3. **Honest docs** — ROADMAP + README refresh in progress (this update).

### High-value OPSEC / hardening (active)
- Android Rust: Port real DoubleRatchet logic (in progress - major gap for cross-device).
- Add mlock + seccomp to Android Rust side.
- Make CI fail on missing security-path test coverage (in progress).
- Side-channel / constant-time review of export, groups, voice (in progress).
- Full multi-screen navigation hardening on Android (significant improvements made).
- Expand decentralized discovery into concrete protocol with message formats (skeleton expanded).

### Credibility & Hardening (Mostly Complete)
- Basic + expanded tests for ratchet, wipe, disappearing, posture, export (strong progress).
- More disappearing-message key wipe integration (improved across stack).
- Posture refusal pass (centralized helper + dynamic re-eval added).

### Medium / Longer Term
- Reproducible Android .so in Nix.
- Update THREATMODEL.md with all new features.
- Quantum skeleton moved to gated module.
- Formal v0.2 release process with signed tag and limitations document.

## Medium Term (Next 1-2 Months)

- Make Flatpak the primary distribution method (signed, one-command via Nix).
- One final git history clean + v0.2 / "preview" tag.
- Android: Proper multi-screen navigation (dedicated Group list screen, improved voice recording UI).
- Next technical feature: streaming file transfer or secure cross-device ratchet export.

## Longer Term / Stretch Goals

- Real test suite + CI that exercises wipe, posture, and crypto paths.
- Quantum-resistant options (post-quantum KEMs as noted in earlier roadmap).
- Decentralized discovery without leaking metadata.

Approach: small trusted computing base; Rust for crypto, Tor, persistence, and the recommended desktop TUI; Tor-only default transport (fail-closed). Haskell desktop removed 2026-10-12.

Contributions are very welcome — especially in the remaining polish areas above.

---

## First release scope

The first release is small on purpose: reliable one-to-one chat, the wipe family (`:wipe`, duress passphrase, dead-man switch, panic key), Tor with bridges and a clear kill switch when Tor is down, self-hosted relays, and reproducible signed builds. Everything else below comes after that and is ordered, not promised.

## Planned features, in order

Standing rules for every item: no phone number, email, real name or identity check, in the app or in any website or licence step; no telemetry; Tor is the default transport and there is no silent fallback; the project holds no user data, so GDPR and LGPD are met by collecting nothing (see PRIVACY.md); security work comes before interface polish, and within that, higher security value before lower effort.

**Done so far.** `:wipe` with a random overwrite before unlink; a duress passphrase that wipes at the unlock prompt and can open an empty decoy profile afterwards (`:duress set decoy`); a dead-man switch that wipes at startup after N days without an unlock; a wipe after N failed unlocks that survives restarts; a panic key (Ctrl+\) and `hashchat-tui --wipe` to wipe without a prompt; contact links bound to the onion service key, so a link cannot claim an onion its author does not control (I-6); frames padded to fixed size classes (512 B to 8 KiB) inside the encrypted payload; wire format v3, which carries the start of the sender's DH epoch so a lost run of messages, even a whole epoch, no longer breaks the session; separate chains for each direction at bootstrap, bound to both static keys, which closes the reflection and shared-key part of M-1; optional send-time jitter (`:jitter`, up to two minutes) that holds each committed frame for a random delay before it goes to Tor; a warning at unlock when the system clock reads more than an hour earlier than the last save (`:clock`, `:clock-reset`); a warning at unlock when the running binary is not the one recorded in the profile (`:binary`, `:binary-accept`); a warning at unlock when the dead-man, failed-unlock or duress setting changed while the profile was locked (`:wipe-settings`, `:wipe-settings-accept`); a warning at unlock when `state.enc` is not the copy last saved in that directory, which catches an older backup or image put back in place. When Tor drops while a profile is open, the transcript says so, the header counts frames waiting in the encrypted queue, and those frames go out over Tor on their own once SOCKS answers again. `:bridges torrc LINE` checks an obfs4, snowflake or webtunnel bridge line and prints the torrc lines to add, `:bridges` asks Tor (read-only) whether bridges are on and whether every built circuit starts at one of them, and `:bridges require on` keeps every outgoing frame in the encrypted queue until that check passes and withdraws a published onion service if the check later fails. A verified contact gets their own queue onion on the desktop (2026-12-06, `docs/CONTACT_QUEUES.md`); the introduction onion in the contact link is still shared. A self-hosted relay (`hashchat-relay`, TUI `:relay`) holds fixed-size ciphertext and publishes it as an onion. A contact can have up to four relays, tried in the order they were added, and a profile can fetch from up to four of its own inboxes (2026-11-22, see item 4).

### Before the first release

1. **Finish the handshake and wire format (M-1).** Partial: `init_directional_with_salt` / `fresh_bootstrap_salt` so a shared per-session salt stops static re-add from recreating old roots; `frame_v3_sealed` / `is_sealed_hint` for empty-hint frames; one-time invite links (`invite` module: `hashchat://invite/v1/...` signed over a fresh salt, random invite id and expiry, optional onion binding; the inviter's `PendingInvites` hands each salt out once, and both sides derive the same salted root). **TUI wired (2026-10-14):** `:invite [ttl]` issues an onion-bound one-time link (default 24 h, max 7 days; `:invite count`, `:invite revoke-all`), open invites persist in the encrypted profile (blob v13, dropped on disk under Extreme), `:add-contact <invite>` starts the salted session and prints an invite reply, and `:add-contact <reply>` on the inviter side spends the invite once after checking a salt-keyed HMAC tag that binds the reply to the redeemer's signed contact link. **Sealed TUI send (2026-10-16):** outbound 1:1 frames default to `frame_v3_sealed` (empty hint + matching empty AAD); `:sealed` / `:sealed on` / `:sealed off` toggles named-hint fallback; inbound sealed frames trial-decrypt the active contact first, then verified contacts (AEAD failure does not commit). **In-band invite reply (2026-10-17):** `:add-contact <invite>` also queues a hello frame (sealed v3 shape, ephemeral X25519 + HKDF keyed by the invite salt) to the inviter's onion; the inviter's receive path trial-opens unmatched sealed frames against open invites (`PendingInvites::open_hello`), spends the invite once and adds the contact, so no out-of-band step is needed (the printed reply remains a fallback). **Per-contact queue onions (2026-12-06):** after `:verify`, `:listen` publishes a fresh v3 onion for that contact (at most 16) and offers it inside the ratchet. Later sends go there. The introduction onion stays for invites, old peers, and contacts who have not offered a queue yet. A stored queue that is not a v3 onion, or a queue record that does not parse, is refused rather than replaced by the introduction onion. Honest limits are in `docs/CONTACT_QUEUES.md`: the contact link still carries the introduction onion and the long-term keys, this is not cover traffic, Android does not publish these services, and a peer that does not understand the offer shows one unreadable line and keeps using the introduction onion. Still open: cover traffic.
2. **Finish the wipe family.** A panic gesture beyond the key (for example on Android); a decoy profile that holds plausible content rather than an empty one. Later: travel mode (hide chats and keys, restore with the passphrase) and remote wipe by a trusted contact with a secret word. Keep the honest limits in the docs: overwriting is unreliable on SSDs and copy-on-write filesystems, and a wipe after an investigation has started can be read as destroying evidence.
3. **Tor bridges and the kill switch.** Pluggable-transport bridge configuration (obfs4, Snowflake). The Tor-down state, the held queue, bridge line checks, the check that bridges took effect (`:bridges`) and the opt-in send hold (`:bridges require on`) are done. With it on, `:listen` also waits for the check before publishing the onion service, and while the service is published the TUI re-runs the check (every 30 s while it passes) and withdraws the onion service when bridges stop being active; publishing again is a manual `:listen`. What remains: I2P as its own transport. I2P comes later as its own transport. Until then non-Tor modes keep refusing.
4. **Self-hosted relay.** Done for one relay (2026-11-15) and for failover across up to four relays per contact (2026-11-22). `hashchat-relay` listens on `127.0.0.1` and, unless `--loopback-only`, publishes that port as a Tor v3 onion through the local SAFECOOKIE ControlPort (`Port=80` to the loopback port). The onion accepts only put, get, and ack of fixed 16 KiB slots. Creating, deleting, and wiping mailboxes stays on the process stdin, so a Tor client cannot create a mailbox. Disk stores ciphertext and SHA-256 token hashes in owner-only files, never the tokens. The TUI commands are `:relay status|inbox|for|forget|fetch|poll|send|clear`. A failed direct send can leave a copy on the relay; the local queue stays until the direct send works. `:relay fetch` is manual (up to eight frames). `:relay poll` (off by default; 2026-11-29) repeats that fetch in the background at a jittered interval from 1 minute to 30 minutes, default a random wait between 1 and 2 minutes. Extreme posture refuses the relay and does not write the tokens. Backups omit them. What the operator can see is in `docs/RELAY.md`. Several relays per contact and failover are in (2026-11-22): up to four cards per contact, tried in the order they were added, stopping at the first relay that accepts the slot; the profile fetches up to four of its own inboxes, eight frames in one manual fetch. A full or refused relay has already seen the slot. A lost reply can leave a second copy. The background poll is in (2026-11-29): off until `:relay poll on`, saved in the profile (blob v15), written off under Extreme and left out of backups, quiet when the inboxes are empty, and held by the same Tor and bridge gates as a manual fetch. Still open: the Android client.
5. **Reproducible, signed builds and updates.** Bit-for-bit Linux binary and Android libraries, built by more than one independent builder, signed with an offline key, with a verify script. Updates are signed, checkable offline and never applied silently. Releases are published over Tor and on Codeberg, with torrent or IPFS later and the signature check built in.
6. **Trust documents.** PRIVACY.md is in place. Still to write: an honest limits page in the app and the docs, a plain-language safe-use guide, an open threat model, a signed warrant canary file, a short calm statement from the founder about what the project is for and what it will not do, and a bug bounty paid in Monero once funds allow.

### After the first release

**SimpleX-class parity.** Checked against the current feature list: no user identifiers (done, there is only an onion address and public keys), groups (done), voice messages (listed as done above), disappearing messages (local timer done; the peer cannot be forced to delete), one-time invitation links (done in the TUI via `:invite`, reply in band; QR display still open), separate queue per contact (desktop TUI, 2026-12-06, see `docs/CONTACT_QUEUES.md`; the link still shares the introduction onion, and Android does not publish queues), several relays per contact with failover (item 4; desktop has an opt-in background poll as of 2026-11-29, and Android does not speak the relay), an incognito profile per chat (burner profiles exist per session, not per chat), file transfer (missing, streamed over the ratchet), and an encrypted local backup (export done 2026-10-18: `:backup export <path>` writes a new 0600 file sealed with its own Argon2id + AES-256-GCM passphrase, holding identity, onion key, contacts and settings; it leaves out ratchets, held frames, open invites, and relay tokens, so a restored rewound ratchet can never reuse message keys, a spent invite cannot be redeemed again, and a restored copy does not share a live mailbox; refused under Extreme. Restore into a fresh profile is done (2026-10-21): on the create screen, before any profile exists, Ctrl+R reads one backup file (a symlink is refused and the size is capped), opens it with the backup passphrase, then seals a new `state.enc` under a new profile passphrase. It refuses when a profile is already there, so a restore cannot overwrite a live identity or bring a spent ratchet back. Contacts return without ratchets or invites and each needs a fresh `:invite`). Order: one-time invitations, per-chat incognito profile, encrypted backup and import/export migration, file transfer.

**Beyond parity, ordered by security value.**
- Cryptography: a hybrid X25519 plus ML-KEM exchange, claimed only once a vetted implementation is used and tested; deniable authentication; fuzzing and formal checks of the parsers and the ratchet in CI; `unsafe` confined to one small audited module; Shamir-split encrypted identity backup.
- Resilience: encrypted offline and scheduled send queue; bridges first, then I2P; mesh, Bluetooth and Wi-Fi Direct messaging; offline and air-gapped transfer by QR and removable media; serverless QR device linking.
- Safety: lock on an unknown USB device or a new network; a sealed last-resort message to a trusted contact if the dead-man switch fires; hidden second profile, only after a written design that has been reviewed, with its limits stated and no claim of being undetectable; a self-audit screen listing fingerprints, relays and the local data inventory; plain-text export of your own data.
- Usability: encrypted searchable history with per-chat expiry; chat folders; quiet mode with no message content in notifications; large text, a high-contrast black and gold theme and keyboard-only use; safe link handling (open in Frihart without scripts over Tor, strip tracking parameters); contact import by link only, never an address-book upload; a self-run contact directory that is never central.
- Groups and community: private groups for small teams, families and house churches with simple admin keys, moderation by the group's own admins, expiring invites, optional public rooms on top of the relay.
- Packaging: AppArmor and SELinux profiles, Flatpak sandbox, Qubes and Tails modes, safe defaults for GrapheneOS, Jolla and Volla.
- Documentation: translations to Portuguese, French, German and Spanish.

**Payments for paid builds.** The 100 EUR lifetime licence for non-Linux platforms is paid in Monero or Bitcoin, which are the defaults; Lightning is welcome. No account, no licence server and no wallet in the app. The planned check works like this: the buyer pays to a fresh per-order address, the seller confirms the payment on chain, and the buyer receives a one-time licence token that is a signature over a random order number, verified offline by the build. The token is tied to nothing about the buyer. The flow collects only what the chain shows; no name, email, country or ID is requested. A donation page accepts XMR, BTC and Lightning. Linux and Linux phones stay free.

**Licence for paid builds.** The source stays under the AGPL, and the AGPL does not allow restricting who may use the source. The paid non-Linux builds are sold under a separate purchase licence, and that licence does not permit sale to governments or government bodies. The purchase terms bind the buyer through the act of payment and cannot be backed by collecting identity data, because we do not collect it. The limit is stated plainly: the terms can refuse a sale and bind the buyer, but they cannot stop a government from building the AGPL source itself or from buying through a third party who is not honest about who they are. Companies that need an invoice may supply details voluntarily; individuals never have to.

**Shared with Frihart.** The wipe family (panic key, duress passphrase, overwrite wipe), the signed-build and update scheme, the payment and licence check, the honest limits page and PRIVACY.md are meant to be the same in both products, so they should live in code or documents that both can reuse.

## Transport Expansion (Wave 7+)

Major ongoing work to give users strong anonymity flexibility:

- SOCKS5 proxy support (foundation) — allows routing through user Tor, I2P, Proton, Mullvad, IVPN, etc.
- I2P as first-class transport (high strategic value).
- Better Tor bridge / pluggable transport support.

These features are being built in a way that preserves the core metadata-resistant model and integrates with the Extreme profile.

## Post-v0.2 Philosophy Decision Required (Tier 3)

Before the next major phase we must explicitly decide the Android vs Desktop TUI strategy:

**Option A (Recommended by current direction):** "Make Android as strong as the desktop TUI."
- Continue aggressive Rust migration on Android (voice full ratchet, group persistence 100% in Rust, full strict mode everywhere, mlock best-effort + Keystore as primary).
- Accept that Android will always be slightly weaker than a Tails/Qubes TUI but make the gap as small as technically possible.
- Result: one product with two high-quality surfaces.

**Option B:** "Accept Android will always be meaningfully weaker and design accordingly."
- Android becomes a "companion" or "burner-only" client with deliberately reduced feature surface (no groups, no voice, no cross-device export, minimal persistence).
- Desktop TUI remains the primary hardened client.
- Extreme users get Option C (see below).

We must make this decision explicitly in the next 4-6 weeks and document it so the entire team and users know the intended threat model per platform.

## Second Ultra-Stripped "Extreme" Profile (Tier 3)

Some users (journalists in the most hostile environments, high-value targets) may want an even smaller attack surface than the current burner + decoy model.

Proposed "Extreme" profile (disabled by default, user must explicitly enable):

- Groups completely disabled
- Voice recording/playback disabled
- Cross-device ratchet export disabled
- Decoy profile disabled (only one burner)
- No persistent contacts or history beyond current session
- Strict mode forced on at all times with no bypass
- Even more aggressive memory wiping + shorter key lifetimes
- Smaller APK / binary surface (if we ever split builds)

This would be a separate launch mode or compile-time flag. It trades almost all usability for the smallest possible trusted computing base and metadata surface.

Implementation sketch: a top-level `ExtremeMode` flag that gates entire feature paths in both TUI and Android, plus a dedicated THREATMODEL section.

**Decision needed:** Do we want this as a real supported mode post-v0.2, or is the current burner + decoy + strict mode sufficient?

Document owner: keep this section updated after the philosophy decision.

## Android: maximum Rust (approved by Lucas, 2026-10-12)
Goal: move as much of the Android app as possible into Rust, keeping only the minimal Kotlin/Java shell Android requires (Activity entry, permissions, lifecycle).
1. Inventory Kotlin code in `android/` and classify: must-stay shell vs. movable logic. **Done:** [docs/ANDROID_RUST_INVENTORY.md](docs/ANDROID_RUST_INVENTORY.md). Device posture policy is `device_posture` in the shared crate; **JNI binding done** (`evaluatePostureFromSignals` / `isActionAllowedForSignals`); Android crate path-depends on `hashchat-rust`.
2. Move all crypto, Tor, messaging, storage and state logic into the Rust crate (shared with desktop where possible). **In progress:** the group list is owned by Rust (`group_store::GroupBook` via JNI `groupBook*`; Kotlin renders and Keystore-wraps only). The native ratchet, group sender-key and voice stores are Mutex-guarded (no `static mut`), slot ids are bounded, and exported key bytes are zeroized (2026-10-14). **Group sender keys persist (2026-10-15):** `groupSenderKeyBookExport`/`Load` with Keystore-wrapped `group_sender_keys.enc` (stable slot indices for GroupBook member ids; random chain keys at create). **Transcript in Rust (2026-10-17):** `message_book::MessageBook` owns the Android message list via JNI `messageBook*` (sanitised, bounded, disappearing purge, Keystore-wrapped `messages.enc`, memory-only under EXTREME/strict). **Decoy screen in Rust (2026-10-22):** `profile_slot` owns the primary/decoy flag and the Extreme gate (`profileConfigure` / `profileToggleDecoy`). It is memory-only and is not a second identity; the shell parks the transcript (`messageBookPark`) so `messages.enc` keeps the primary chat. **Cross-device export gate (2026-10-23):** `device_export` refuses Extreme, a strict posture, a weak or empty passphrase, the old hardcoded transfer passphrase, and any ratchet whose root was never derived from a shared secret. The shell asks for a passphrase only when exactly one established contact session is loaded; it no longer mints a fresh ratchet to export. **Carry file (2026-10-29):** `device_export::pack_carry` wraps that sealed `REAL-EXP-v2` envelope as `HC-XDEV-v1` (length, SHA-256 of the ciphertext, then the envelope). The digest catches a partial or damaged copy. It is not a second encryption, and the passphrase is not in the file. Extreme refuses packing and opening. `open_carry` returns the still-sealed envelope and does not run Argon2. The shell writes that file to cache (JNI `deviceExportPackCarry` / `deviceExportOpenCarry`). **Session picker and import (2026-11-01):** when several established sessions are loaded, the shell lists them (`deviceExportEstablishedSlots` / `deviceExportSessionLabel`) and exports the one the user chooses. On the other device, `deviceImportPrepare` / `deviceImportInspect` / `deviceImportInstall` check the carry file and place the ratchet in the first empty slot under the 64-slot cap. An established session is not replaced. A second copy of a root already loaded is refused. Extreme and a strict posture refuse. The exporting device keeps its copy, so two devices can reuse message keys if both keep sending. Still open: wiping the source after a confirmed transfer, and a contact name on the picker line (the line is the slot index). **Voice chunk queue (2026-10-24):** inbound voice frames sit in a bounded Rust queue (`voice_queue`, JNI `pushReceivedVoiceChunk` / `takeReceivedVoiceChunk`): at most 32 chunks, each no larger than a Tor frame, zeroized when taken or wiped, refused under Extreme. The shell no longer keeps its own queue. **Voice frames (2026-11-08):** `voice_chain` splits a recording into fixed 4096-byte padded chunks, seals each under its own HKDF message key, and opens them in any order with a skip cap. The seed is random, memory-only, and wiped with the profile. It is the symmetric half of a double ratchet: there is no DH step, and a second device cannot open the frames until a contact session carries the seed. Extreme and a failed environment check refuse. The old all-zero chain and the shell's hardcoded voice key are gone. **Chat send (2026-11-29):** the text box no longer seals with the key `0..31` or labels that loop as end-to-end encryption over Tor. `android_chat` bootstraps one directional ratchet from a signed onion-bound contact link, waits for an explicit confirm, and holds the sealed v3 frame in memory. The shell prints that the frame is held on the device. **Session at rest (2026-12-13):** `android_chat` exports a versioned blob (identity seed, the signed onion-bound contact link, the ratchet, and the held sealed frames) with an HMAC-SHA256 keyed from the seed. The shell Keystore-wraps that blob as `chat.enc` after each accepted text-box line and on pause. A bad blob is not installed. Extreme and strict delete the file without unwrapping it. **Outbound Tor (2026-12-20):** the phone keeps a local v3 onion key and can show its own signed contact link (`my-contact`). After a confirm, a sealed frame is handed to loopback SOCKS (`127.0.0.1:9050`, then `9150`) for the contact onion on port 80, with per-contact isolation tags. A non-loopback proxy is refused. If SOCKS does not answer, the frame stays held. A SOCKS accept is not a delivery receipt. Android still does not publish that onion and does not speak the relay, so a reply cannot arrive. Extreme refuses `my-contact`.
3. Evaluate a Rust UI (Slint or egui via android-activity) on a prototype screen; adopt only if stable and accessible.
4. Migrate screens incrementally; never break the working app; tests green at every step.
5. End state: Kotlin limited to a thin generated shell.

## Front end: elegant Rust UI (approved by Lucas, 2026-10-12)

Implement [docs/DESIGN.md](docs/DESIGN.md) in the real UI, step by step, in Rust. Concepts: `docs/screenshots/concept/`.

1. **TUI theme module** (ratatui): one `theme.rs` with the palette tokens, truecolor with 16-color fallback.
2. **TUI status bar**: Tor / fail-closed / posture / lock as colored pills; red when Tor is down.
3. **TUI contacts and chat**: verified / unverified markers, gold outgoing messages, mono meta line.
4. **TUI SAS and contact-link panels** matching the concepts (`:sas`, `:verify`, `:my-contact`, `:add-contact`).
5. **Android**: once the Rust core is bound (see "Android: maximum Rust"), pilot one screen in Slint (or egui) with the same tokens, then migrate screen by screen.
6. Replace concept images with real screenshots as each piece lands.

## Sustainability: free + paid model (approved by Lucas, 2026-10-12)

Principle: **privacy and anonymity are always free; paying never unlocks
privacy, only comfort features.** Free mode is the default.

- Free: tor-only end-to-end messaging, small groups, sas contact verification, fail-closed transport, local encrypted storage.
- Supporter (paid): large groups, multi-device sync, bigger files, themes, encrypted backup, priority support.
- Draft prices: €4.99/month, €49/year, €149 lifetime. Bundle with
  Frihart: €7.99/month or €229 lifetime. Launch offer: €99 lifetime for the
  first 500 supporters. Pay-what-you-want, any amount.
- Payments: crypto only. Monero preferred, plus Bitcoin and Lightning, via
  self-hosted BTCPay Server (Monero plugin) or MoneroPay. Fresh address per
  invoice, no account, no license server. Prepaid 3/6/12-month packs with a
  local expiry reminder.
- Done: offline Ed25519 license module (`src/rust/entitlement.rs`), `:support` screen in the TUI,
  [docs/SUPPORT.md](docs/SUPPORT.md), [docs/HOW_TO_PAY.md](docs/HOW_TO_PAY.md),
  [docs/PAYMENTS_SETUP.md](docs/PAYMENTS_SETUP.md).
- Next: Lucas provides receiving addresses (or an xpub / view-only wallet)
  and a server for BTCPay; generate the offline signing key and set
  `MAINTAINER_PUBKEY`; wire each comfort feature to `Entitlement::allows`
  as it ships.
