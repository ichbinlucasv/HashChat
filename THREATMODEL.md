# HashChat Threat Model

**Version:** 0.2 (Argon2id envelope + Android parity)
**Date:** 2026 (updated after high-4 Argon2id envelope, full ratchet parity, med-10 tests, med-8 lifecycle, long-13 quantum gate)

## Goals
- Maximum anonymity and metadata resistance
- Strong forward secrecy and post-compromise security
- Resistance to mass surveillance and targeted attacks
- Plausible deniability where possible
- Fast device-compromise response (wipe paths; not a Pegasus mitigator)

## Trust Assumptions & Non-Goals

**We do NOT protect against:**
- Full device compromise with persistent kernel-level access (Pegasus, NSO, etc.). Once an attacker has code execution on your device, all bets are off.
- Supply chain attacks on your build environment or Rust compiler.
- Physical access to a powered-on device without screen lock + fast wipe.
- Side-channel attacks on the CPU (Spectre-class, unless mitigated by OS).

**We assume the user practices good OPSEC:**
- Uses Tor properly.
- Never reuses identities across contexts.
- Uses strong, unique passphrases.
- Runs the app on a dedicated or well-hardened machine when possible.

## Core Protections

### 1. Cryptographic Protections
- Double Ratchet with DH ratcheting + KDF chains (forward + future secrecy).
- **Send-side DH (honest):** After signed symmetric bootstrap, the first reply must stay on the shared chain (no DH merely because `remote_dh` was learned — that desynced peers; fixed in 7d116c8). Mid-session, once both sides have learned wire DH publics, the sender performs a DH ratchet every `DH_SEND_EVERY` (5) messages: fresh local ephemeral first, then matching recv-side DH when the header public changes. Symmetric chain FS still applies between DH steps. Remaining limits: no explicit ACK that the peer persisted our prior public (best-effort under reliable Tor HS streams); not a full Signal-style DH-every-turn after every receive; Android copy must stay byte-synced with `src/rust/ratchet.rs`.
- AES-256-GCM for all message encryption.
- Argon2id + AES-256-GCM for all persistent sensitive state (ratchets + message logs + **identity/onion state**, audit H2).
- Desktop default at-rest path is **passphrase-wrapped** (`state.enc`). Raw `machine.key` exists only behind `HASHCHAT_INSECURE_DEV_PERSIST` (insecure-dev). Empty passphrase refused on the secure path.
- Per-contact isolated ratchet state.
- Skipped message key handling for out-of-order delivery: the receiver uses the header step, stores up to `MAX_SKIP` (200) passed-over keys per frame and 1000 per contact, refuses frames for steps already consumed, and refuses frames carrying our own DH public (reflection). All of it runs on a scratch copy that is committed only when the frame opens. Limits: stored keys stay until used, evicted or wiped by TTL expiry, so a device compromise before then exposes those frames; the Android copy still receives in order only.
- **Wire v3 (Rust TUI):** the frame header carries `epoch_start`, the step where the sender's current DH key began, and the AEAD associated data covers version, hint, step, `epoch_start` and sender DH. A receiver seeing a new sender key skips exactly up to `epoch_start` in the old chain, so a lost run of messages, including a whole epoch, no longer breaks the session. Plaintext is padded to fixed size classes before sealing, so the network and the onion operator see only the class. Not yet done: the bootstrap still has no ephemeral contribution (deleting and re-adding a contact recreates the same initial chains for the same pair of static keys), the sender hint is still visible in the frame, and there is no cover traffic. Send-time jitter is optional (see below). Bootstrap now uses a separate chain for each direction and binds both static keys into the root, which stops reflected frames from opening.
- **Onion binding (Rust TUI, honest):** contact links written by the TUI carry a fifth field, the onion service key's signature over the identity and DH keys (`docs/CONTACT_LINK_V1.md`). `:add-contact` refuses a link without a valid one, so someone who does not control an onion can no longer publish a link that claims it (audit I-6, the root of H-3). It does not stop a person who really controls an onion from giving you a link, which is what the SAS comparison is for, and a stolen Tor key still lets the thief make valid links. Four-field links (from the removed Haskell tools and C FFI) are refused by the TUI. The checksum bytes of the onion address are not validated; the signature check against the key itself covers it.
- **Disappearing messages (Rust TUI, honest):** Local TTL preference (`:disappear` / `:ttl`) persists in session blob v4 as seconds (0=off). On expiry the TUI drops/zeroizes in-memory plaintext and calls `wipe_skipped_key` when a ratchet message number is known. **Wire frames do not carry TTL** — this is sender/receiver local policy only; a peer is not forced to erase. Extreme defaults TTL to 1h when still off (aligns with reduced retention). Not a substitute for wipe or forward secrecy.
- **Contact block / mute (Rust TUI, honest):** `:block` / `:unblock` / `:blocked` and optional `:mute` / `:unmute` persist contact-id deny lists in session blob **v5** under Standard posture. Block refuse-send and drop inbound without decrypt/display (fail-closed; no plaintext in status). Mute decrypts to keep ratchet sync but suppresses UI display. Under Extreme, deny lists are stripped with contacts/queue on durable save (re-block after restart if needed). Not a network-level ban; peer may still send ciphertext you drop locally.
- **Contact delete (Rust TUI, honest):** `:delete-contact` / `:rm-contact` (two-step `:delete-contact-confirm`, same OPSEC pattern as `:wipe` / `:wipe-confirm`) removes a local contact and zeroizes associated ratchet bytes, pending frames for that destination, and mute/block entries; related in-memory chat lines are zeroized. Status stays short (no onion/plaintext dumps). **This is not a remote wipe** — the peer retains their copy of the conversation and ratchet material. Extreme: same in-RAM behavior; durable save still strips contact lists per Extreme policy.
- **SAS verify gate (Rust TUI, honest):** New contacts from `:add-contact` start **unverified** (session blob **v6** `verified_ids` under Standard). `:verify` / optional `:unverify` mark after out-of-band short-SAS compare (Extreme: short SAS only; no full onion URI dump). Send refuses unverified contacts; `:send-unverified` is Standard-only (Extreme: no bypass). Pre-v6 contacts load as verified for continuity. **This is a TOFU helper** on top of the already-verified Ed25519 signed contact link — it is **not** cryptographic binding beyond that signature / identity material. Extreme `for_disk` strips the verified set with contacts/queue/deny lists.
- **Send jitter (Rust TUI, optional):** `:jitter 30s` (up to `2m`, off by default, session blob v8) holds each outgoing frame for a random delay drawn from the OS random source before it goes to Tor. The frame is committed to the encrypted queue first, so a lock, crash or Tor outage during the wait leaves it for `:retry`. This makes it harder to match the moment someone types with the moment a frame appears on the network. It does not hide that a message was sent, the receiver still sees when it arrives, and without cover traffic an observer of both ends over a long period can still correlate activity.
- **Idle auto-lock (Rust TUI, honest):** After N minutes without input (default **5m**; `:lock-timeout off|1m|5m|15m|30m|…`; session blob **v7**), or on manual `:lock`, the TUI zeroizes the passphrase buffer, in-memory chat lines, contact-link display strings, and drops `SessionState` from RAM (via `wipe_memory_secure`), and stops the HS accept / Tor listen path. Disk `state.enc` is untouched; re-unlock uses the existing `load_session` path (onion key remains only inside the passphrase wrap). Extreme shortens the default to **1m** when timeout is off or longer. **This is a local UI defense** against casual shoulder-surfing / unattended unlocked TUI — **not** a remote wipe, not a substitute for `:wipe`, and not protection against an attacker who already dumped memory or holds the passphrase.
- **Unlock attempt backoff (Rust TUI, honest):** After consecutive wrong passphrases (Standard: **5**; Extreme: **3**), the unlock screen refuses further tries until an increasing cooldown elapses (2s, 4s, 8s… capped at **60s** Standard / **120s** Extreme). Successful unlock resets the counter. Failure status stays opaque (`wrong passphrase or corrupt store`) and does not hint “almost right.” **This is local UI rate-limiting only** — it is **not** remote authentication, and the on-disk `state.enc` blob remains offline-attackable (Argon2id cost is the primary at-rest brake). Process restart clears the in-RAM counter.
- **Android decoy screen (Rust-owned, honest):** the shell's decoy toggle is a memory-only screen flag in `profile_slot`, not a second identity and not the desktop duress decoy (the wipe-and-empty-profile path). Extreme refuses it. Strict posture refuses entering it; leaving stays allowed, so a posture change cannot trap the user there. While it is showing, the on-screen transcript is separate and `messages.enc` keeps the parked primary transcript (export writes that parked copy). Lines typed on the decoy screen are dropped on the way back. They are not a hidden volume. A process restart returns to the primary screen. The old toast that called this a separate identity was wrong and has been replaced.
- **Android cross-device export (Rust-owned gate, honest):** `device_export` decides whether a ratchet may leave the device. Extreme refuses. The shell's strict-posture answer refuses. The passphrase must meet the same floor as a new profile passphrase (at least 12 characters, not repetitive) and must not be the old value that used to be hardcoded in the shell. A ratchet whose root key is still all zeros was never initialized from a shared secret (`DoubleRatchet::new`) and is not sealed. If more than one established session is loaded, export does not guess: the shell lists the established slots and the user chooses one. The picker line is `Session N` (the slot index). There is no contact name on it. The shell asks for a passphrase only after that choice, and the bytes are zeroized in Rust after the Argon2id seal. Limits: this is not a backup of the identity (the desktop `:backup` file still leaves ratchets out, on purpose); a restored ratchet can reuse message keys if the old device keeps sending; the shell still has no contact session to export until Android chat actually binds a ratchet, so the button refuses today; the low-level group envelope (`ratchetExportEncrypted`) is a separate path and is not this gate; the passphrase the user types lives in an immutable Kotlin string until the process drops it. The bytes the shell saves are a carry file (`HC-XDEV-v1`): a length, a SHA-256 of the ciphertext, and the sealed envelope. The digest rejects a partial or damaged copy before anyone types the passphrase. It is not a MAC and not a second layer of encryption; someone who can edit the file can replace the envelope and write a new digest, and the Argon2id seal is what then refuses the wrong passphrase. The passphrase is not stored in the file. Opening the file in Rust returns the still-sealed envelope. On the other device the shell picks the file and Rust installs it. `deviceImportPrepare` refuses Extreme, a strict posture, and a store whose first 64 slots are all established. `deviceImportInspect` checks the carry framing and the digest and does not run Argon2. `deviceImportInstall` opens the envelope and places the ratchet in the first slot below that cap that is not established (a hole, or the next index when every loaded slot in range is established). An established session is not replaced. A root that is already loaded is refused, so the same file cannot be installed twice. A decrypted ratchet whose root is still all zeros is not installed. A wrong passphrase and a plaintext that is not a ratchet share one refusal, so the toast does not say which. Limits of the install: the exporting device is not wiped, and two live copies can reuse message keys if both keep sending; the picker has no contact name; slots at index 64 and above are outside the import window; the passphrase the user types still lives in an immutable Kotlin string until the process drops it.
- **Android voice frames (Rust-owned chain, honest):** a recording is split into fixed pieces, each padded to 4096 bytes and sealed with AES-256-GCM under its own HKDF-SHA256 message key (`voice_chain`). The next chunk uses the next chain key. A frame that does not open does not move the chain. Out-of-order chunks are stored up to the recording length, which is capped at 256. The seed is drawn from the system CSPRNG, kept in the process, and dropped on wipe. All-zero seeds and the keys that used to be written in the shell are refused. Extreme refuses. A failed environment check refuses. Limits: this is the symmetric half of a double ratchet, not a DH ratchet; anyone who copies the seed can open every recording sealed under it; the seed is not carried in a contact session, so another device cannot open the frames; the seed is not written to disk, so a restarted process cannot open an old recording either; an unfinished recording is abandoned when a different stream id opens, and that id is remembered so the abandoned chunks cannot be resumed; after 256 streams the process refuses a new one instead of forgetting an old id. The desktop TUI still has no voice commands. The shell's text box still encrypts with a key written in the activity (`encryptWithKey`); that path now uses a fresh nonce and refuses a short or all-zero key, and it is not a contact session.
- **Duress passphrase (Rust TUI, honest):** `:duress set` stores a second passphrase as a small Argon2id + AES-GCM verifier in `hashchat_data/duress.enc`; `:duress clear` removes it (only from an unlocked session) and `:duress status` reports whether one is set. If the unlock passphrase is wrong and the entry matches the duress passphrase, the TUI runs the same local wipe as `:wipe-confirm` and then shows the ordinary "wrong passphrase or corrupt store" message, counted toward the backoff like any other failure. The duress passphrase cannot be the same as the unlock passphrase. With `:duress set decoy` the wipe is followed by a new, empty profile sealed under the duress passphrase, which opens with the same messages as an ordinary unlock of a store without contacts; the duress passphrase then simply unlocks that profile. Which of the two actions is configured is stored inside the verifier, so it cannot be read without the duress passphrase. A decoy has no contacts or history and gets a new onion address at `:listen`, and the unlock takes about three Argon2id runs instead of one, so it buys time against someone watching the screen, not against an examination. Limits: `duress.enc` is readable by anyone with the data directory, so it shows that the feature is in use; it does nothing against an attacker who copied `state.enc` and attacks it offline; with a verifier present, a wrong guess takes about twice as long as without one; and the wiped store looks corrupt rather than empty, which a careful examiner may notice. It is for a coerced unlock at the keyboard only.
- **Dead-man switch (Rust TUI, honest):** `:deadman set N` (1 to 365 days) writes `hashchat_data/deadman`, a plain text file holding N and the time of the last unlock. It is not encrypted because it must be readable before the passphrase is known, so it shows that the feature is in use. The time is refreshed on unlock, on lock and on exit. At startup, before the unlock prompt, HashChat runs the normal local wipe if N days have passed; a damaged file counts as due. Limits: it cannot fire if HashChat is never started, it does not affect copies of the data directory made earlier, a clock moved forward causes an early wipe, and a clock moved back only delays it. `:deadman off` disables it and needs an unlocked session.
- **Clock rollback warning (Rust TUI):** each save of `state.enc` records the latest clock time seen, rounded down to ten minutes, inside the encrypted blob (v9). If the clock at the next unlock reads more than an hour earlier, the TUI warns, because a clock set back delays the dead-man switch and local message expiry. `:clock` repeats the check and `:clock-reset` accepts the current time. Limits: it is a warning, not a block; it only catches a rollback across saves, cannot judge a clock that is wrong from the start, and the dead-man check itself runs before unlock, so it cannot use the mark.
- **Binary change warning (Rust TUI):** the SHA-256 of the executable is recorded inside `state.enc` (blob v10) when a profile is created, on the first unlock with a build that records it, and on `:binary-accept`. If a later unlock runs a binary with a different digest, the TUI warns. `:binary` shows the state and the digest of the running binary, to compare with a published checksum; `:evidence` shows only `binary=ok` or `binary=changed`. Limits: it is a tripwire, not a defence. It runs after the passphrase has been typed, so a binary built to steal it has already done so, and a modified binary can simply skip the check. It catches a swap by someone who did not patch the check out, and makes an update the user did not do visible. Every legitimate update also triggers it once.
- **Wipe settings warning (Rust TUI):** the dead-man switch, the failed-unlock limit and the duress verifier are plain files next to `state.enc`, and deleting one turns the protection off. `:deadman off`, `:wipe-after off` and `:duress clear` are refused at the locked screen, so disarming a protection from inside HashChat needs the passphrase; deleting the file directly still works. Each change made from an unlocked session records the day count, the limit and a SHA-256 of `duress.enc` inside `state.enc` (blob v11), and the next unlock warns if the files no longer match. `:wipe-settings` shows the state, `:wipe-settings-accept` records the current files, and `:evidence` shows `wipe_settings=ok` or `wipe_settings=changed`. Limits: the warning comes only after the passphrase is typed, so a protection removed before a coerced unlock has already been removed. The dead-man timestamp and the failed-unlock count are not compared, so a counter reset by restoring an old `failwipe` file goes unnoticed, and so does a `state.enc` restored together with the files it matches.
- **Encrypted backup file (`:backup export` / Ctrl+R restore, Rust TUI):** a backup is sealed with its own passphrase (Argon2id + AES-256-GCM, header repeated inside the AEAD), written as a new 0600 file that never overwrites or follows a symlink. Anyone with the file and its passphrase holds the identity and onion key. It never carries ratchet states, held frames or open invites: a restored old ratchet could reuse spent message keys, and a restored invite could be redeemed twice. Contacts restored from a backup therefore need a fresh `:invite`. Extreme refuses to export and to restore. Restore runs only from the create screen, before a profile exists: Ctrl+R reads the file without following a symlink, opens it with the backup passphrase, then writes `state.enc` under a new profile passphrase. If `state.enc` is already present, including as a symlink, restore refuses and leaves it untouched. The backup passphrase does not become the profile passphrase. Limits: the file is as strong as its passphrase, and two machines running one identity at once confuse delivery. Restore does not merge into a live profile and does not bring message keys back.
- **Older copy of `state.enc` (Rust TUI):** putting back an old `state.enc`, from a backup, a disk image or a sync tool, brings back deleted contacts, old ratchet keys and old settings, and it still opens with the passphrase. Each save writes a fresh random id inside `state.enc` (blob v12) and the same id to `state.mark` beside it; the next unlock warns when they differ or the mark is gone, and `:evidence` shows `state_copy=ok`, `older-copy`, `mark-missing` or `unrecorded`. The next save writes a new mark, so the warning appears once. Limits: a whole data directory restored together, mark included, is not detected, and nothing kept on the same disk could detect it. A crash between writing the two files gives one false warning.
- **Wipe after N failed unlocks (Rust TUI, honest):** `:wipe-after set N` (3 to 100) writes `hashchat_data/failwipe`, a plain text file with the limit and a running count. The count is raised and saved before each passphrase is checked, reset on success, and when it reaches N the normal local wipe runs; an unsaveable or damaged file also wipes, so making the directory read-only or corrupting the file does not give free guesses. Limits: it only constrains guessing at the program, not an offline attack on a copy of `state.enc`; the file shows the feature is in use; someone with write access to the data directory can restore an old copy of the file to reset the count. `:wipe-after off` disables it and needs an unlocked session.
- **`:clear` / `:cls` (Rust TUI):** Zeroizes and drops the in-memory chat transcript only; session, contacts, ratchets, and disk `state.enc` are untouched. Not a wipe.
- **`:evidence` / `:audit-status` (Rust TUI):** Prints posture **metadata** only (unlock state, net/DNS/posture tokens, TTL/lock labels, contact/deny **counts**, Tor socks/control ok/fail, HS listening/drops). Never onions, links, SAS, passphrases, or bodies. **Not a proof of E2EE** — validation still requires SAS OOB compare + signed-contact verify (see `docs/TWO_PEER_VALIDATION.md`).
- **Max plaintext send size (Rust TUI, honest):** Before ratchet encrypt, the TUI refuses UTF-8 plaintext larger than **`MAX_PLAINTEXT_SEND_BYTES` (8 KiB)** via `check_plaintext_send_size`. Status is a short refuse line (no body echo). Sized so AES-GCM ciphertext + wire-v2 framing stays under **`MAX_HS_INBOUND_FRAME` (16 KiB)**. **Local UX / memory gate only** — not a wire-protocol version bump; inbound transport still enforces its own frame cap independently. Does not claim to stop a malicious peer from sending up to the inbound limit.

### 2. Metadata Resistance (Current State)
- All communication is intended to go over Tor hidden services (v3).
- **SOCKS circuit isolation (Rust TUI outbound, honest):** Default-on. Messenger send/retry may negotiate RFC1929 username/password so Tor’s default `IsolateSOCKSAuth` opens distinct circuits per contact. Tags are a domain-separated SHA-256 of **contact id + local identity seed** (onion-only fallback for pending retries without a contact match). Optional `:isolate on|off|status` persists in NetConfig prefs (older blobs default **on**); Extreme forces isolation on and refuses off. Tags are not shared secrets, are never printed by `:evidence`/status/Debug, and do not authenticate the client to Tor. Inbound HS accept remains a single local listener (isolation applies to outbound CONNECT only). **Best-effort Tor SOCKS feature — not a substitute for separate Tor instances, bridges, or defending a compromised Tor client.**
- **Network modes (honest):** Default transport is Tor. `src/rust/net_mode.rs` exposes explicit `Tor` / `I2P` / `Clearnet` plus a separate DNS preference. Non-Tor modes are selectable for future work but currently **refuse** messenger send/listen without opening clearnet sockets — there is no silent fallback from Tor. Extreme/paranoid posture locks Tor-only and, in the Rust TUI, refuses `:my-contact` / contact-link export, refuses group/voice command stubs, prefers short SAS (not full onions/URIs) in scrollback, and does **not** durably persist contacts/ratchets/pending/block-mute/verify lists (re-add contacts after restart); `:listen` / send / `:retry` remain Tor-gated for the current session. Prefs (mode / DNS / posture) persist inside the encrypted session blob (v3+); env applies at cold start / new identity, and the loaded blob wins after unlock.
- No phone numbers, emails, or persistent user IDs.
- Burner profiles allow quick identity isolation.
- Group design aims for sender keys (server cannot easily tell who sent what).

**Current Gaps (Honest Assessment After Latest Pass):**
- Full bidirectional Tor v3 hidden service + framing is wired on desktop and partially on Android (receiver thread + JNI feed). Desktop HS accept path now has app-side frame/queue bounds (see DDoS section); still Tor-dependent for real availability.
- Real Double Ratchet with skipped keys, zeroization, and full binary serialization is now present on **both** desktop and Android (high-4 completed for core). Periodic send-side DH (`DH_SEND_EVERY`) restores mid-session DH FS without breaking two-peer bootstrap; see Cryptographic Protections above for residual limits.
- Android group ratchet export uses a **real Argon2id + AES-256-GCM** envelope (v2) instead of XOR. Cross-device export is a separate gate (`device_export`): it refuses a fresh ratchet and the old hardcoded transfer passphrase. See the Android cross-device bullet in section 1.
- Android voice recordings are framed and sealed in Rust (`voice_chain`, 2026-11-08). Forward secrecy is per chunk once the seed is known. The seed is not shared with a contact yet, and the desktop TUI has no voice path. See the Android voice bullet in section 1.
- Group sender-key architecture + persistence with encrypted storage.
- Dynamic Security Posture gating actions on both platforms.
- Reproducible Nix paths (Flatpak strong, Android still requires cargo-ndk path but now fail-hard).

### Wave 8 Additions: Simplex-style Contact/Profile QR + Transport Expansion
- **ContactAddress / profile sharing**: Implemented hashchat://contact/v1/<onion>/<len:hexpub> links + parse/generate roundtrip in Haskell (Contact.hs). Wired into both thin CLI and real Brick TUI (app-desktop/TUI.hs, since removed with the Haskell tree on 2026-10-12; the Rust TUI carries the same commands) with :my-contact / :add-contact. ConnectionRequest mirror for the "scanner replies" flow.
  - **Metadata reality**: Only public onion + public identity key in the QR/link. Private material never leaves the device (similar to other invite-link designs; fits burner profiles).
  - **Progress on this gap (E)**: Desktop TUI now uses proper cryptographically secure random (via cryptonite) for the pub in generated contact QR links. Android has a basic generator. 
  - Progress (H2/H3): Desktop persists identity + onion, contacts, per-contact Double Ratchet bytes, and pending outbound frames in Rust `session_persist` (`state.enc`, Argon2id passphrase wrap by default; insecure-dev `machine.key` opt-in). Public contact links signed from that seed (H1). Prefer durable queue commit before Tor send; remaining race documented in SECURITY.md. Android Keystore-backed identity persist remains a follow-up.
  - Extreme mode (Rust TUI): `:my-contact` / signed contact-link **display/export** is refused via `NetConfig::extreme_blocks_contact_export()` (minimize link sharing). Local `:sas` fingerprint comparison remains allowed (short status; no signed URI echo). Under Extreme, durable save strips contacts / ratchets / pending / block-mute / verified lists (identity + onion + net prefs + TTL only); current-session Tor messaging still uses in-RAM state. Android contact-QR generation gating remains a separate follow-up — **no Android Extreme persistence parity claimed**.
- **One-time invites (M-1, Rust TUI, 2026-10-14)**: `:invite` issues `hashchat://invite/v1/...` links signed by the long-term key and bound to the onion key, each with a fresh 32-byte bootstrap salt and a random id; the inviter's ledger (inside `state.enc`, blob v13) hands each salt out once. The redeemer answers with `hashchat://invite-reply/v1/...`, which carries its signed contact link and a 16-byte HMAC-SHA256 tag keyed by the salt. Honest limits: whoever intercepts the invite link itself can redeem it first (the tag only proves the reply came from someone holding the whole invite, and that the contact link was not swapped); any reply with a known invite id spends the invite even if its tag is wrong (denial of service, not impersonation); new contacts start **unverified**, so the SAS comparison still decides trust. **In-band reply (2026-10-17):** redeeming an invite also queues a hello frame to the inviter's onion: it has the sealed v3 shape (empty hint, step 0, epoch 0, padded size class), a fresh ephemeral X25519 key as `sender_dh`, and the reply sealed with AES-256-GCM under HKDF(DH(ephemeral, inviter static), salt = invite salt, info = label || invite id). Opening needs the inviter's static key *and* an open invite's salt; the inviter trial-opens against at most 64 open invites, and a frame that opens none spends nothing, so junk cannot burn invites. The out-of-band reply is still printed as a fallback. Limits: the hello frame is one more frame from an unknown sender to the inviter's onion (the inviter learns the redeemer's contact link, which is the point); trial-opening costs one X25519 and up to 64 AEAD attempts per unmatched hello-shaped frame.
- **Transport (SOCKS5 foundation + I2P/bridges path)**: Generalized sendCiphertextOverTor + sendOverProxy(ProxyConfig) in Tor.hs. TUI and callsites updated to use it. Default = local Tor 9050.
  - **I2P**: Documented as next: run i2pd, point Socks5Proxy at its SOCKS port (usually 4444 or 9050-equivalent). Garlic routing gives different metadata/latency profile vs Tor (stronger against some correlation, weaker exit diversity).
  - **Tor bridges/pluggable**: User configures local Tor (torrc) with obfs4, snowflake or webtunnel bridges; our SOCKS client just talks to the local port. `:bridges torrc LINE` checks a pasted bridge line (strict charset, no CR/LF or quotes, known transports only, errors never echo the line) and prints the torrc lines to add. `:bridges` asks Tor over the SAFECOOKIE-authenticated ControlPort with read-only `GETCONF`/`GETINFO` and reports `active` only when UseBridges is on, every transport has a ClientTransportPlugin, bootstrap is at 100 % and every built circuit's first hop is a configured bridge fingerprint (unchecked when a line has no fingerprint). HashChat never changes Tor's config and never stores bridge lines in the profile. `:bridges require on` (opt-in, stored in the profile's net prefs, changing it needs an unlocked session) holds every outgoing frame in the encrypted queue unless that check reports active; a passing result is reused for 30 s and a failing one for 10 s, so bridges switched off inside that window are only noticed at the next check. `:listen` is held the same way before the onion service is published. While the service is up, the same check runs again and the TUI withdraws the onion when bridges stop being active; publishing again is a manual `:listen`. A passing result is cached for 30 s, so bridges switched off inside that window are noticed at the next check. Limits: the check cannot see a second Tor instance or a compromised Tor.
  - **Per-profile proxy**: Still TODO (store ProxyConfig in profile state, expose in TUI settings, pass to every send). This is high-leverage for "use my VPN + Tor" or "I2P for this contact only" without global leak.
  - **Self-hosted relay (up to four per contact, 2026-11-22):** `hashchat-relay` binds `127.0.0.1` and publishes that port as a v3 onion. The onion speaks only put/get/ack of a fixed 16 KiB slot. Create, delete, and wipe stay on stdin. Tokens are 32 random bytes; disk stores domain-separated SHA-256 hashes and compares them in constant time. Unknown mailbox and bad token both answer REFUSED. A full mailbox refuses the new frame and does not drop the head. Ack deletes the head only when the SHA-256 of that slot matches. Extreme refuses relay use and writes the tokens empty. Backups omit them. `:bridges require on` holds relay deposit and fetch the same way it holds a direct send. Honest limits, also in `docs/RELAY.md`: the operator sees ciphertext, mailbox ids, token hashes, and timing; the card does not bind the onion; a contact may have four relay cards and the profile four inboxes, tried in stored order, and a deposit stops at the first relay that accepts (a full or refused relay has already seen the slot; a lost reply can leave a second copy; an onion that does not answer is skipped for the rest of that command only); fetch walks each inbox, eight frames in total and acks a slot after one local decrypt attempt, so a frame this profile cannot open is dropped from the relay (the sender's local queue remains until a direct send works); a background poll (2026-11-29) repeats that fetch only after `:relay poll on`, at a jittered interval stored in the profile (blob v15, default a random wait from 1 to 2 minutes, legal range 1 to 30 minutes), stays quiet when every inbox is empty, does not run while locked or under Extreme, and is written off under Extreme and omitted from backups; the poll is not cover traffic (the operator still sees the fetches; the jitter only blurs the period); decrypt stays on the UI thread and the network thread acks only after that attempt; lock and wipe join that thread, while a panic or signal cancels it without waiting, so inbox-token copies can remain until the current Tor call returns (at most 20 seconds) or the process exits; Android does not speak the relay; mailbox-id existence still branches after the constant-time compare (ids are 256-bit, so guessing one is not a useful attack); overwrite of mailbox files is unreliable on SSDs and copy-on-write filesystems.
- **Extreme / posture expansion**: Android still gates voice/groups/export under Extreme/strict. Rust TUI Extreme is first-class for metadata surfaces: Tor-only mode lock, refuse `:my-contact` export, refuse group/voice stubs, short SAS / onion-tail status, local disappear default, and **minimized durable session** (contacts/queue/deny/verify lists, open invites, and relay tokens not written under Extreme). `:help` / `:status` announce locks including non-durable contacts. Not a claim of full Extreme feature parity with the design doc (no compile-time strip; identity/onion/prefs still persist; not Android Extreme parity).
- **Demo-pass surface**: Major progress in Wave 10 — legacy getInsecureGroupDemoPassphrase() and weak paths fully excised from MainActivity.kt. Group persistence now requires real HashChatKeystore-derived keys with hard failures in EXTREME/STRICT mode. The cross-device path no longer seals a blob with a passphrase written in the shell; that old value is refused in `device_export`. Some migration notes remain. Pre-tag checks treat any new demo-pass strings in Kotlin as a hard failure.
- **Evidence / CI gates**: pre-tag-check.sh has hard exits for TESTING_EVIDENCE*.log and local .pre-tag-check-local-ran-<SHA> marker. Workflow audit step hardened (no more silent || true). Marker CI enforcement still future comment but pre-tag makes it blocking for any signed tag. Forgejo required `build` job also runs offline `scripts/ci-security-gate.sh` (Clearnet/I2P refuse + TUI transport gate, insecure-dev opt-in, cookie-only ControlPort AUTHENTICATE) before `cargo test --lib` / TUI build — fail-closed without Tor/network.
- **Supply chain**: cargo-binstall unpinned (CVSS 4.0 robust), no GHC toolchain (Haskell removed 2026-10-12). Still no reproducible Android .so or SBOM diff automation in CI.

These address transport priorities, contact-link QR alignment, pre-tag enforcement, and demo-surface pressure. Remaining high-leverage: real long-term identity keys for ContactAddress, carrying the voice seed in a contact session (the per-chunk chain itself is in Rust), I2P start path, Android Extreme contact-QR parity, v0.2 signed tag with real-hardware evidence.

### 3. Device Compromise / "Pegasus" Resistance
**Best we can do (and what we are building toward):**

- **Panic Wipe** (Rust TUI `:wipe` → loud `:wipe-confirm`; Android `w` + confirmation):
  - Securely erases in-RAM session material (passphrase buffers, `onion_key`, ratchet maps, pending ciphertext frames) via Rust zeroization.
  - Deletes `hashchat_data/` (`state.enc`), Tor hidden service keys, legacy databases.
  - Destroys in-memory ratchet / session objects before returning to unlock.

- Encrypted-at-rest everything (ratchets + messages + identity/onion + contacts + pending queue) using user passphrase + Argon2id (H2/H3).
- Minimal attack surface: Tor transport is fail-closed by network mode; core crypto stays in Rust.

- **Idle auto-lock pairs with mlock** as layered local defense: lock clears secrets from the live process; mlock (when available) reduces swap exposure while unlocked. Neither replaces OS screen lock or full wipe.
- **Unlock backoff pairs with Argon2id** as layered guessing friction: UI cooldown slows interactive tries; Argon2id dominates offline `state.enc` attacks. UI backoff is not remote auth.
- **Panic / signal scrub (Rust TUI, honest):** Panic unwinding, SIGINT/SIGTERM polling, Ctrl-C, quit, and normal `Drop` best-effort zeroize live passphrases, session/ratchet state, transcript, draft, SAS, and contact-link display buffers and stop the hidden service. This does **not** erase disk and is not `:wipe`; allocator copies, swap/core dumps, hard-kill/abort paths, and already-exfiltrated memory may remain.
- **Desktop Rust TUI mlock (honest, best-effort):** After successful passphrase unlock/create, the TUI calls `mlockall(MCL_CURRENT|MCL_FUTURE)` and best-effort `mlock` on the live passphrase buffer. Failure is non-fatal (unprivileged users often lack `RLIMIT_MEMLOCK` / `CAP_IPC_LOCK`); status notes once: “mlock unavailable (best-effort)”. Per-buffer `mlock` on a growable `String` is imperfect if the allocation later reallocates — `MCL_FUTURE` covers new pages only when `mlockall` itself succeeded. Wipe still zeroizes in-RAM secrets; `munlock` is unnecessary. **Tails / Qubes (RAM-backed / disposable VMs) remain stronger** than desktop mlock. Android remains weaker (see Android mlock below) — this TUI path does not claim Android parity.

**Limitations (Honest):**
- If an attacker has already compromised your device before you hit wipe, they may have already exfiltrated keys or memory.
- Memory dumps, swap, and core files captured before wipe are still dangerous.
- Desktop mlock is best-effort only (may fail without CAP_IPC_LOCK); Tails/Qubes are stronger; Android mlock remains weak.
- Kernel implants / ring-0 malware are out of scope: wipe cannot un-compromise a hostile kernel (same class as classic “Pegasus-class” limitations above).
- The TUI process itself runs with your user privileges.

### 4. Deniability
- Current design has some deniability properties due to ratchet (you can claim you never had certain keys after they were advanced).
- Future goal: Add "decoy" profiles or hidden volumes (plausible deniability of existence of other identities).

## Recommended Hardened Usage (Against Advanced Adversaries)

1. Run HashChat inside a Qubes OS disposable VM or Whonix.
2. Never use the same machine for both high-risk and low-risk activities.
3. Use hardware 2FA (YubiKey) for the machine itself if possible.
4. Keep the app closed when not actively using it.
5. Use the panic wipe early and often when threat model changes.
6. Consider running on a dedicated cheap laptop that can be physically destroyed.

## Current Security Posture (2026)

**Strong:**
- Cryptography core (ratchet + encryption)
- Encrypted persistent state
- Panic wipe tooling
- No central servers or identifiers by design

**Needs Significant Work (Updated 2026 - after deep expert pass):**
- Real anonymous transport is now wired (bidirectional Tor v3 with proper framing).
- Full group sender key + persistence is implemented with encrypted storage.
- Streaming voice with per-chunk ratchet + SeekBar is working on both platforms.
- Android has Keystore + biometric gate + multi-screen + group export/import.
- Cross-device export is gated in Rust. It does not yet move a live contact session: the shell refuses until exactly one established ratchet is loaded, and Android chat does not bind one yet.
- Tests + CI now exercise wipe, posture, disappearing, and export paths.

**Remaining Expert Priorities (v0.2 blocking + high polish):**
- Real professional icons (64/128/256/512 PNG + final SVG) + real screenshots (see ICONS.md + docs/SCREENSHOTS.md).
- Voice: Android recordings are framed in Rust. What remains is carrying the seed in a contact session, and a desktop voice path (the TUI still refuses `:voice`).
- Android mlock: This is one of the most important remaining gaps. On Android, reliable mlockall(MCL_CURRENT | MCL_FUTURE) is not possible for unprivileged apps. The current implementation only does a best-effort libc::mlock on the single global ratchet store pointer and can (and frequently does) fail silently. Primary (and realistic) memory protections on Android are: Android Keystore (hardware-backed when available), app-private storage, short sensitive data lifetime via clearSensitiveScreenState + lifecycle, explicit ZeroizeOnDrop, and process death on wipe. This limitation is called out in the Rust source, the posture JNI response, RELEASE_NOTES_v0.2.md, and TESTING_STRATEGY.md. It should never be presented as strong memory protection on Android.
- Kotlin instrumented tests exercised regularly on real devices (not just emulators) with actual assertions.
- Move more logic (voice chunking, persistence helpers) into Rust while keeping JNI thin.
- SBOM / cargo-audit step before real release.
- Signed v0.2 tag execution after above + final clean + real-hardware test pass.

## Pegasus / Nation-State Resistance Philosophy

We cannot stop a targeted zero-day on your device.

**What we can do extremely well:**
- Make it extremely hard for mass surveillance to work.
- Make targeted surveillance expensive and noisy (they need a 0-day + reliable persistence).
- Give you a fast panic wipe that destroys cryptographic material and data.
- Minimize what remains on disk even if the device is seized powered off.

This is the realistic "best possible" for a local application.

## Language & Architecture Choices vs Advanced Adversaries (MITRE ATT&CK, Nation-State, Cyber Kill Chain)

### Historical stack analysis (Haskell + Rust core + thin Kotlin UI)

> **Historical note (2026-10-12):** the Haskell layer described below was removed; HashChat is now 100% Rust plus the thin Kotlin Android shell. This section is kept as the original design rationale.
- **Rust** owns the entire security boundary: Double Ratchet, Argon2id envelopes, AES-GCM, zeroization, mlock hints, JNI export surface. This is the correct language for the "crown jewels."
- **Haskell** owns high-level protocol logic, state machines, TUI, group orchestration, Tor framing glue. Strong types help avoid whole classes of logic and injection-style bugs (no raw string concatenation in critical paths).
- **Kotlin** (Android) is deliberately limited to UI + thin glue + Keystore/Biometric orchestration. All ratchet state and encryption is pushed across the JNI boundary into Rust.

### Attack Surface After Major Rust Migration on Android (2026 update — post strict mode + GroupSenderKey + Voice work)

Moving large amounts of sensitive logic into the Android Rust crate (Double Ratchet, GroupSenderKey with real HKDF-SHA256 advancement, the voice chain's per-chunk HKDF, Argon2id+AES-256-GCM export envelopes, strict mode environment checks, Tor receiver framing) is a net security win, but it changes the attack surface in specific, documented ways:

**Positive changes:**
- Sensitive material (ratchet state, sender keys, voice chunk keys, export blobs) now lives in memory-safe Rust with zeroize, explicit wipe paths, and HKDF-based forward secrecy instead of Kotlin/Java.
- Strict mode (real checks for debug/emulator/root/qemu/test-keys + refusal gates on voice/groups/export/decoy) adds an active runtime control that did not exist before.
- Group forward secrecy for multi-party is now derived in Rust (not simulated count-fill).
- The JNI surface is intentionally kept thin and stable; most new logic is inside the Rust security boundary.

**Remaining / shifted risks (honest assessment):**
- The JNI boundary itself is now a higher-value target (type confusion, use-after-free in the FFI glue, or malicious Kotlin calling into Rust with bad state). We mitigate with very narrow function signatures and by moving as much logic as possible inside Rust.
- Android mlock remains fundamentally weak (best-effort only on the global store; no reliable MCL_CURRENT | MCL_FUTURE for unprivileged apps). Primary protections are still Keystore + app-private dirs + short lifetime + ZeroizeOnDrop + process death on wipe.
- Supply chain / build reproducibility on Android is harder than on desktop (NDK, gradle, Play Store signing if we ever go that route). We document this and prefer F-Droid + user-built paths.
- Dynamic posture + strict mode checks themselves can be bypassed on a fully compromised device (root + Frida + ptrace on the checks). They raise the bar for opportunistic malware and make casual analysis much harder, but they are not a root-of-trust against nation-state with physical access.
- Voice framing and the per-chunk chain are in Rust. The shell still owns the microphone, the temp file, and playback. Group paths still have more Kotlin glue than ideal (RecyclerView adapters, persistence helpers). Every new release must continue the migration.

This section must be re-read and updated after every significant Rust migration batch. The model assumes the attacker eventually gets code execution on the device; our job is to make extracting long-term keys, linking sessions, or surviving wipes as expensive and noisy as possible.

**ALL RECOMMENDATIONS deep wave status (current state):** 
- Simplex-style contact/profile QR: ContactAddress + ConnectionRequest foundation (public key model, Extreme awareness).
- Extreme profile: expanding hard gates (voice, groups, export, persistence, contact sharing).
- Voice chain: per-chunk HKDF, zeroize, and a process-local seed. A contact session does not carry that seed yet.
- Pre-tag: ultra-blocking with hard fails.
- demo-pass: final aggressive removal pressure.
- Transport: SOCKS5 foundation started.
Full ritual + force-with-lease + CI checks on every batch. See todo "ALL-Recs-Wave-Start" for parallel deep work on every item.

### Why This Is Strong Against the Threats You Mentioned

**Against nation-state / intelligence agencies / "branches" (Pegasus-class, Sandvine, etc.):**
- Memory-safe + type-safe core (Rust + Haskell) dramatically shrinks the bug surface that a 0-day would need to find.
- Cryptography is not in the "big unsafe language" (no C/C++ in the hot path).
- Aggressive zeroization + explicit wipe paths make post-exploitation key recovery harder.
- The architecture forces attackers to compromise two language runtimes + the JNI boundary if they want the ratchet material.

**DDoS / Availability (part of kill chain):**
- Tor v3 hidden services + no central infrastructure is the correct architectural choice. Changing language does almost nothing here — the transport model matters far more.
- **App-side HS accept backpressure (honest):** Local framed listener now enforces `MAX_HS_INBOUND_FRAME` (16 KiB, ≤ `MAX_SOCKS_FRAME`), a bounded inbound mpsc (`HS_INBOUND_QUEUE_CAP` = 64; drops counted, never unbounded), and a soft per-connection frame budget. Oversize length closes that stream without reading/queuing the body. **This is not Tor-level DoS protection** — availability still depends on the local Tor daemon and the onion circuit; we only bound HashChat process memory/queue pressure on the accept path.
- **Outbound plaintext send cap (honest):** TUI `MAX_PLAINTEXT_SEND_BYTES` (8 KiB) refuses oversized pastes before encrypt so framed ciphertext stays ≤ inbound `MAX_HS_INBOUND_FRAME`. Local UX limit — see Cryptographic Protections; not a protocol version change.
- Rust's async + Tokio (if we expand the receiver) would give better DoS resilience in the future than many alternatives.

**SQL Injection / Injection attacks (MITRE ATT&CK T1190, T1055, etc.):**
- Irrelevant in the current design. No SQL is exposed to any network input. If we ever add local SQLite, we will use the Rust `rusqlite` crate with parameterized queries only.
- Haskell's strong separation of code and data + Rust's ownership make classic injection bugs much harder to write by accident than in dynamic or weakly-typed languages.

**Full Cyber Kill Chain (Recon → Weaponize → Deliver → Exploit → Install → C2 → Actions):**
- The current stack raises the bar at the **Exploit** and **Install** stages because there are fewer memory corruption primitives available to the attacker in the core.
- Post-exploitation (C2 + actions) is still game over on a fully compromised device — this is acknowledged in the model. The languages help most by making the initial foothold harder and the "actions on objectives" (stealing keys) noisier and less reliable.

### Expert Recommendation on Languages (No Hype)

**Do NOT do a big rewrite.** The current split is a reasonable fit for this threat model in 2026:

1. **Keep Rust** as the sole owner of all cryptography, ratchet state, encrypted persistence, and low-level security primitives. If anything, move *more* logic into Rust over time (especially Android backend logic).

2. **Keep Haskell** for the high-level protocol, TUI, and correctness-critical orchestration. Strong typing helps eliminate whole classes of bugs in orchestration code.

3. **For Android**: Stay with Kotlin for the UI layer, but **aggressively minimize** its privileges and surface. All new sensitive functionality (new persistence formats, more voice processing, future decentralized discovery) must go through the Rust JNI layer. This is already the direction.

4. **Never add** C, C++, Objective-C, or anything with manual memory management to the security boundary.

5. **Future considerations (only if expanding platforms)**:
   - iOS: Swift (much safer default than Kotlin for Apple).
   - Pure desktop TUI alternative: ratatui (Rust) would be a viable pure-Rust path if we ever want to deprecate the Haskell TUI.
   - Server components: Never. If we ever need any, Rust (or nothing).

**Bottom line**:
Language choice is important but **secondary** to:
- Attack surface minimization
- Cryptographic architecture (Double Ratchet + Tor v3 + no identifiers)
- Reproducible builds + clean supply chain (Nix + clean-security.sh ritual)
- User OPSEC + fast wipe
- Honest threat model

The current Haskell + Rust + thin Kotlin split fits the stated goals. Changing languages for fashion would likely make things worse unless the architecture changed with it.

We should continue hardening the **boundaries** and **minimization** rather than chasing language fashion.

---

Goal: a trustworthy anonymous messenger. We pursue that by documenting limitations honestly and hardening what we can control — not by marketing slogans.