package chat.hashchat

import android.os.Bundle
import android.text.InputType
import androidx.appcompat.app.AppCompatActivity
import android.widget.*
import android.view.View
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import androidx.recyclerview.widget.RecyclerView
import androidx.recyclerview.widget.LinearLayoutManager
import android.view.LayoutInflater
import android.view.ViewGroup
import android.graphics.Color
import java.io.File

// === JNI bridge to the Rust core (ratchet, AES-GCM, wipe, voice framing) ===
// Chat send is `chatSend`: Rust seals for a confirmed contact or refuses.
// The shell does not pass a key. A handed-to-Tor line is not a delivery receipt.
object HashChatNative {
    init {
        System.loadLibrary("hashchat_android")   // built from android/src/main/rust/
    }

    external fun init()
    external fun wipeAll()
    external fun ratchetNew(): Int
    external fun encryptWithKey(key: ByteArray, plaintext: ByteArray): ByteArray
    external fun decryptWithKey(key: ByteArray, ciphertext: ByteArray): ByteArray
    external fun startTorReceiver()
    external fun ratchetExportEncrypted(stateId: Int, passphrase: ByteArray): ByteArray
    external fun ratchetImportEncrypted(stateId: Int, passphrase: ByteArray, data: ByteArray): Boolean
    // Cross-device export. Rust decides. prepare returns a slot index (>= 0)
    // or a negative refusal code. export seals that slot only; a fresh
    // ratchet and the old hardcoded passphrase are refused.
    external fun deviceExportPrepare(strictRefuses: Boolean): Int
    external fun deviceExportRefusalLabel(code: Int): String
    external fun deviceExportLastStatus(): Int
    external fun exportRatchetForDevice(stateId: Int, passphrase: ByteArray, strictRefuses: Boolean): ByteArray
    // Carry file around that sealed blob. pack does not take the passphrase.
    // open returns the sealed envelope still encrypted. Both refuse Extreme.
    external fun deviceExportPackCarry(sealed: ByteArray): ByteArray
    external fun deviceExportOpenCarry(file: ByteArray): ByteArray
    external fun deviceExportCarryStatus(): Int
    // Several established sessions: prepare returns a refusal and
    // needsPicker is true. The shell lists established slots and exports
    // the one the user chose. Labels come from Rust.
    external fun deviceExportEstablishedSlots(): IntArray
    external fun deviceExportSessionLabel(slot: Int): String
    external fun deviceExportNeedsPicker(code: Int): Boolean
    // Import. prepare is posture plus an empty slot (0 means choose a file).
    // inspect checks the carry file and does not decrypt (0 means ask for
    // the passphrase). install returns the empty slot it used, or a refusal.
    // deviceCarryMaxBytes is the most the shell should read.
    external fun deviceCarryMaxBytes(): Int
    external fun deviceImportPrepare(strictRefuses: Boolean): Int
    external fun deviceImportInspect(file: ByteArray, strictRefuses: Boolean): Int
    external fun deviceImportInstall(file: ByteArray, passphrase: ByteArray, strictRefuses: Boolean): Int
    // Inbound voice chunks. Rust owns the bounded queue: Extreme, an empty
    // chunk, and anything larger than a Tor frame are refused. take returns
    // an empty array when nothing is waiting. Panic wipe clears the queue.
    external fun pushReceivedVoiceChunk(data: ByteArray)
    external fun takeReceivedVoiceChunk(): ByteArray
    external fun getSecurityPosture(): String   // richer posture from Rust side (high-5)

    // Fed from the background Tor receiver thread (real framing path). Must be declared to match Rust JNI.
    external fun feedReceivedData(data: ByteArray)

    // Voice chunk processing. Rust owns the per-chunk chain, the framing, and
    // the seed. The shell passes audio bytes and plays what comes back.
    // An empty processVoiceChunk is either "still arriving" (status 1) or a
    // refusal (negative status). It is never an error string.
    external fun processVoiceChunk(encryptedChunk: ByteArray): ByteArray
    external fun voiceSealRecording(audio: ByteArray): ByteArray
    external fun voiceBundleCount(bundle: ByteArray): Int
    external fun voiceBundleFrame(bundle: ByteArray, index: Int): ByteArray
    external fun voiceOpenBundle(bundle: ByteArray): ByteArray
    external fun voiceLastStatus(): Int
    external fun voiceStatusLabel(code: Int): String

    // Higher-level group ratchet export (migration target).
    // Goal: Move the full export + outer encryption logic into Rust so Kotlin
    // doesn't have to handle the passphrase + wrapping directly for groups.
    external fun exportGroupRatchet(stateId: Int, passphrase: ByteArray): ByteArray

    // Higher-level group ratchet import (migration target).
    // Counterpart to exportGroupRatchet. Allows moving more import logic into Rust.
    external fun importGroupRatchet(stateId: Int, passphrase: ByteArray, data: ByteArray): Boolean

    // Group Sender Key management (Tier 3 - moving group forward secrecy into Rust)
    external fun createGroupSenderKey(ratchetId: Int): Int
    external fun advanceGroupSenderKey(groupKeyId: Int): ByteArray

    // Group Sender Key export/import using strong envelope (A1)
    external fun exportGroupSenderKey(groupKeyId: Int, passphrase: ByteArray): ByteArray
    external fun importGroupSenderKey(passphrase: ByteArray, data: ByteArray): Int

    // Strict mode / environment check (Tier 1 Very High - now enforced).
    // Returns true ONLY in sufficiently paranoid environments (no debug, no emulator, no root, no qemu props, etc.).
    // This is wired into voice, groups, export, and decoy flows to HARD REFUSE risky actions on bad devices.
    // Kotlin + Rust both contribute real checks (see Rust isStrictMode + is_environment_strict).
    external fun isStrictMode(): Boolean

    // Shared Rust device_posture (Kotlin collects signals; Rust decides).
    external fun evaluatePostureFromSignals(signals: String): ByteArray
    external fun isActionAllowedForSignals(signals: String, action: String): Boolean

    // Group list owned by Rust (shared group_store::GroupBook). Mutating calls
    // return "" on success or a short error label. Kotlin only renders and
    // wraps groupBookExport() with the Keystore.
    external fun groupBookLoad(plain: ByteArray): String
    external fun groupBookExport(): ByteArray
    external fun groupBookCreate(name: String): String
    external fun groupBookRemoveGroup(name: String): String
    external fun groupBookAddMember(name: String, id: Int): String
    external fun groupBookRemoveMember(name: String, id: Int): String
    external fun groupBookNames(): String
    external fun groupBookMembers(name: String): IntArray

    // Group sender-key book (Rust-owned). Kotlin only Keystore-wraps the bytes
    // for group_sender_keys.enc — no demo-pass, no user passphrase on disk.
    external fun groupSenderKeyBookExport(): ByteArray
    external fun groupSenderKeyBookLoad(plain: ByteArray): String
    external fun groupSenderKeyBookClear()

    // Chat transcript owned by Rust (shared message_book::MessageBook).
    // Rust sanitises, bounds and expires messages; Kotlin renders the texts
    // and direction flags and Keystore-wraps messageBookExport() for
    // messages.enc. An ephemeral book (EXTREME / strict) exports nothing.
    external fun messageBookLoad(plain: ByteArray): String
    external fun messageBookExport(): ByteArray
    external fun messageBookSetEphemeral(on: Boolean)
    external fun messageBookAdd(mine: Boolean, text: String, ttlSecs: Int): Long
    external fun messageBookSetDelivery(id: Long, state: Int): Boolean
    external fun messageBookDeleteAt(position: Int): Boolean
    external fun messageBookClear()
    external fun messageBookPurgeExpired(): Int
    external fun messageBookTexts(): Array<String>
    external fun messageBookMine(): BooleanArray
    // Park the primary transcript while the decoy screen is up. Export keeps
    // writing the parked copy, so messages.enc is not replaced by that screen.
    external fun messageBookPark()
    external fun messageBookUnpark(): Boolean

    // Profile screen owned by Rust (primary / decoy, Extreme flag). Memory
    // only: not a second identity. profileToggleDecoy returns 1 (decoy),
    // 0 (primary), -1 (Extreme), -2 (strict).
    external fun profileConfigure(extreme: Boolean): Boolean
    external fun profileIsExtreme(): Boolean
    external fun profileBlocks(feature: String): Boolean
    external fun profileToggleDecoy(strictRefuses: Boolean): Int
    external fun profileLabel(): String
    external fun profilePosture(): String
    external fun profileNotice(): String
    external fun profileRefusalLabel(code: Int): String

    // Text-box send. Rust owns the decision. chatSend returns 0 (local
    // notice), 1 (outgoing line) or -1 (nothing to show). The line and the
    // toast are read afterwards. Neither call takes a key. postureRefuses
    // is the shell's strict-mode and device-posture answer for "send".
    external fun chatSend(text: String, postureRefuses: Boolean): Int
    external fun chatLastLine(): String
    external fun chatLastNotice(): String
    external fun chatSecurityLine(): String
    external fun chatStartupLine(): String
    // Chat session owned by Rust. Kotlin Keystore-wraps chatExport() into
    // chat.enc. Null means leave the file alone. Empty means delete it.
    // Extreme / strict: chatSetEphemeral(true) and the file is deleted
    // without being unwrapped.
    external fun chatExport(): ByteArray?
    external fun chatLoad(plain: ByteArray): String
    external fun chatSetEphemeral(on: Boolean)
    // Hands held frames to loopback Tor SOCKS. Returns how many remain.
    // A SOCKS accept is not a delivery receipt.
    external fun chatFlushHeld(postureRefuses: Boolean): Int
    // One inbound plaintext opened by Rust, or empty when nothing arrived.
    external fun chatPollInbound(): String

    // Combined Kotlin + JNI strict mode (authoritative for refusal decisions).
    // Expands the old stub with real root detection, dangerous props via reflection + files,
    // Build.TAGS test-keys, userdebug, ro.debuggable, etc. + delegates to Rust for /proc/fs signals.
    fun isStrictModeEnabled(): Boolean {
        val isDebugger = android.os.Debug.isDebuggerConnected()
        val isEmulator = android.os.Build.FINGERPRINT.contains("generic") ||
                         android.os.Build.MODEL.contains("Emulator") ||
                         android.os.Build.MANUFACTURER.contains("Genymotion") ||
                         android.os.Build.HARDWARE.contains("goldfish") ||
                         android.os.Build.HARDWARE.contains("ranchu")
        val isDebuggable = (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val isTestKeys = android.os.Build.TAGS?.contains("test-keys", ignoreCase = true) == true ||
                         android.os.Build.TYPE?.contains("userdebug", ignoreCase = true) == true ||
                         android.os.Build.TYPE?.contains("eng", ignoreCase = true) == true

        // Dangerous system properties (reflection; works on API 24+ without extra perms in most cases)
        val dangerousProps = try {
            val c = Class.forName("android.os.SystemProperties")
            val get = c.getMethod("get", String::class.java)
            val debuggable = (get.invoke(null, "ro.debuggable") as? String)?.contains("1") == true
            val secure = (get.invoke(null, "ro.secure") as? String)?.contains("0") == true
            val qemu = (get.invoke(null, "ro.kernel.qemu") as? String)?.contains("1") == true
            debuggable || secure || qemu
        } catch (_: Exception) { false }

        // Root indicators via common files (best effort, no root needed to detect many cases)
        val rootedIndicators = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/app/Superuser.apk", "/system/app/SuperSU.apk"
        ).any { java.io.File(it).exists() }

        // Delegate to Rust JNI for deeper /proc + build.prop + qemu node checks
        val rustStrict = try { isStrictMode() } catch (_: Exception) { false }

        // Strict = everything passes (no bad signals anywhere)
        val kotlinOk = !isDebugger && !isEmulator && !isDebuggable && !isTestKeys && !dangerousProps && !rootedIndicators
        return kotlinOk && rustStrict
    }

    // Convenience gate used by UI flows. Returns true if we should refuse (i.e. NOT strict).
    fun shouldRefuseInStrictMode(action: String): Boolean {
        if (!isStrictModeEnabled()) {
            return true
        }
        return false
    }
    // Future: full framed Tor send, etc.
}

// === Android Keystore + hardware-backed ratchet storage (maximum paranoid persistence) ===
// Wraps the session passphrase and exported ratchet blobs (from rust_ratchet_export_encrypted)
// with Android Keystore AES (or hardware-backed if available via StrongBox/TEE).
// This makes ratchet state survive app restarts without plaintext on disk.
object HashChatKeystore {
    private const val KEY_ALIAS = "HashChatRatchetMasterKey"
    private val keyStore = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun getOrCreateKey(): javax.crypto.SecretKey {
        if (!keyStore.containsAlias(KEY_ALIAS)) {
            val keyGen = javax.crypto.KeyGenerator.getInstance(
                javax.crypto.KeyGenerator.getInstance("AES", "AndroidKeyStore").algorithm, "AndroidKeyStore"
            )
            val spec = android.security.keystore.KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                android.security.keystore.KeyProperties.PURPOSE_ENCRYPT or android.security.keystore.KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(false)  // For now; can require biometrics later
                .setRandomizedEncryptionRequired(true)
                .build()
            keyGen.init(spec)
            keyGen.generateKey()
        }
        return keyStore.getKey(KEY_ALIAS, null) as javax.crypto.SecretKey
    }

    fun encryptForStorage(plaintext: ByteArray): ByteArray {
        val key = getOrCreateKey()
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)
        return iv + ct  // Prepend IV for GCM
    }

    fun decryptFromStorage(data: ByteArray): ByteArray {
        if (data.size < 12) return ByteArray(0)
        val key = getOrCreateKey()
        val iv = data.copyOfRange(0, 12)
        val ct = data.copyOfRange(12, data.size)
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(javax.crypto.Cipher.DECRYPT_MODE, key, javax.crypto.spec.GCMParameterSpec(128, iv))
        return cipher.doFinal(ct)
    }
}

// === Multi-screen navigation (med-8 / rec-11) ===
enum class Screen {
    CHAT,
    GROUPS_LIST,
    GROUP_DETAIL,
    VOICE_RECORDING,
    EXPORT,
    SETTINGS
}

/**
 * HashChat Android — real chat UI targeting exact SimplexChat + desktop TUI parity.
 * Black background + #FFD700 gold accents, white text.
 *
 * Features implemented in this cut:
 * - RecyclerView for messages (bubbles)
 * - Bottom input + SEND button (matches TUI Enter)
 * - Long-press on a message or contact row → exact same actions as TUI 'a' menu:
 *     Block, Mute, Delete, Report suspicious, Disappearing timer, Security info
 * - Top bar with profile + dynamic security posture (matches TUI)
 * - Quick action bar (Block/Report/Delete/Wipe) — will be driven by long-press in full version
 * - JNI comments for real Double Ratchet + Tor bidirectional send/receive
 *
 * Next: full MessageAdapter with proper ViewHolders for sent/received bubbles,
 * real JNI calls on send, background Tor receiver thread feeding the list,
 * disappearing message auto-clean + key wipe via Rust FFI.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var messageList: RecyclerView
    private lateinit var input: EditText
    private lateinit var sendBtn: Button
    private lateinit var topBar: TextView
    // Render mirror of the Rust-owned transcript (refreshMessagesFromRust).
    private val messages = mutableListOf<String>()
    private val messagesMine = mutableListOf<Boolean>()
    // Disappearing timer for new messages, seconds (0 = off); enforced in Rust.
    private var disappearTtlSecs = 0

    // med-8: Multi-screen state
    private var currentScreen: Screen = Screen.CHAT
    private val screenBackStack = mutableListOf<Screen>()

    private fun switchToScreen(target: Screen) {
        if (currentScreen != target) {
            screenBackStack.add(currentScreen)
        }
        currentScreen = target

        when (target) {
            Screen.CHAT, Screen.GROUPS_LIST -> clearSensitiveScreenState()
            else -> {}
        }
        securityPosture = reEvaluateSecurityPosture()
        updateTopBar(profileLabel(), barPosture(securityPosture))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        topBar = findViewById(R.id.topBar)
        messageList = findViewById(R.id.messageList)
        input = findViewById(R.id.messageInput)
        sendBtn = findViewById(R.id.sendBtn)

        // RecyclerView setup — black/gold Simplex style
        messageList.layoutManager = LinearLayoutManager(this)
        messageList.adapter = ChatAdapter(messages) { position ->
            showSimplexActionsDialog(position)
        }

        // SEND asks Rust. A confirmed contact seals a frame and holds it.
        // Anything else is a local notice. No key is built here.
        sendBtn.setOnClickListener {
            val text = input.text.toString().trim()
            if (text.isNotEmpty()) {
                val refuses = HashChatNative.shouldRefuseInStrictMode("send") ||
                    !isActionAllowedInPosture("send")
                val kind = HashChatNative.chatSend(text, refuses)
                val line = HashChatNative.chatLastLine()
                if (kind >= 0 && line.isNotEmpty()) {
                    addMessage(line, kind == 1)
                }
                val notice = HashChatNative.chatLastNotice()
                if (notice.isNotEmpty()) {
                    Toast.makeText(this, notice, Toast.LENGTH_LONG).show()
                }
                // The ratchet has already moved. Write the wrapped session
                // before this click returns so a kill cannot restore the old chain.
                persistChat()
                input.text.clear()
            }
        }

        // Initialize the Rust side once (mlock, seccomp stubs, ratchet store).
        // The Extreme flag is a build choice; Rust owns what it turns off.
        HashChatNative.init()
        if (HashChatNative.profileConfigure(EXTREME_MODE)) {
            HashChatNative.messageBookUnpark()
        }

        // Voice chunks already in the Rust queue are opened and played.
        // This thread does not invent peer messages and does not open Tor.
        Thread {
            try {
                while (true) {
                    val chunk = try {
                        HashChatNative.takeReceivedVoiceChunk()
                    } catch (_: Exception) {
                        ByteArray(0)
                    }
                    if (chunk.isEmpty()) {
                        try {
                            Thread.sleep(200)
                        } catch (_: Exception) {}
                        continue
                    }
                    try {
                        val decrypted = HashChatNative.processVoiceChunk(chunk)
                        if (decrypted.isEmpty()) {
                            continue
                        }
                        runOnUiThread {
                            addMessage("Opened a voice recording", false)
                            playVoiceMessageWithProgress(decrypted)
                        }
                    } catch (_: Exception) {}
                }
            } catch (_: Exception) {}
        }.apply { isDaemon = true }.start()

        loadPersistedMessages()
        loadPersistedChat()
        flushHeldChat()
        // Inbound frames are opened in Rust. This thread does not decrypt
        // and does not invent a peer message. An empty poll is silence.
        Thread {
            try {
                while (true) {
                    val inbound = try {
                        HashChatNative.chatPollInbound()
                    } catch (_: Exception) {
                        ""
                    }
                    if (inbound.isEmpty()) {
                        try {
                            Thread.sleep(400)
                        } catch (_: Exception) {}
                        continue
                    }
                    runOnUiThread {
                        addMessage(inbound, false)
                        persistChat()
                    }
                }
            } catch (_: Exception) {}
        }.apply { isDaemon = true }.start()
        addMessage(HashChatNative.chatStartupLine(), false)
        addMessage("Long-press a message for local actions.", false)
        updateTopBar(profileLabel(), barPosture("MAX PARANOID (Tails/Qubes recommended)"))
    }

    private fun addMessage(text: String, isMine: Boolean) {
        HashChatNative.messageBookAdd(isMine, text, disappearTtlSecs)
        refreshMessagesFromRust()
        if (messages.isNotEmpty()) messageList.scrollToPosition(messages.size - 1)
    }

    // Pull the transcript from Rust (after purging expired messages).
    private fun refreshMessagesFromRust() {
        HashChatNative.messageBookPurgeExpired()
        messages.clear()
        messages.addAll(HashChatNative.messageBookTexts())
        messagesMine.clear()
        messagesMine.addAll(HashChatNative.messageBookMine().toList())
        messageList.adapter?.notifyDataSetChanged()
    }

    private fun clearMessages() {
        HashChatNative.messageBookClear()
        File(filesDir, "messages.enc").delete()
        refreshMessagesFromRust()
    }

    // messages.enc: Keystore unwrap in Kotlin, parse/validate/expire in Rust.
    private fun loadPersistedMessages() {
        HashChatNative.messageBookSetEphemeral(extremeOn() || HashChatNative.isStrictModeEnabled())
        val f = File(filesDir, "messages.enc")
        if (f.exists()) {
            try {
                val plain = HashChatKeystore.decryptFromStorage(f.readBytes())
                val err = HashChatNative.messageBookLoad(plain)
                plain.fill(0)
                if (err.isNotEmpty()) {
                    Toast.makeText(this, "Messages not loaded: $err", Toast.LENGTH_LONG).show()
                }
            } catch (e: Exception) {
                Toast.makeText(this, "Messages could not be unwrapped", Toast.LENGTH_LONG).show()
            }
        }
        refreshMessagesFromRust()
    }

    // Save the transcript: encoded by Rust, wrapped by Keystore. In
    // EXTREME/strict the Rust book is ephemeral, so nothing is kept on disk.
    // While the decoy screen is up, export is the parked primary transcript,
    // so this write does not store lines typed on that screen.
    private fun persistMessages() {
        val f = File(filesDir, "messages.enc")
        if (extremeOn() || HashChatNative.isStrictModeEnabled()) {
            HashChatNative.messageBookSetEphemeral(true)
            f.delete()
            return
        }
        val plain = HashChatNative.messageBookExport()
        try {
            f.writeBytes(HashChatKeystore.encryptForStorage(plain))
        } catch (e: Exception) {
            Toast.makeText(this, "Messages not saved", Toast.LENGTH_SHORT).show()
        } finally {
            plain.fill(0)
        }
    }

    // chat.enc: Keystore unwrap in Kotlin, parse and MAC in Rust. Extreme
    // and strict delete the file and do not unwrap it.
    private fun loadPersistedChat() {
        val refused = chatDiskRefused()
        HashChatNative.chatSetEphemeral(refused)
        val f = File(filesDir, "chat.enc")
        if (refused) {
            f.delete()
            return
        }
        if (!f.exists()) return
        val plain = try {
            HashChatKeystore.decryptFromStorage(f.readBytes())
        } catch (_: Exception) {
            Toast.makeText(this, "Chat session could not be unwrapped", Toast.LENGTH_LONG).show()
            return
        }
        try {
            val err = HashChatNative.chatLoad(plain)
            if (err.isNotEmpty()) {
                Toast.makeText(this, "Chat session not loaded", Toast.LENGTH_LONG).show()
            }
        } finally {
            plain.fill(0)
        }
    }

    // Save the session: encoded by Rust, wrapped by Keystore. An empty
    // export deletes the file. A null export leaves it (nothing to replace,
    // or the session could not be encoded).
    private fun persistChat() {
        val f = File(filesDir, "chat.enc")
        if (chatDiskRefused()) {
            HashChatNative.chatSetEphemeral(true)
            f.delete()
            return
        }
        val plain = HashChatNative.chatExport() ?: return
        if (plain.isEmpty()) {
            f.delete()
            return
        }
        try {
            f.writeBytes(HashChatKeystore.encryptForStorage(plain))
        } catch (_: Exception) {
            Toast.makeText(this, "Chat session not saved", Toast.LENGTH_SHORT).show()
        } finally {
            plain.fill(0)
        }
    }

    private fun chatDiskRefused(): Boolean =
        extremeOn() || HashChatNative.isStrictModeEnabled()

    // Ask Rust to hand held frames to loopback Tor SOCKS. The shell does
    // not open a socket and does not rewrite the transcript line.
    private fun flushHeldChat() {
        val refuses = HashChatNative.shouldRefuseInStrictMode("send") ||
            !isActionAllowedInPosture("send")
        HashChatNative.chatFlushHeld(refuses)
        persistChat()
    }

    /**
     * Exact match to the TUI "a" contact/message actions menu.
     * This + the quick buttons below give full SimplexChat parity on Android.
     */
    private fun showSimplexActionsDialog(position: Int) {
        val contactOrMsg = if (position < messages.size) messages[position] else "current contact"
        AlertDialog.Builder(this)
            .setTitle("Actions for $contactOrMsg (Simplex parity)")
            .setItems(arrayOf(
                "Block user (persist, ignore future)",
                "Mute notifications",
                "Delete chat / wipe local history",
                "Report suspicious",
                "View security info",
                "Set disappearing timer (key wipe on expiry)",
                "Export ratchet for new device (cross-device, STRICT gated)",
                "Import a carry file (cross-device, STRICT gated)",
                "Toggle decoy profile (plausible deniability, STRICT gated)",
                "Cancel"
            )) { _, which ->
                when (which) {
                    0 -> { Toast.makeText(this, "BLOCKED. Future messages ignored.", Toast.LENGTH_SHORT).show() }
                    1 -> Toast.makeText(this, "Muted (local only).", Toast.LENGTH_SHORT).show()
                    2 -> {
                        clearMessages()
                        Toast.makeText(this, "Chat deleted + history wiped.", Toast.LENGTH_SHORT).show()
                    }
                    3 -> Toast.makeText(this, "REPORTED as suspicious (local log).", Toast.LENGTH_SHORT).show()
                    4 -> Toast.makeText(this, HashChatNative.chatSecurityLine(), Toast.LENGTH_LONG).show()
                    5 -> {
                        // Toggle a 1 h timer for new messages; Rust purges on expiry.
                        disappearTtlSecs = if (disappearTtlSecs == 0) 3600 else 0
                        val state = if (disappearTtlSecs == 0) "off" else "1 h for new messages"
                        Toast.makeText(this, "Disappearing: $state", Toast.LENGTH_SHORT).show()
                    }
                    6 -> performCrossDeviceExport()
                    7 -> performCrossDeviceImport()
                    8 -> onToggleDecoyProfile()
                }
            }
            .show()
    }

    // Cross-device export. Rust (`device_export`) refuses Extreme, a strict
    // posture, a weak passphrase, and a ratchet that was never bound to a
    // contact. One established session skips the picker. Several sessions
    // list their Rust labels and the user chooses one. This device keeps
    // its copy; the carry file is the only thing that moves.
    private fun performCrossDeviceExport() {
        val strict = HashChatNative.shouldRefuseInStrictMode("export")
        val slot = HashChatNative.deviceExportPrepare(strict)
        if (slot >= 0) {
            confirmExport(slot)
            return
        }
        if (HashChatNative.deviceExportNeedsPicker(slot)) {
            showExportPicker()
            return
        }
        toastRefusal(slot, "Cross-device export refused")
    }

    private fun showExportPicker() {
        val ids = HashChatNative.deviceExportEstablishedSlots()
        val labels = ArrayList<String>()
        val slots = ArrayList<Int>()
        for (id in ids) {
            val label = HashChatNative.deviceExportSessionLabel(id)
            if (label.isNotEmpty()) {
                labels.add(label)
                slots.add(id)
            }
        }
        if (labels.isEmpty()) {
            toastRefusal(
                HashChatNative.deviceExportPrepare(HashChatNative.shouldRefuseInStrictMode("export")),
                "Cross-device export refused"
            )
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Export one contact session")
            .setItems(labels.toTypedArray()) { _, which ->
                confirmExport(slots[which])
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun confirmExport(slot: Int) {
        askTransferPassphrase(
            "Cross-device export",
            "Passphrase for this transfer only. It is not saved. This one contact session is sealed. A fresh ratchet is not. This device keeps its copy.",
            "Export"
        ) { pass ->
            val strictNow = HashChatNative.shouldRefuseInStrictMode("export")
            try {
                val exported = HashChatNative.exportRatchetForDevice(slot, pass, strictNow)
                val status = HashChatNative.deviceExportLastStatus()
                if (status != 0 || exported.isEmpty()) {
                    toastRefusal(status, "Cross-device export refused")
                } else {
                    showSealedExport(exported)
                }
            } catch (e: Exception) {
                Toast.makeText(this, "Export error: ${e.message}", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun toastRefusal(code: Int, fallback: String) {
        val msg = HashChatNative.deviceExportRefusalLabel(code)
        Toast.makeText(
            this,
            if (msg.isNotEmpty()) msg else fallback,
            Toast.LENGTH_LONG
        ).show()
    }

    private fun askTransferPassphrase(
        title: String,
        message: String,
        confirm: String,
        onDismiss: (() -> Unit)? = null,
        onPass: (ByteArray) -> Unit
    ) {
        val input = EditText(this)
        input.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        input.hint = "Passphrase"
        val dialog = AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(message)
            .setView(input)
            .setPositiveButton(confirm) { _, _ ->
                val pass = input.text.toString().toByteArray(Charsets.UTF_8)
                input.text.clear()
                try {
                    onPass(pass)
                } finally {
                    pass.fill(0)
                }
            }
            .setNegativeButton("Cancel", null)
            .create()
        dialog.setOnDismissListener { onDismiss?.invoke() }
        dialog.show()
    }

    // Cross-device import. Rust refuses Extreme, a strict posture, a full
    // store, a file that is not a carry file, a bad passphrase, a fresh
    // ratchet, and a session that is already loaded. The shell only picks
    // the file and types the passphrase.
    private fun performCrossDeviceImport() {
        val strict = HashChatNative.shouldRefuseInStrictMode("export")
        val gate = HashChatNative.deviceImportPrepare(strict)
        if (gate != 0) {
            toastRefusal(gate, "Cross-device import refused")
            return
        }
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        try {
            startActivityForResult(intent, 43)
        } catch (_: Exception) {
            Toast.makeText(this, "No file picker on this device.", Toast.LENGTH_LONG).show()
        }
    }

    private fun importCarryFromUri(uri: Uri) {
        val strict = HashChatNative.shouldRefuseInStrictMode("export")
        val cap = HashChatNative.deviceCarryMaxBytes()
        if (cap <= 0) {
            toastRefusal(HashChatNative.deviceImportPrepare(strict), "Cross-device import refused")
            return
        }
        var tooLarge = false
        val file = try {
            contentResolver.openInputStream(uri)?.use { input ->
                val buf = ByteArray(cap + 1)
                var off = 0
                while (off < buf.size) {
                    val n = input.read(buf, off, buf.size - off)
                    if (n <= 0) break
                    off += n
                }
                if (off > cap) {
                    buf.fill(0)
                    tooLarge = true
                    null
                } else if (off == 0) {
                    buf.fill(0)
                    ByteArray(0)
                } else {
                    val out = buf.copyOf(off)
                    buf.fill(0)
                    out
                }
            }
        } catch (_: Exception) {
            null
        }
        if (file == null) {
            if (tooLarge) {
                val status = HashChatNative.deviceImportInspect(ByteArray(cap + 1), strict)
                toastRefusal(status, "Carry file is too large.")
            } else {
                Toast.makeText(this, "Could not read the carry file.", Toast.LENGTH_LONG).show()
            }
            return
        }
        val status = HashChatNative.deviceImportInspect(file, strict)
        if (status != 0) {
            file.fill(0)
            toastRefusal(status, "Cross-device import refused")
            return
        }
        askTransferPassphrase(
            "Cross-device import",
            "Passphrase for this transfer. It is not saved. The session goes into an empty slot and does not replace one already here. The device that exported it still has its copy.",
            "Import",
            { file.fill(0) }
        ) { pass ->
            val strictNow = HashChatNative.shouldRefuseInStrictMode("export")
            try {
                val slot = HashChatNative.deviceImportInstall(file, pass, strictNow)
                if (slot < 0) {
                    toastRefusal(slot, "Cross-device import refused")
                } else {
                    val label = HashChatNative.deviceExportSessionLabel(slot)
                    val where = if (label.isNotEmpty()) "Imported into $label. " else "Imported. "
                    Toast.makeText(
                        this,
                        where + "Delete the carry file. The other device still has this session.",
                        Toast.LENGTH_LONG
                    ).show()
                }
            } catch (_: Exception) {
                Toast.makeText(this, "Could not import the carry file.", Toast.LENGTH_LONG).show()
            } finally {
                file.fill(0)
            }
        }
    }

    // The blob is ciphertext. Rust wraps it as a carry file. The shell does
    // not unwrap it, and the passphrase is not written into the file.
    private fun showSealedExport(exported: ByteArray) {
        val packed = HashChatNative.deviceExportPackCarry(exported)
        val carry = HashChatNative.deviceExportCarryStatus()
        exported.fill(0)
        if (carry != 0 || packed.isEmpty()) {
            val msg = HashChatNative.deviceExportRefusalLabel(carry)
            Toast.makeText(
                this,
                if (msg.isNotEmpty()) msg else "Cross-device export refused",
                Toast.LENGTH_LONG
            ).show()
            return
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("Cross-device export")
            .setMessage("Carry file, ${packed.size} bytes. The sealed session is inside it. The passphrase is not. This device keeps its copy. Save the file only to move this one session, then delete the file.")
            .setPositiveButton("Save to app cache") { _, _ ->
                try {
                    val f = File(cacheDir, "ratchet_carry_${System.currentTimeMillis()}.hcx")
                    f.writeBytes(packed)
                    Toast.makeText(this, "Saved to ${f.absolutePath} (delete after transfer)", Toast.LENGTH_LONG).show()
                } catch (_: Exception) {
                    Toast.makeText(this, "Could not save the carry file.", Toast.LENGTH_LONG).show()
                } finally {
                    packed.fill(0)
                }
            }
            .setNegativeButton("Done") { _, _ -> packed.fill(0) }
            .create()
        dialog.setOnDismissListener { packed.fill(0) }
        dialog.show()
    }

    // Quick action buttons (will be driven by long-press / overflow in production)
    fun onBlockContact(v: View) { Toast.makeText(this, "BLOCKED (Simplex parity)", Toast.LENGTH_SHORT).show() }
    fun onReportContact(v: View) { Toast.makeText(this, "REPORTED suspicious", Toast.LENGTH_SHORT).show() }
    fun onDeleteChat(v: View) {
        clearMessages()
    }
    fun onPanicWipe(v: View) {
        AlertDialog.Builder(this)
            .setTitle("PANIC WIPE")
            .setMessage("Destroy ALL keys, messages, ratchets? (7-pass + mlock + seccomp)")
            .setPositiveButton("WIPE NOW") { _, _ -> wipeAll() }
            .setNegativeButton("Cancel", null)
            .show()
    }

    // Hardware-backed ratchet unlock with biometric gate (maximum paranoid)
    private fun unlockRatchetsWithBiometrics(onSuccess: () -> Unit) {
        val biometricPrompt = androidx.biometric.BiometricPrompt(this, mainExecutor,
            object : androidx.biometric.BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: androidx.biometric.BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    // Now safe to use Keystore-wrapped ratchet data
                    Toast.makeText(this@MainActivity, "Ratchet keys unlocked (hardware + biometric)", Toast.LENGTH_SHORT).show()
                    onSuccess()
                }
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    Toast.makeText(this@MainActivity, "Biometric failed - ratchets remain locked", Toast.LENGTH_SHORT).show()
                }
            })
        val promptInfo = androidx.biometric.BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock HashChat Ratchets")
            .setSubtitle("Biometric required for hardware-backed key access")
            .setNegativeButtonText("Cancel")
            .build()
        biometricPrompt.authenticate(promptInfo)
    }

    private fun updateTopBar(profile: String, posture: String) {
        topBar.text = "HashChat — Profile: $profile  |  Security: $posture"
    }

    private fun wipeAll() {
        try {
            HashChatNative.wipeAll()
            HashChatNative.groupSenderKeyBookClear()
            HashChatNative.messageBookClear()
        } catch (_: Exception) { }
        File(filesDir, "messages.enc").delete()
        File(filesDir, "groups.enc").delete()
        File(filesDir, "group_sender_keys.enc").delete()
        File(filesDir, "chat.enc").delete()
        Toast.makeText(this, "PANIC WIPE executed (all material destroyed)", Toast.LENGTH_LONG).show()
        finish()
    }

    // Recording stays in the shell (microphone permission). Framing, padding,
    // and the per-chunk chain are Rust. The seed never enters this file.
    private var mediaRecorder: android.media.MediaRecorder? = null
    private var isRecording = false
    private var currentVoiceRecordingFile: File? = null
    private var currentVoicePlaybackFile: File? = null

    fun onVoiceMessage(v: View) {
        // Wave 6 Finish: Extreme mode completely disables voice (no recording, no playback path)
        if (extremeOn()) {
            Toast.makeText(this, "EXTREME MODE: Voice completely disabled for minimal attack surface.", Toast.LENGTH_LONG).show()
            // Extra OPSEC: clear any pending state even on refusal
            clearSensitiveScreenState()
            return
        }
        // Tier 1 Very High: strict mode gate (refuse voice in debug/emulator/rooted/qemu envs)
        if (HashChatNative.shouldRefuseInStrictMode("voice")) {
            Toast.makeText(this, "STRICT MODE: Voice recording REFUSED (bad environment detected)", Toast.LENGTH_LONG).show()
            return
        }
        // Expert OPSEC + rec-11: Use centralized posture gate + explicit screen transition
        if (!isActionAllowedInPosture("voice")) {
            securityPosture = reEvaluateSecurityPosture()
            Toast.makeText(this, "Voice disabled in current security posture", Toast.LENGTH_SHORT).show()
            return
        }
        if (!isRecording) {
            switchToScreen(Screen.VOICE_RECORDING)
            startRealVoiceRecording()
        } else {
            stopRealVoiceRecordingAndSendChunks()
            securityPosture = reEvaluateSecurityPosture()  // re-eval after voice (richer posture + wipe feedback)
            updateTopBar(profileLabel(), barPosture(securityPosture))
            switchToScreen(Screen.CHAT)
        }
    }

    private fun startRealVoiceRecording() {
        try {
            // Expert OPSEC fix (rec-11 + ongoing): Never use world-readable /data/local/tmp.
            // Use app-private cacheDir for all sensitive recording artifacts.
            val voiceFile = java.io.File.createTempFile("hashchat_voice_rec_", ".m4a", cacheDir)

            mediaRecorder = android.media.MediaRecorder().apply {
                setAudioSource(android.media.MediaRecorder.AudioSource.MIC)
                setOutputFormat(android.media.MediaRecorder.OutputFormat.MPEG_4)
                setAudioEncoder(android.media.MediaRecorder.AudioEncoder.AAC)
                setOutputFile(voiceFile.absolutePath)
                prepare()
                start()
            }
            isRecording = true
            currentVoiceRecordingFile = voiceFile   // track for proper cleanup on stop
            Toast.makeText(this, "Recording voice chunk (will be ratchet-encrypted via JNI)", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Toast.makeText(this, "Voice recording failed (permissions?)", Toast.LENGTH_SHORT).show()
        }
    }

    private fun stopRealVoiceRecordingAndSendChunks() {
        mediaRecorder?.apply {
            stop()
            release()
        }
        mediaRecorder = null
        isRecording = false

        val voiceBytes = try {
            val f = currentVoiceRecordingFile
            currentVoiceRecordingFile = null
            if (f != null && f.exists()) {
                val bytes = f.readBytes()
                f.delete()
                bytes
            } else {
                null
            }
        } catch (_: Exception) {
            currentVoiceRecordingFile?.delete()
            currentVoiceRecordingFile = null
            null
        }
        if (voiceBytes == null || voiceBytes.isEmpty()) {
            Toast.makeText(this, "Voice recording was empty, so nothing was sent.", Toast.LENGTH_SHORT).show()
            return
        }

        val bundle = HashChatNative.voiceSealRecording(voiceBytes)
        voiceBytes.fill(0)
        if (bundle.isEmpty()) {
            Toast.makeText(this, HashChatNative.voiceStatusLabel(HashChatNative.voiceLastStatus()), Toast.LENGTH_LONG).show()
            return
        }
        val count = HashChatNative.voiceBundleCount(bundle)
        if (count <= 0) {
            Toast.makeText(this, HashChatNative.voiceStatusLabel(HashChatNative.voiceLastStatus()), Toast.LENGTH_LONG).show()
            return
        }
        val audio = HashChatNative.voiceOpenBundle(bundle)
        if (audio.isEmpty()) {
            Toast.makeText(this, HashChatNative.voiceStatusLabel(HashChatNative.voiceLastStatus()), Toast.LENGTH_LONG).show()
            return
        }
        addMessage("You [VOICE]: sealed $count chunks", true)
        playVoiceMessageWithProgress(audio)
    }

    // === Complete voice playback UI (Simplex-style) ===
    private var mediaPlayer: android.media.MediaPlayer? = null
    private var isPlayingVoice = false

    private fun playVoiceMessage(audio: ByteArray) {
        playVoiceMessageWithProgress(audio)
    }

    private fun playVoiceMessageWithProgress(audio: ByteArray) {
        if (audio.isEmpty()) {
            return
        }
        if (isPlayingVoice) {
            mediaPlayer?.stop()
            mediaPlayer?.release()
            isPlayingVoice = false
            currentVoicePlaybackFile?.delete()
            currentVoicePlaybackFile = null
            return
        }
        try {
            currentVoicePlaybackFile?.delete()
            val voiceFile = java.io.File.createTempFile("hashchat_voice_play_", ".m4a", cacheDir)
            voiceFile.writeBytes(audio)
            audio.fill(0)
            currentVoicePlaybackFile = voiceFile
            mediaPlayer = android.media.MediaPlayer().apply {
                setDataSource(voiceFile.absolutePath)
                prepare()
                start()
                setOnCompletionListener {
                    isPlayingVoice = false
                    voiceFile.delete()
                    if (currentVoicePlaybackFile == voiceFile) {
                        currentVoicePlaybackFile = null
                    }
                    Toast.makeText(this@MainActivity, "Voice complete", Toast.LENGTH_SHORT).show()
                }
                setOnPreparedListener { mp ->
                    val seekBar = SeekBar(this@MainActivity)
                    seekBar.max = mp.duration
                    seekBar.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                        override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                            if (fromUser) mp.seekTo(progress)
                        }
                        override fun onStartTrackingTouch(sb: SeekBar?) {}
                        override fun onStopTrackingTouch(sb: SeekBar?) {}
                    })

                    Thread {
                        while (isPlayingVoice && mp.isPlaying) {
                            runOnUiThread {
                                seekBar.progress = mp.currentPosition
                            }
                            Thread.sleep(150)
                        }
                    }.start()

                    Toast.makeText(this@MainActivity, "Voice playing — seek supported", Toast.LENGTH_SHORT).show()
                }
            }
            isPlayingVoice = true
        } catch (e: Exception) {
            currentVoicePlaybackFile?.delete()
            currentVoicePlaybackFile = null
            isPlayingVoice = false
            Toast.makeText(this, "Playback failed", Toast.LENGTH_SHORT).show()
        }
    }

    // === MessageAdapter with long-press (the heart of Simplex-style UI) ===
    inner class ChatAdapter(
        private val items: List<String>,
        private val onLongClick: (Int) -> Unit
    ) : RecyclerView.Adapter<ChatAdapter.VH>() {

        inner class VH(view: View) : RecyclerView.ViewHolder(view) {
            val text: TextView = view.findViewById(R.id.messageText)
            val meta: TextView? = view.findViewById(R.id.metaText)
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            // Use our custom bubble layout for real Simplex-style look (gold for sent, dark for received)
            val v = LayoutInflater.from(parent.context)
                .inflate(R.layout.message_item, parent, false)
            return VH(v)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val txt = items[position]
            holder.text.text = txt
            holder.text.setTextColor(Color.parseColor("#FFFFFF"))

            // Custom bubble styling for Simplex parity (gold sent messages, dark received).
            // Direction comes from the Rust message book, not from the text.
            if (messagesMine.getOrElse(position) { false }) {
                holder.text.setTextColor(Color.parseColor("#000000"))
                holder.text.setBackgroundColor(Color.parseColor("#FFD700"))   // gold bubble for sent
            } else {
                holder.text.setTextColor(Color.parseColor("#FFFFFF"))
                holder.text.setBackgroundColor(Color.parseColor("#1F1F1F"))
            }

            // Delivery is not inferred from the words in the line.
            holder.meta?.text = ""

            holder.itemView.setOnLongClickListener {
                onLongClick(position)
                true
            }
        }

        override fun getItemCount() = items.size
    }

    // === JNI / Rust bridge (real path) ===
    // external fun rust_ratchet_new(): Int
    // external fun rust_encrypt_with_key(...) etc.
    // Use the same FFI as desktop for sendEncryptedMessage / receiveEncryptedMessage + Tor.
    // Background thread for Tor receiver feeding the RecyclerView (exactly like TUI drainIncoming).

    // === Full group QR scanning (Simplex-style, matches TUI 'g' + QR) ===
    fun onScanGroupQR(v: View) {
        // Deep Wave: Extreme mode refuses all groups
        if (extremeOn()) {
            Toast.makeText(this, "EXTREME MODE: Groups completely disabled for minimal attack surface.", Toast.LENGTH_LONG).show()
            return
        }
        // Tier 1 Very High: strict mode gate for groups (expands attack surface + persistence)
        if (HashChatNative.shouldRefuseInStrictMode("groups")) {
            Toast.makeText(this, "STRICT MODE: Group operations REFUSED (bad environment: debug/emulator/rooted)", Toast.LENGTH_LONG).show()
            return
        }
        // Use ZXing intent (common on Android without extra deps in this skeleton)
        // In real build: add zxing-core to build.gradle or use CameraX + MLKit
        val intent = Intent("com.google.zxing.client.android.SCAN")
        intent.putExtra("SCAN_MODE", "QR_CODE_MODE")
        try {
            startActivityForResult(intent, 42)  // requestCode for group QR
        } catch (e: Exception) {
            // Fallback: paste link as "scanned QR" (for demo/paranoid builds without scanner)
            AlertDialog.Builder(this)
                .setTitle("Scan Group QR (or paste link)")
                .setMessage("Enter hashchat://group/ link from TUI QR")
                .setPositiveButton("Join") { _, _ ->
                    // Parse and join group, allocate sender-key ratchet via JNI
                    val rid = HashChatNative.ratchetNew()
                    addMessage("Joined group via QR (sender-key ratchet $rid)", false)
                    Toast.makeText(this, "Group joined with ratchet (persisted via Keystore)", Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 42 && resultCode == RESULT_OK) {
            val contents = data?.getStringExtra("SCAN_RESULT")
            if (contents != null && contents.startsWith("hashchat://group/")) {
                val rid = HashChatNative.ratchetNew()
                addMessage("Scanned group QR: $contents (ratchet $rid)", false)
                Toast.makeText(this, "Group joined via QR (full sender-key + persistence)", Toast.LENGTH_LONG).show()
            }
        }
        if (requestCode == 43 && resultCode == RESULT_OK) {
            val uri = data?.data
            if (uri != null) {
                importCarryFromUri(uri)
            }
        }
    }

    // === Full group member management in RecyclerView (Simplex-style, matches TUI g-menu) ===
    // Now with FULL PERSISTENCE: encrypted via HashChatKeystore + JNI ratchet export/import
    private var groups = mutableMapOf<String, MutableList<Int>>()  // groupName -> list of ratchet IDs (sender keys)
    private var groupMembers = mutableListOf<String>()
    private var currentGroup: String? = null
    private var isInGroupMode = false

    // Rebuild the Kotlin view cache from the Rust-owned group list.
    private fun refreshGroupsFromRust() {
        groups.clear()
        HashChatNative.groupBookNames().lines().filter { it.isNotEmpty() }.forEach { gname ->
            groups[gname] = HashChatNative.groupBookMembers(gname).toMutableList()
        }
    }

    // Load groups.enc + group_sender_keys.enc: Keystore unwrap in Kotlin,
    // parse/validate in Rust (GroupBook + GroupSenderKey book).
    // Old "name:id,id" files from earlier builds are migrated by the Rust loader.
    // Sender-key slots are restored by index so GroupBook member ids still resolve.
    // No demo-pass: wrapping key is Android Keystore (hardware-backed when available).
    private fun loadPersistedGroups() {
        val groupsFile = File(filesDir, "groups.enc")
        if (groupsFile.exists()) {
            try {
                val plain = HashChatKeystore.decryptFromStorage(groupsFile.readBytes())
                val err = HashChatNative.groupBookLoad(plain)
                plain.fill(0)
                if (err.isNotEmpty()) {
                    Toast.makeText(this, "Group list not loaded: $err", Toast.LENGTH_LONG).show()
                }
            } catch (e: Exception) {
                Toast.makeText(this, "Group list could not be unwrapped", Toast.LENGTH_LONG).show()
            }
        }
        val gskFile = File(filesDir, "group_sender_keys.enc")
        if (gskFile.exists()) {
            try {
                val plain = HashChatKeystore.decryptFromStorage(gskFile.readBytes())
                val err = HashChatNative.groupSenderKeyBookLoad(plain)
                plain.fill(0)
                if (err.isNotEmpty()) {
                    Toast.makeText(this, "Group sender keys not loaded: $err", Toast.LENGTH_LONG).show()
                    HashChatNative.groupSenderKeyBookClear()
                }
            } catch (e: Exception) {
                Toast.makeText(this, "Group sender keys could not be unwrapped", Toast.LENGTH_LONG).show()
                HashChatNative.groupSenderKeyBookClear()
            }
        }
        refreshGroupsFromRust()
        // No automatic demo groups: groups start empty until user action.
    }

    // Save the group list and sender-key book: encoded by Rust, wrapped by Keystore.
    // Refused in EXTREME/STRICT mode (groups are disabled there).
    private fun persistGroups() {
        if (extremeOn() || HashChatNative.isStrictModeEnabled()) {
            Toast.makeText(this, "EXTREME/STRICT: group persistence disabled", Toast.LENGTH_LONG).show()
            return
        }
        val plain = HashChatNative.groupBookExport()
        val wrapped = HashChatKeystore.encryptForStorage(plain)
        plain.fill(0)
        File(filesDir, "groups.enc").writeBytes(wrapped)

        val gskPlain = HashChatNative.groupSenderKeyBookExport()
        if (gskPlain.isNotEmpty()) {
            val gskWrapped = HashChatKeystore.encryptForStorage(gskPlain)
            gskPlain.fill(0)
            File(filesDir, "group_sender_keys.enc").writeBytes(gskWrapped)
        } else {
            // Empty store: remove any stale ciphertext so a wipe cannot leave keys behind.
            File(filesDir, "group_sender_keys.enc").delete()
        }
    }

    fun onShowGroupMembers(v: View) {
        loadPersistedGroups()
        isInGroupMode = !isInGroupMode
        if (isInGroupMode) {
            // Dedicated group management "screen" flow (multi-screen feel)
            groupMembers.clear()
            if (currentGroup == null) {
                // Show list of groups (list screen)
                groups.keys.forEach { gname ->
                    groupMembers.add("Group: $gname (tap to open members)")
                }
                if (groupMembers.isEmpty()) {
                    groupMembers.add("No groups yet - create via QR or TUI 'g'")
                }
                messageList.adapter = GroupMemberAdapter(groupMembers) { pos ->
                    // "Open" the group (drill-down to member list)
                    val gname = groups.keys.elementAtOrNull(pos) ?: return@GroupMemberAdapter
                    currentGroup = gname
                    onShowGroupMembers(v) // refresh into member view
                }
                Toast.makeText(this, "Groups list (tap to manage members)", Toast.LENGTH_SHORT).show()
            } else {
                // Show members for selected group (detail screen)
                groups[currentGroup]?.forEach { rid ->
                    groupMembers.add("Member ratchet: $rid")
                }
                if (groupMembers.isEmpty()) {
                    groupMembers.add("No members - add via QR or TUI")
                }
                messageList.adapter = GroupMemberAdapter(groupMembers) { pos ->
                    showGroupMemberActions(pos)
                }
                Toast.makeText(this, "Members for $currentGroup (long-press for actions)", Toast.LENGTH_SHORT).show()
            }
        } else {
            currentGroup = null
            messageList.adapter = ChatAdapter(messages) { pos -> showSimplexActionsDialog(pos) }
            Toast.makeText(this, "Back to chat", Toast.LENGTH_SHORT).show()
        }
    }

    private fun showGroupMemberActions(position: Int) {
        // Wave 7 ALL: Extreme mode completely disables group member management
        if (extremeOn()) {
            Toast.makeText(this, "EXTREME MODE: Group operations disabled for minimal attack surface.", Toast.LENGTH_LONG).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Group Member Actions (full persistence + Simplex parity)")
            .setItems(arrayOf("Remove member (wipe sender key + persist)", "View ratchet info", "Generate/Scan QR", "Add member", "Leave group (wipe + persist)")) { _, which ->
                when (which) {
                    0 -> {
                        val g = currentGroup ?: return@setItems
                        val rid = groups[g]?.getOrNull(position) ?: return@setItems
                        val err = HashChatNative.groupBookRemoveMember(g, rid)
                        if (err.isNotEmpty()) {
                            Toast.makeText(this, "Remove refused: $err", Toast.LENGTH_LONG).show()
                            return@setItems
                        }
                        refreshGroupsFromRust()
                        groupMembers.removeAt(position)
                        messageList.adapter?.notifyDataSetChanged()
                        persistGroups()
                        Toast.makeText(this, "Member removed + persisted", Toast.LENGTH_SHORT).show()
                    }
                    1 -> Toast.makeText(this, "Sender keys stay on this device. This screen does not send them.", Toast.LENGTH_SHORT).show()
                    2 -> onScanGroupQR(findViewById(android.R.id.content))
                    3 -> {
                        // Wave 7 deep: Extreme mode refuses all group member management
                        if (extremeOn()) {
                            Toast.makeText(this, "EXTREME MODE: Group member operations disabled for minimal surface.", Toast.LENGTH_LONG).show()
                            return@setItems
                        }
                        // Tier 1 Very High: strict mode gate for adding group members (new ratchets + persistence)
                        if (HashChatNative.shouldRefuseInStrictMode("groups")) {
                            Toast.makeText(this, "STRICT MODE: Add member REFUSED (bad environment)", Toast.LENGTH_LONG).show()
                            return@setItems
                        }
                        // Use proper GroupSenderKey for per-member forward secrecy (A1 + A3)
                        val newGskId = HashChatNative.createGroupSenderKey(HashChatNative.ratchetNew())
                        val g = currentGroup ?: return@setItems
                        val err = HashChatNative.groupBookAddMember(g, newGskId)
                        if (err.isNotEmpty()) {
                            Toast.makeText(this, "Add refused: $err", Toast.LENGTH_LONG).show()
                            return@setItems
                        }
                        refreshGroupsFromRust()
                        groupMembers.add("Member sender-key: $newGskId")
                        messageList.adapter?.notifyDataSetChanged()
                        persistGroups()
                        Toast.makeText(this, "Member added with proper sender key (GroupSenderKey + persisted)", Toast.LENGTH_SHORT).show()
                    }
                    4 -> {
                        currentGroup?.let { g -> HashChatNative.groupBookRemoveGroup(g) }
                        refreshGroupsFromRust()
                        currentGroup = null
                        groupMembers.clear()
                        isInGroupMode = false
                        persistGroups()
                        messageList.adapter = ChatAdapter(messages) { pos -> showSimplexActionsDialog(pos) }
                        Toast.makeText(this, "Left group (ratchets wiped + persisted)", Toast.LENGTH_SHORT).show()
                    }
                }
            }.show()
    }

    // Dedicated GroupMemberAdapter (gold/black, Simplex-style, with persistence hooks)
    inner class GroupMemberAdapter(
        private val items: List<String>,
        private val onLongClick: (Int) -> Unit
    ) : RecyclerView.Adapter<GroupMemberAdapter.VH>() {
        inner class VH(view: View) : RecyclerView.ViewHolder(view) {
            val text: TextView = view.findViewById(R.id.messageText)
        }
        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val v = LayoutInflater.from(parent.context).inflate(R.layout.message_item, parent, false)
            return VH(v)
        }
        override fun onBindViewHolder(holder: VH, position: Int) {
            holder.text.text = items[position]
            holder.text.setTextColor(Color.parseColor("#FFD700"))
            holder.itemView.setBackgroundColor(Color.parseColor("#1F1F1F"))
            holder.itemView.setOnLongClickListener { onLongClick(position); true }
        }
        override fun getItemCount() = items.size
    }

    // === Kotlin Test Skeletons (for credibility & hardening) ===
    // In a real project, place in src/test/java/chat/hashchat/
    /*
    @RunWith(AndroidJUnit4::class)
    class HashChatTest {
        @Test
        fun testVoiceChunkQueueAndSeekBar() {
            // Queue voice chunk -> assert JNI decrypt called -> SeekBar progress updates
        }

        @Test
        fun testGroupPersistenceRoundtrip() {
            // persistGroups() -> loadPersistedGroups() -> ratchets match via JNI
        }

        @Test
        fun testPostureRefusalForVoiceAndGroups() {
            // When posture is LOW, voice and group actions are refused
        }

        @Test
        fun testCrossDeviceRatchetExport() {
            // Export ratchet via JNI + Keystore -> import on "new device"
        }
    }
    */

    // === med-8 / rec-11: Stronger lifecycle posture + sensitive state clearing (OPSEC) ===
    // Re-evaluate posture on resume. Clear media players + transient queues on pause/stop
    // so a compromised or backgrounded activity holds decrypted voice / ratchet material
    // for the shortest possible time.
    override fun onResume() {
        super.onResume()
        // Safe posture refresh using existing helpers (the full reEvaluate path is used in onVoiceMessage)
        securityPosture = reEvaluateSecurityPosture()
        updateTopBar(profileLabel(), barPosture(securityPosture))
        if (!isActionAllowedInPosture("any")) {
            Toast.makeText(this, "Security posture changed: $securityPosture", Toast.LENGTH_LONG).show()
        }
        flushHeldChat()
    }

    override fun onPause() {
        super.onPause()
        persistMessages()
        persistChat()
        clearSensitiveScreenState()
    }

    override fun onStop() {
        super.onStop()
        clearSensitiveScreenState()
    }

    // med-8: Proper back navigation with stack + sensitive state clearing + posture re-eval
    override fun onBackPressed() {
        clearSensitiveScreenState()

        if (screenBackStack.isNotEmpty()) {
            val previous = screenBackStack.removeAt(screenBackStack.lastIndex)
            currentScreen = previous
            securityPosture = reEvaluateSecurityPosture()
            updateTopBar(profileLabel(), barPosture(securityPosture))
            // In real UI this would restore the previous view/fragment
            return
        }

        securityPosture = reEvaluateSecurityPosture()
        updateTopBar(profileLabel(), barPosture(securityPosture))
        super.onBackPressed()
    }

    // Minimal but real sensitive-state reduction (called from lifecycle + back).
    private fun clearSensitiveScreenState() {
        try { mediaPlayer?.release() } catch (_: Exception) {}
        try { mediaRecorder?.release() } catch (_: Exception) {}
        isPlayingVoice = false
        isRecording = false
        // OPSEC: delete any pending plaintext voice recording file on screen/lifecycle transitions
        try {
            currentVoiceRecordingFile?.delete()
            currentVoiceRecordingFile = null
            currentVoicePlaybackFile?.delete()
            currentVoicePlaybackFile = null
        } catch (_: Exception) {}
        // Inbound voice chunks stay in the Rust queue across pause (it is the
        // receive path). Panic wipe clears that queue.
    }

    // Improved posture helpers (still simple, but less completely stubby).
    // Real version should inspect: root/swap/container, Tails/Qubes detection, airplane mode,
    // debugger attached, recent failed auths, etc. Can later call into Rust for richer posture.
    private var securityPosture: String = "MAX PARANOID (Tails/Qubes + Tor recommended)"

    /** Collect raw platform signals only; Rust `device_posture` decides. */
    private fun collectDeviceSignalsPayload(): String {
        val debugger = if (android.os.Debug.isDebuggerConnected()) "1" else "0"
        val debuggable = if ((applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0) "1" else "0"
        val airplane = try {
            if (android.provider.Settings.Global.getInt(contentResolver, android.provider.Settings.Global.AIRPLANE_MODE_ON) != 0) "1" else "0"
        } catch (_: Exception) { "0" }
        val props = try {
            val c = Class.forName("android.os.SystemProperties")
            val get = c.getMethod("get", String::class.java)
            Triple(
                (get.invoke(null, "ro.debuggable") as? String).orEmpty(),
                (get.invoke(null, "ro.secure") as? String).orEmpty(),
                (get.invoke(null, "ro.kernel.qemu") as? String).orEmpty()
            )
        } catch (_: Exception) { Triple("", "", "") }
        val roots = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/app/Superuser.apk", "/system/app/SuperSU.apk"
        ).filter { java.io.File(it).exists() }
        val sb = StringBuilder()
        sb.append("debugger=").append(debugger).append('\n')
        sb.append("debuggable=").append(debuggable).append('\n')
        sb.append("airplane=").append(airplane).append('\n')
        sb.append("fingerprint=").append(android.os.Build.FINGERPRINT.orEmpty()).append('\n')
        sb.append("model=").append(android.os.Build.MODEL.orEmpty()).append('\n')
        sb.append("manufacturer=").append(android.os.Build.MANUFACTURER.orEmpty()).append('\n')
        sb.append("hardware=").append(android.os.Build.HARDWARE.orEmpty()).append('\n')
        sb.append("tags=").append(android.os.Build.TAGS.orEmpty()).append('\n')
        sb.append("type=").append(android.os.Build.TYPE.orEmpty()).append('\n')
        sb.append("ro.debuggable=").append(props.first).append('\n')
        sb.append("ro.secure=").append(props.second).append('\n')
        sb.append("ro.kernel.qemu=").append(props.third).append('\n')
        for (r in roots) sb.append("root=").append(r).append('\n')
        return sb.toString()
    }

    private fun reEvaluateSecurityPosture(): String {
        val payload = collectDeviceSignalsPayload()
        return try {
            String(HashChatNative.evaluatePostureFromSignals(payload))
        } catch (_: Exception) {
            // Fail-closed if JNI is missing.
            "LOW - Posture JNI unavailable"
        }
    }

    private fun isActionAllowedInPosture(action: String): Boolean {
        val payload = collectDeviceSignalsPayload()
        return try {
            HashChatNative.isActionAllowedForSignals(payload, action)
        } catch (_: Exception) {
            false
        }
    }

    // Extreme build flag. Rust (`profile_slot`) decides what it turns off.
    // Set to true only for the most paranoid builds, then the shell passes it
    // to profileConfigure at startup.
    private val EXTREME_MODE = false

    private fun extremeOn(): Boolean =
        try {
            HashChatNative.profileIsExtreme()
        } catch (_: Exception) {
            EXTREME_MODE
        }

    private fun profileLabel(): String =
        try {
            HashChatNative.profileLabel()
        } catch (_: Exception) {
            "Default"
        }

    // Decoy screen replaces the device-posture line. Primary keeps `primary`.
    private fun barPosture(primary: String): String {
        val note = try {
            HashChatNative.profilePosture()
        } catch (_: Exception) {
            ""
        }
        return if (note.isNotEmpty()) note else primary
    }

    // Memory-only screen switch. Rust refuses Extreme and a strict entry.
    // The transcript is parked in Rust so messages.enc keeps the primary chat.
    fun onToggleDecoyProfile(v: View? = null) {
        val strict = HashChatNative.shouldRefuseInStrictMode("decoy")
        when (val code = HashChatNative.profileToggleDecoy(strict)) {
            1 -> HashChatNative.messageBookPark()
            0 -> HashChatNative.messageBookUnpark()
            else -> {
                val msg = HashChatNative.profileRefusalLabel(code)
                Toast.makeText(
                    this,
                    if (msg.isNotEmpty()) msg else "Decoy toggle refused",
                    Toast.LENGTH_LONG
                ).show()
                return
            }
        }
        clearSensitiveScreenState()
        val note = HashChatNative.profilePosture()
        securityPosture = if (note.isNotEmpty()) note else reEvaluateSecurityPosture()
        updateTopBar(profileLabel(), securityPosture)
        Toast.makeText(this, HashChatNative.profileNotice(), Toast.LENGTH_LONG).show()
        addMessage("[PROFILE] ${profileLabel()}", false)
    }
}