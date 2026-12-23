package com.neelakandan.flutter_neo_shield.secure

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Encrypted key-value storage: AES-256-GCM values in SharedPreferences, with a
 * non-exportable key held by the Android Keystore.
 *
 * Versions before 2.3.0 kept the AES key itself in SharedPreferences. Values
 * written by them are re-encrypted with the Keystore key on first use, and the
 * old key is then deleted.
 */
class SecureStorageHandler(private val context: Context) {
    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "flutter_neo_shield_storage_v2"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12

        /** Marks Keystore-encrypted values. ':' never occurs in Base64. */
        const val V2_PREFIX = "v2:"
        const val LEGACY_KEY_PREFS = "flutter_neo_shield_key"
        const val LEGACY_KEY_NAME = "aes_key"
    }

    private val prefs: SharedPreferences =
        context.getSharedPreferences("flutter_neo_shield_secure", Context.MODE_PRIVATE)
    private var migrationChecked = false

    @Synchronized
    fun write(key: String, value: String): Boolean {
        return try {
            migrateLegacyValues()
            prefs.edit().putString(key, encrypt(value)).commit()
        } catch (e: Exception) { false }
    }

    @Synchronized
    fun read(key: String): String? {
        return try {
            migrateLegacyValues()
            val stored = prefs.getString(key, null) ?: return null
            if (stored.startsWith(V2_PREFIX)) {
                decrypt(stored.removePrefix(V2_PREFIX), keystoreKey())
            } else {
                // Migration could not finish; the old key is still present.
                legacyKey()?.let { decrypt(stored, it) }
            }
        } catch (e: Exception) { null }
    }

    @Synchronized
    fun delete(key: String): Boolean = prefs.edit().remove(key).commit()

    fun containsKey(key: String): Boolean = prefs.contains(key)

    @Synchronized
    fun wipeAll(): Boolean {
        val cleared = prefs.edit().clear().commit()
        val legacyCleared = legacyPrefs().edit().clear().commit()
        try {
            KeyStore.getInstance(KEYSTORE).apply { load(null) }.deleteEntry(KEY_ALIAS)
        } catch (_: Exception) {
            // The values are gone, so a leftover key protects nothing.
        }
        return cleared && legacyCleared
    }

    /** Throws if a value cannot be re-encrypted, leaving the old data intact. */
    private fun migrateLegacyValues() {
        if (migrationChecked) return
        val oldKey = legacyKey()
        if (oldKey != null) {
            val editor = prefs.edit()
            for ((name, stored) in prefs.all) {
                if (stored !is String || stored.startsWith(V2_PREFIX)) continue
                // A value the old key cannot decrypt was already unreadable.
                val plain = try { decrypt(stored, oldKey) } catch (e: Exception) { continue }
                editor.putString(name, encrypt(plain))
            }
            if (!editor.commit()) return
            legacyPrefs().edit().clear().commit()
        }
        migrationChecked = true
    }

    private fun legacyPrefs(): SharedPreferences =
        context.getSharedPreferences(LEGACY_KEY_PREFS, Context.MODE_PRIVATE)

    private fun legacyKey(): SecretKey? =
        legacyPrefs().getString(LEGACY_KEY_NAME, null)
            ?.let { SecretKeySpec(Base64.decode(it, Base64.NO_WRAP), "AES") }

    private fun encrypt(plaintext: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keystoreKey())
        val sealed = cipher.iv + cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return V2_PREFIX + Base64.encodeToString(sealed, Base64.NO_WRAP)
    }

    private fun decrypt(encoded: String, key: SecretKey): String {
        val sealed = Base64.decode(encoded, Base64.NO_WRAP)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed, 0, IV_BYTES))
        return String(cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES), Charsets.UTF_8)
    }

    private fun keystoreKey(): SecretKey {
        val store = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            .apply { init(spec) }
            .generateKey()
    }
}
