package ru.diploma.qrshield.data

import android.util.Base64
import ru.diploma.qrshield.BuildConfig
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Obfuscates the bundled credential. A shared key is still recoverable from an APK. */
object BundledYandexKey {
    val value: String by lazy {
        runCatching {
            fun decode(s: String) = Base64.decode(s, Base64.NO_WRAP)
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(decode(BuildConfig.YANDEX_KEY_WRAPPING), "AES"),
                    GCMParameterSpec(128, decode(BuildConfig.YANDEX_KEY_IV)))
                String(doFinal(decode(BuildConfig.YANDEX_KEY_CIPHER)), Charsets.UTF_8)
            }
        }.getOrDefault("")
    }
}
