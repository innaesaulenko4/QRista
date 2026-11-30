package ru.diploma.qrshield.data

import android.content.Context
import org.json.JSONObject
import ru.diploma.qrshield.core.ReputationResult
import ru.diploma.qrshield.core.ReputationState
import java.security.MessageDigest

/** Cache only confirmed matches for the server-specified lifetime; no raw URLs or API keys. */
object ReputationCache {
    private fun prefs(c: Context) = c.getSharedPreferences("yandex_phishing_cache", Context.MODE_PRIVATE)
    private fun hash(url: String) = MessageDigest.getInstance("SHA-256")
        .digest(url.substringBefore('#').toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

    @Synchronized fun read(c: Context, url: String): ReputationResult? {
      return try {
        val p = prefs(c)
        val key = hash(url)
        val o = JSONObject(p.getString(key, null) ?: return null)
        val checked = o.getLong("checked")
        val ttl = o.getLong("ttl").coerceIn(0, 86_400_000)
        val age = System.currentTimeMillis() - checked
        if (age < 0 || age >= ttl) {
            p.edit().remove(key).apply()
            null
        } else ReputationResult(ReputationState.PHISHING, checked, ttl, true)
      } catch (_: Exception) { null }
    }

    @Synchronized fun write(c: Context, url: String, result: ReputationResult) {
        if (result.state != ReputationState.PHISHING || result.cacheMillis <= 0) return
        val p = prefs(c)
        val edit = p.edit()
        if (p.all.size >= 256) edit.clear()
        edit.putString(hash(url), JSONObject().put("checked", result.checkedAt)
            .put("ttl", result.cacheMillis).toString()).apply()
    }

    fun clear(c: Context) { prefs(c).edit().clear().apply() }
}
