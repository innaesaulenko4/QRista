package ru.diploma.qrshield.core

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser

/** Transport-independent protocol handling, exercised by the JVM regression suite. */
object YandexProtocol {
    fun requestBody(url: String): String = JsonObject().apply {
        add("client", JsonObject().apply {
            addProperty("clientId", "qrshield"); addProperty("clientVersion", "1.2")
        })
        add("threatInfo", JsonObject().apply {
            add("threatTypes", JsonArray().apply { add("SOCIAL_ENGINEERING") })
            add("platformTypes", JsonArray().apply { add("ANY_PLATFORM") })
            add("threatEntryTypes", JsonArray().apply { add("URL") })
            add("threatEntries", JsonArray().apply {
                add(JsonObject().apply { addProperty("url", url) })
            })
        })
    }.toString()

    fun decode(status: Int, body: String, requestedUrl: String, suffixes: DomainSuffixes): ReputationResult {
        fun result(s: ReputationState, ttl: Long = 0) = ReputationResult(s, cacheMillis = ttl)
        if (status in setOf(401, 403)) return result(ReputationState.AUTH_ERROR)
        if (status == 429) return result(ReputationState.RATE_LIMITED)
        if (status != 200) return result(ReputationState.UNAVAILABLE)
        if (body.isBlank()) return result(ReputationState.NOT_LISTED)
        return try {
            val root = JsonParser.parseString(body)
            if (!root.isJsonObject) return result(ReputationState.INVALID_RESPONSE)
            val obj = root.asJsonObject
            if (obj.has("error")) return result(ReputationState.INVALID_RESPONSE)
            if (!obj.has("matches")) return result(
                if (obj.entrySet().isEmpty()) ReputationState.NOT_LISTED else ReputationState.INVALID_RESPONSE)
            if (!obj["matches"].isJsonArray) return result(ReputationState.INVALID_RESPONSE)
            val matches = obj.getAsJsonArray("matches")
            if (matches.size() == 0) return result(ReputationState.NOT_LISTED)
            if (matches.size() > 100) return result(ReputationState.INVALID_RESPONSE)
            val requested = withoutFragment(requestedUrl)
            var minimumTtl = Long.MAX_VALUE
            for (entry in matches) {
                if (!entry.isJsonObject) return result(ReputationState.INVALID_RESPONSE)
                val match = entry.asJsonObject
                if (match.get("threatType")?.asString != "SOCIAL_ENGINEERING" ||
                    match.get("threatEntryType")?.asString != "URL") return result(ReputationState.INVALID_RESPONSE)
                val returned = match.getAsJsonObject("threat")?.get("url")?.asString
                    ?: return result(ReputationState.INVALID_RESPONSE)
                val parsed = (UrlParser.parse(returned, suffixes) as? UrlInput.Web)?.url
                    ?: return result(ReputationState.INVALID_RESPONSE)
                if (withoutFragment(parsed.normalized) != requested) return result(ReputationState.INVALID_RESPONSE)
                val ttlText = match.get("cacheDuration")?.asString.orEmpty()
                val seconds = if (Regex("^[0-9]+(?:\\.[0-9]+)?s$").matches(ttlText))
                    ttlText.dropLast(1).toDoubleOrNull() ?: 0.0 else 0.0
                minimumTtl = minOf(minimumTtl, (seconds.coerceIn(0.0, 86400.0) * 1000).toLong())
            }
            result(ReputationState.PHISHING, minimumTtl)
        } catch (_: Exception) {
            result(ReputationState.INVALID_RESPONSE)
        }
    }

    fun withoutFragment(url: String): String = url.substringBefore('#')
}
