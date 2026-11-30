package ru.diploma.qrshield.core

import java.net.URI
import java.util.Locale

enum class LinkOpening { BLOCKED, CONFIRM, WARN_AND_CONFIRM }

/** The user can override a verdict, but cannot bypass URL and scheme validation. */
object LinkOpeningPolicy {
    fun action(verdict: Verdict, normalizedUrl: String?): LinkOpening {
        if (verdict in setOf(Verdict.INVALID, Verdict.NOT_A_LINK) || normalizedUrl.isNullOrBlank())
            return LinkOpening.BLOCKED
        if (normalizedUrl.any { it.isWhitespace() || it.code < 32 || it.code == 127 } ||
            '\\' in normalizedUrl) return LinkOpening.BLOCKED
        val uri = try { URI(normalizedUrl) } catch (_: Exception) { return LinkOpening.BLOCKED }
        if (uri.scheme?.lowercase(Locale.ROOT) !in setOf("https", "http") || uri.host.isNullOrBlank())
            return LinkOpening.BLOCKED
        return if (verdict == Verdict.SAFE) LinkOpening.CONFIRM else LinkOpening.WARN_AND_CONFIRM
    }
}
