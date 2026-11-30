package ru.diploma.qrshield.core

import java.net.IDN
import java.net.URI
import java.util.Locale

sealed class UrlInput {
    data class Web(val url: ParsedUrl) : UrlInput()
    data class Invalid(val reason: String) : UrlInput()
    data class Other(val description: String) : UrlInput()
}

data class ParsedUrl(
    val original: String, val normalized: String, val host: String, val unicodeHost: String,
    val domain: String, val scheme: String, val port: Int, val userInfo: String?,
    val path: String, val query: String, val inferredScheme: Boolean,
    val ipAddress: Boolean, val privateAddress: Boolean
)

/** One parser supplies the address BOTH to the reputation lookup and browser. */
object UrlParser {
    private val schemePattern = Regex("^[a-zA-Z][a-zA-Z0-9+.-]*:")
    private val portPattern = Regex("^[^/:?#]+:[0-9]+(?:[/?#].*)?$")
    private val ipv4 = Regex("^[0-9]+(?:\\.[0-9]+){3}$")

    fun parse(raw: String, suffixes: DomainSuffixes): UrlInput {
        val text = raw.trim()
        if (text.isEmpty()) return UrlInput.Invalid("QR-код не содержит адреса.")
        if (text.length > 8192) return UrlInput.Invalid("Содержимое слишком длинное для безопасной проверки.")
        if (text.any { it.code < 32 || it.code == 127 || it in '\u200B'..'\u200F' ||
                    it in '\u202A'..'\u202E' || it in '\u2060'..'\u206F' || it == '\uFEFF' }) {
            return UrlInput.Invalid("В адресе есть невидимые или управляющие символы.")
        }
        val hasScheme = schemePattern.containsMatchIn(text) && !portPattern.matches(text)
        val scheme = if (hasScheme) text.substringBefore(':').lowercase(Locale.ROOT) else "https"
        if (scheme !in setOf("http", "https")) {
            return UrlInput.Other("Это содержимое типа «$scheme», а не веб-ссылка. Проверка на фишинг неприменима.")
        }
        if (text.any { it.isWhitespace() } || '\\' in text) {
            return UrlInput.Invalid("В адресе есть пробелы или обратные косые черты: браузеры могут понимать его по-разному.")
        }
        if (hasScheme && !text.substringAfter(':').startsWith("//")) {
            return UrlInput.Invalid("После http: или https: должны быть две косые черты.")
        }
        val candidate = if (hasScheme) text else "https://$text"
        return try {
            val uri = URI(candidate)
            val authority = uri.rawAuthority ?: return UrlInput.Invalid("Не удалось определить домен.")
            val userInfo = authority.substringBeforeLast('@', "").ifEmpty { null }
            val hostPort = authority.substringAfterLast('@')
            val ipv6 = hostPort.startsWith('[')
            val rawHost: String
            val portText: String?
            if (ipv6) {
                val closing = hostPort.indexOf(']')
                if (closing < 0) return UrlInput.Invalid("Некорректный IPv6-адрес.")
                rawHost = hostPort.substring(1, closing)
                val tail = hostPort.substring(closing + 1)
                if (tail.isNotEmpty() && !tail.startsWith(':')) return UrlInput.Invalid("Некорректный адрес после IPv6.")
                portText = if (tail.isEmpty()) null else tail.drop(1)
                if ('%' in rawHost || URI("http://[$rawHost]/").host == null) {
                    return UrlInput.Invalid("Некорректный или локальный зональный IPv6-адрес.")
                }
            } else {
                if (hostPort.count { it == ':' } > 1) return UrlInput.Invalid("IPv6-адрес должен быть заключён в квадратные скобки.")
                rawHost = hostPort.substringBefore(':').removeSuffix(".")
                portText = if (':' in hostPort) hostPort.substringAfter(':') else null
            }
            if (rawHost.isEmpty() || '%' in rawHost) return UrlInput.Invalid("Домен отсутствует или закодирован неоднозначно.")
            if (rawHost.any { it == 'ß' || it == 'ς' }) {
                return UrlInput.Invalid("Символы домена неоднозначно нормализуются разными системами. Проверьте адрес вручную.")
            }
            val host = if (ipv6) rawHost.lowercase(Locale.ROOT) else
                IDN.toASCII(rawHost, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
            if (!ipv6 && host.split('.').any { it.startsWith("xn--") && IDN.toUnicode(it) == it }) {
                return UrlInput.Invalid("Домен содержит некорректную запись международного имени.")
            }
            if (host.length > 253 || host.split('.').any { it.isEmpty() || it.length > 63 }) {
                return UrlInput.Invalid("Некорректная длина доменного имени.")
            }
            val numeric = host.all { it.isDigit() || it == '.' }
            if (numeric && (!ipv4.matches(host) || host.split('.').any {
                    it.toIntOrNull() !in 0..255 || it.length > 1 && it.startsWith('0')
                })) return UrlInput.Invalid("Неоднозначная числовая запись IP-адреса.")
            if (!ipv6 && (host.startsWith("0x") && '.' !in host ||
                        host.split('.').any { it.startsWith("0x") })) {
                return UrlInput.Invalid("Шестнадцатеричные адреса не поддерживаются.")
            }
            if (!hasScheme && '.' !in host && !numeric && !ipv6 && host != "localhost") {
                return UrlInput.Other("В QR-коде текст, а не распознаваемая веб-ссылка.")
            }
            val port = if (portText == null) -1 else portText.toIntOrNull()
                ?.takeIf { it in 1..65535 } ?: return UrlInput.Invalid("Некорректный номер порта.")
            val bracketedHost = if (ipv6) "[$host]" else host
            val defaultPort = scheme == "https" && port == 443 || scheme == "http" && port == 80
            val normalized = buildString {
                append("$scheme://")
                if (userInfo != null) append("$userInfo@")
                append(bracketedHost)
                if (port != -1 && !defaultPort) append(":$port")
                append(uri.rawPath.ifEmpty { "/" })
                if (uri.rawQuery != null) append("?").append(uri.rawQuery)
                if (uri.rawFragment != null) append("#").append(uri.rawFragment)
            }
            URI(normalized)
            UrlInput.Web(ParsedUrl(text, normalized, host, IDN.toUnicode(host),
                suffixes.registrableDomain(host), scheme, port, userInfo, uri.rawPath,
                uri.rawQuery.orEmpty(), !hasScheme, ipv6 || numeric, isPrivate(host, ipv6, numeric)))
        } catch (_: Exception) {
            UrlInput.Invalid("Адрес имеет некорректный формат. Автоматический переход отключён.")
        }
    }

    private fun isPrivate(host: String, ipv6: Boolean, numeric: Boolean): Boolean {
        if (ipv6) return !Regex("^[23][0-9a-f]{0,3}:").containsMatchIn(host)
        if (numeric) {
            val p = host.split('.').map { it.toInt() }
            return p[0] in setOf(0, 10, 127) || p[0] >= 224 ||
                p[0] == 169 && p[1] == 254 || p[0] == 172 && p[1] in 16..31 ||
                p[0] == 192 && p[1] == 168 || p[0] == 100 && p[1] in 64..127 ||
                p[0] == 198 && p[1] in 18..19
        }
        return '.' !in host || host.endsWith(".localhost") || host.endsWith(".local") ||
            host.endsWith(".internal") || host.endsWith(".home") || host.endsWith(".lan")
    }
}
