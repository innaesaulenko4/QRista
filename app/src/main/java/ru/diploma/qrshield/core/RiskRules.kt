package ru.diploma.qrshield.core

import java.net.URLDecoder
import java.util.Locale

data class RiskFlag(val id: String, val text: String, val weight: Int, val strong: Boolean = false,
                    val expectedDomain: String? = null)
data class LocalAssessment(val flags: List<RiskFlag>, val unresolvedRedirect: Boolean) {
    val score: Int get() = flags.sumOf { it.weight }.coerceAtMost(100)
    val suspicious: Boolean get() = flags.any { it.strong } || score >= 30
}

object Heuristics {
    private data class Brand(val aliases: List<String>, val domains: Set<String>)
    private val brands = listOf(
        Brand(listOf("sberbank", "sber"), setOf("sberbank.ru", "sber.ru")),
        Brand(listOf("gosuslugi"), setOf("gosuslugi.ru")),
        Brand(listOf("wildberries"), setOf("wildberries.ru", "wb.ru")),
        Brand(listOf("ozon"), setOf("ozon.ru")),
        Brand(listOf("tinkoff", "tbank"), setOf("tinkoff.ru", "tbank.ru")),
        Brand(listOf("vtb"), setOf("vtb.ru")),
        Brand(listOf("alfabank"), setOf("alfabank.ru")),
        Brand(listOf("yandex"), setOf("yandex.ru", "yandex.com", "ya.ru")),
        Brand(listOf("avito"), setOf("avito.ru")),
        Brand(listOf("gazprombank"), setOf("gazprombank.ru")),
        Brand(listOf("megafon"), setOf("megafon.ru")),
        Brand(listOf("rostelecom"), setOf("rostelecom.ru", "rt.ru"))
    )
    private val shorteners = setOf("clck.ru", "vk.cc", "bit.ly", "t.co", "tinyurl.com",
        "cutt.ly", "goo.su", "is.gd", "shorturl.at", "rb.gy")
    private val actionWords = setOf("login", "signin", "verify", "verification", "secure",
        "account", "password", "confirm", "payment", "wallet", "bonus", "prize", "gift",
        "online", "portal", "support", "auth", "pay", "bank", "id", "24")
    private val redirectKeys = setOf("url", "u", "target", "redirect", "redirect_url", "redirect_uri",
        "return", "returnurl", "next", "continue", "dest", "destination", "to")
    private val confusables = mapOf('а' to 'a', 'е' to 'e', 'о' to 'o', 'р' to 'p', 'с' to 'c',
        'у' to 'y', 'х' to 'x', 'к' to 'k', 'м' to 'm', 'т' to 't', 'в' to 'b', 'і' to 'i',
        'ј' to 'j', 'ѕ' to 's', 'α' to 'a', 'ο' to 'o', 'ρ' to 'p', 'χ' to 'x', '0' to 'o', '1' to 'l')

    fun analyze(url: ParsedUrl, suffixes: DomainSuffixes): LocalAssessment {
        val flags = mutableListOf<RiskFlag>()
        fun add(id: String, text: String, weight: Int, strong: Boolean = false) {
            flags.add(RiskFlag(id, text, weight, strong))
        }
        if (url.userInfo != null) add("userinfo", "Перед настоящим доменом есть часть с «@»: её легко принять за адрес сайта.", 50, true)
        if (url.privateAddress) add("private", "Адрес ведёт в локальную или служебную сеть. Его подлинность не подтверждена.", 35, true)
        else if (url.ipAddress) add("ip", "Вместо домена используется числовой IP-адрес.", 35, true)
        if (url.scheme == "http") add("http", "Используется HTTP: соединение не защищено шифрованием.", 10)
        if (url.port !in setOf(-1, 80, 443)) add("port", "Ссылка использует необычный порт " + url.port + ".", 15)
        if (url.original.length > 300) add("length", "Очень длинная ссылка затрудняет проверку адреса вручную.", 10)
        if (!url.ipAddress && url.host.removeSuffix(url.domain).count { it == '.' } >= 4)
            add("subdomains", "Настоящий домен скрыт за большим количеством поддоменов.", 15)
        if (url.domain.count { it == '-' } >= 4) add("hyphens", "В основном домене много дефисов.", 10)
        if (Regex("%[0-9a-fA-F]{2}").findAll(url.path + url.query).count() >= 12)
            add("encoding", "Значительная часть ссылки закодирована и плохо читается.", 10)
        val unicodeLabels = url.unicodeHost.lowercase(Locale.ROOT).split('.')
        if (unicodeLabels.any { label ->
                val scripts = label.filter { it.isLetter() }.map { Character.UnicodeScript.of(it.code) }.toSet()
                Character.UnicodeScript.LATIN in scripts &&
                    (Character.UnicodeScript.CYRILLIC in scripts || Character.UnicodeScript.GREEK in scripts)
            }) add("mixed_scripts", "В одном слове домена смешаны похожие буквы разных алфавитов.", 45, true)
        for (brand in brands) {
            if (brand.domains.any { url.host == it || url.host.endsWith(".$it") }) continue
            val tokens = unicodeLabels.flatMap { it.split('-') + it.replace("-", "") }.map { token ->
                token.map { confusables[it] ?: it }.joinToString("")
            }
            val alias = brand.aliases.firstOrNull { alias ->
                tokens.any { token ->
                    token == alias || actionWords.any { word ->
                        token == alias + word || token == word + alias
                    } || alias.length >= 5 && token.length >= 5 && editDistanceAtMostOne(token, alias)
                }
            } ?: continue
            flags.add(RiskFlag("brand_$alias", "Домен похож на «$alias», но не принадлежит известным доменам этой организации.",
                45, true, brand.domains.first()))
        }
        val tokens = (url.host + "/" + url.path).lowercase(Locale.ROOT).split(Regex("[^a-z0-9]+"))
        val keywordHits = tokens.filter { it in actionWords }.distinct()
        val knownBrandDomain = brands.any { brand -> brand.domains.any { url.host == it || url.host.endsWith(".$it") } }
        if (!knownBrandDomain && keywordHits.size >= 2)
            add("actions", "Адрес сочетает несколько слов, связанных со входом, проверкой данных или оплатой.", 20)
        var unresolved = shorteners.any { url.host == it || url.host.endsWith(".$it") }
        if (unresolved) add("shortener", "Это сокращённая ссылка. Конечный адрес не раскрыт и не проверен.", 0)
        for (part in url.query.split('&').take(100)) {
            val key = part.substringBefore('=').lowercase(Locale.ROOT)
            if (key !in redirectKeys) continue
            val value = try { URLDecoder.decode(part.substringAfter('=', ""), "UTF-8") } catch (_: Exception) { continue }
            val target = (UrlParser.parse(value, suffixes) as? UrlInput.Web)?.url ?: continue
            if (target.host != url.host) {
                add("redirect_parameter", "В параметрах есть ссылка на другой сайт: " + target.host + ". Переход на него не проверен.", 35, true)
                unresolved = true
                break
            }
        }
        if (Regex("\\.(apk|exe|msi|scr|bat|cmd)(?:$|/)", RegexOption.IGNORE_CASE).containsMatchIn(url.path))
            add("download", "Адрес похож на прямую загрузку программы. Её содержимое не проверяется.", 30, true)
        return LocalAssessment(flags.distinctBy { it.id }, unresolved)
    }

    private fun editDistanceAtMostOne(a: String, b: String): Boolean {
        if (kotlin.math.abs(a.length - b.length) > 1) return false
        var i = 0; var j = 0; var differences = 0
        while (i < a.length && j < b.length) {
            if (a[i] == b[j]) { i++; j++; continue }
            if (++differences > 1) return false
            when { a.length > b.length -> i++; a.length < b.length -> j++; else -> { i++; j++ } }
        }
        return differences + (a.length - i) + (b.length - j) <= 1
    }
}
