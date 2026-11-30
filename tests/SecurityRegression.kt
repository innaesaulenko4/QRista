import ru.diploma.qrshield.core.*
import java.io.File
import java.util.Locale
import kotlinx.coroutines.runBlocking

private var assertions = 0
private fun verify(condition: Boolean, label: String) {
    assertions++
    check(condition) { label }
}

fun main(args: Array<String>) = runBlocking {
    val root = File(args[0])
    val suffixes = DomainSuffixes(File(root, "app/src/main/assets/public_suffix_list.dat").readLines().asSequence())
    fun web(text: String): ParsedUrl {
        val parsed = UrlParser.parse(text, suffixes)
        check(parsed is UrlInput.Web) { "Expected URL: $text, got $parsed" }
        return parsed.url
    }
    fun local(text: String) = Heuristics.analyze(web(text), suffixes)
    fun verdict(text: String, state: ReputationState) =
        DetectionPolicy.verdict(local(text), ReputationResult(state))
    val legitimate = listOf("https://example.org/", "https://sber.ru/",
        "https://online.sberbank.ru/login", "https://gosuslugi.ru/auth/verify",
        "https://www.tbank.ru/", "https://пример.рф/", "https://xn--e1afmkfd.xn--p1ai/",
        "https://example.org/login", "https://example.org/path?email=name@example.org",
        "https://озон.рф/", "https://ozonov.example/", "https://yandex.ru/")
    for (url in legitimate) {
        verify(!local(url).suspicious, "False alarm: $url")
        verify(verdict(url, ReputationState.NOT_LISTED) == Verdict.SAFE, "No-match verdict: $url")
        verify(verdict(url, ReputationState.NOT_CONFIGURED) == Verdict.UNKNOWN, "Missing key must not clear $url")
    }
    val suspicious = listOf("https://sberbank.example/verify", "https://sberbank.ru.attacker.example/",
        "https://sberbank.ru@attacker.example/", "https://gosuslugi-login.example/",
        "https://gоsuslugi.ru/", "https://gosus1ugi.example/", "https://gos-uslugi.top/",
        "https://sbrbank-verify.xyz/", "https://wildberries-pay.ru/", "https://192.168.1.1/",
        "https://127.0.0.1/", "https://8.8.8.8/", "https://[::1]/", "https://[::ffff:127.0.0.1]/",
        "https://example.org/?next=https%3A%2F%2Fattacker.example%2Flogin",
        "https://example.org/download/app.apk")
    for (url in suspicious) {
        verify(local(url).suspicious, "Missed local signal: $url")
        verify(verdict(url, ReputationState.NOT_LISTED) == Verdict.SUSPICIOUS, "A database miss must not cancel rules: $url")
        verify(verdict(url, ReputationState.UNAVAILABLE) == Verdict.SUSPICIOUS, "Keep warning offline: $url")
    }
    val invalid = listOf("https://example.org\\@attacker.example/", "https://exa mple.org/",
        "https://example.org/\u202Efile", "https://%65xample.org/", "https://0127.0.0.1/",
        "https://2130706433/", "https://0x7f000001/", "http:example.org",
        "https://example.org:65536/", "https://example.org:/", "https://a..example/",
        "https:///", "https://[::1", "https://example.org/%zz", "https://faß.de/",
        "https://xn--abcd.ru/", "x".repeat(8193))
    for (url in invalid) verify(UrlParser.parse(url, suffixes) is UrlInput.Invalid, "Ambiguous URL accepted: $url")
    for (text in listOf("WIFI:T:WPA;S:network;P:password;;", "mailto:a@example.org",
            "tel:+70000000000", "BEGIN:VCARD\nVERSION:3.0", "hello", "javascript:alert(1)", "intent://scan/#Intent;end"))
        verify(UrlParser.parse(text, suffixes) !is UrlInput.Web, "Non-web payload may not open as a website")
    verify(web("EXAMPLE.ORG/path").normalized == "https://example.org/path", "Infer HTTPS and normalize host")
    verify(web("HTTPS://EXAMPLE.ORG:443/a?X=Y#part").normalized == "https://example.org/a?X=Y#part", "Case and default port")
    verify(web("https://example.org./").host == "example.org", "Trailing root dot")
    verify(web("https://a.b.example.co.uk/").domain == "example.co.uk", "Multi-label public suffix")
    verify(web("https://user.github.io/").domain == "user.github.io", "Private hosting boundary")
    verify(web("https://8.8.8.8/").domain == "8.8.8.8", "Do not shorten IP addresses")
    for ((host, expected) in listOf("a.b.ck" to "a.b.ck", "www.ck" to "www.ck", "x.www.ck" to "www.ck"))
        verify(DomainSuffixes(sequenceOf("*.ck", "!www.ck")).registrableDomain(host) == expected, "PSL wildcard/exception")
    for (url in listOf("https://clck.ru/123", "https://bit.ly/abc")) {
        verify(local(url).unresolvedRedirect, "Shortener must stay incomplete")
        verify(verdict(url, ReputationState.NOT_LISTED) == Verdict.UNKNOWN, "Shortener target not cleared")
    }
    for (state in ReputationState.entries) {
        verify(verdict("https://example.org/", state) == when(state) {
            ReputationState.PHISHING -> Verdict.MALICIOUS
            ReputationState.NOT_LISTED -> Verdict.SAFE
            else -> Verdict.UNKNOWN
        }, "Coverage state: $state")
    }
    verify(verdict("https://sberbank.ru/", ReputationState.PHISHING) == Verdict.MALICIOUS,
        "Official-name exception must never override a database match")
    val url = "https://example.org/"
    fun response(status: Int, body: String) = YandexProtocol.decode(status, body, url, suffixes)
    for (body in listOf("", "{}", """{"matches":[]}"""))
        verify(response(200, body).state == ReputationState.NOT_LISTED, "Valid empty answer")
    for (body in listOf("broken", "[]", "null", """{"error":"denied"}""", """{"matches":null}""",
            """{"matches":"none"}""", """{"something":"unexpected"}"""))
        verify(response(200, body).state == ReputationState.INVALID_RESPONSE, "Malformed response may not clear URL")
    val positive = """{"matches":[{"threatType":"SOCIAL_ENGINEERING","threatEntryType":"URL","threat":{"url":"https://example.org/"},"cacheDuration":"1200.00s"}]}"""
    verify(response(200, positive).state == ReputationState.PHISHING, "Known phishing response")
    verify(response(200, positive).cacheMillis == 1_200_000L, "Respect provider cache TTL")
    verify(response(200, positive.replace("1200.00s", "999999999s")).cacheMillis == 86_400_000L, "Bound TTL")
    verify(response(200, positive.replace("example.org", "other.example")).state == ReputationState.INVALID_RESPONSE, "Reject mismatched URL")
    verify(response(200, positive.replace("SOCIAL_ENGINEERING", "MALWARE")).state == ReputationState.INVALID_RESPONSE, "Do not label malware as phishing")
    for ((code, state) in listOf(401 to ReputationState.AUTH_ERROR, 403 to ReputationState.AUTH_ERROR,
            429 to ReputationState.RATE_LIMITED, 500 to ReputationState.UNAVAILABLE,
            302 to ReputationState.UNAVAILABLE, 204 to ReputationState.UNAVAILABLE))
        verify(response(code, "{}").state == state, "HTTP error handling $code")
    val request = YandexProtocol.requestBody(url)
    verify("SOCIAL_ENGINEERING" in request && "MALWARE" !in request && "UNWANTED_SOFTWARE" !in request,
        "Request phishing-related category only")
    verify("example.org" in request && "ANY_PLATFORM" in request, "Request URL and platform")
    val previousLocale = Locale.getDefault()
    try {
        Locale.setDefault(Locale.forLanguageTag("tr-TR"))
        verify(web("HTTPS://EXAMPLE.ORG/").host == "example.org", "Locale-independent parsing")
    } finally { Locale.setDefault(previousLocale) }
    for (state in Verdict.entries) {
        val expected = when (state) {
            Verdict.SAFE -> LinkOpening.CONFIRM
            Verdict.SUSPICIOUS, Verdict.MALICIOUS, Verdict.UNKNOWN -> LinkOpening.WARN_AND_CONFIRM
            Verdict.INVALID, Verdict.NOT_A_LINK -> LinkOpening.BLOCKED
        }
        verify(LinkOpeningPolicy.action(state, "https://example.org/") == expected,
            "User override must preserve confirmation requirements: $state")
        for (invalidTarget in listOf(null, "", "javascript:alert(1)", "file:///etc/passwd",
                "intent://scan/#Intent;end", "https://", "https://exa mple.org/",
                "https://example.org\\@other.example/", "https://example.org/\npath")) {
            verify(LinkOpeningPolicy.action(state, invalidTarget) == LinkOpening.BLOCKED,
                "An override must not open malformed or non-web targets")
        }
    }
    verify(LinkOpeningPolicy.action(Verdict.MALICIOUS, "http://example.org/") == LinkOpening.WARN_AND_CONFIRM,
        "A known phishing verdict can only be overridden through an explicit warning")
    println("PASS: $assertions security regression assertions")
    if ("--live" in args) {
        val properties = java.util.Properties().apply {
            File(root, "secrets.properties").reader(Charsets.UTF_8).use { load(it) }
        }
        val key = properties.getProperty("YANDEX_API_KEY", "")
        verify(key.isNotBlank(), "Developer key must be configured")
        val result = ReputationApi.yandexSafeBrowsing(url, key, suffixes)
        verify(result.state == ReputationState.NOT_LISTED, "Live Yandex lookup: " + result.state)
        println("PASS: live lookup using the actual Android app client (benign control URL)")
    }
}
