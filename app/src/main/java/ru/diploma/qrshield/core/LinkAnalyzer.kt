package ru.diploma.qrshield.core

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import ru.diploma.qrshield.data.ReputationCache
import ru.diploma.qrshield.data.Settings
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object UrlAnalyzer {
    @Volatile private var suffixCache: DomainSuffixes? = null
    @Synchronized private fun suffixes(c: Context): DomainSuffixes {
        suffixCache?.let { return it }
        return c.assets.open("public_suffix_list.dat").bufferedReader(Charsets.UTF_8).use {
            DomainSuffixes(it.lineSequence()).also { rules -> suffixCache = rules }
        }
    }

    suspend fun analyze(context: Context, rawUrl: String): AnalysisResult = withContext(Dispatchers.IO) {
        val rules = suffixes(context)
        when (val input = UrlParser.parse(rawUrl, rules)) {
            is UrlInput.Invalid -> return@withContext nonWeb(rawUrl, Verdict.INVALID, input.reason)
            is UrlInput.Other -> return@withContext nonWeb(rawUrl, Verdict.NOT_A_LINK, input.description)
            is UrlInput.Web -> {
                val u = input.url
                val local = Heuristics.analyze(u, rules)
                val checks = mutableListOf(CheckResult("Фактический адрес",
                    "Домен: " + u.host + "\nОсновной домен: " + u.domain +
                        "\nПроверяемая ссылка: " + u.normalized +
                        if (u.inferredScheme) "\nСхема не указана: для проверки выбран HTTPS." else "",
                    Level.INFO, "Адрес"))
                checks.add(CheckResult("Признаки подделки",
                    if (local.flags.isEmpty()) "Локальные правила не обнаружили признаков подделки."
                    else local.flags.joinToString("\n") { "• " + it.text },
                    if (local.flags.isEmpty()) Level.OK else Level.WARN,
                    local.flags.size.toString(), term = "признак"))
                val reputation = when {
                    u.privateAddress || u.userInfo != null -> ReputationResult(ReputationState.LOCAL_ADDRESS)
                    else -> ReputationCache.read(context, u.normalized) ?: when {
                        !Settings.onlineEnabled(context) -> ReputationResult(ReputationState.DISABLED)
                        else -> ReputationApi.yandexSafeBrowsing(u.normalized, Settings.yandexKey(), rules)
                    }
                }
                ensureActive()
                ReputationCache.write(context, u.normalized, reputation)
                checks.add(reputationCheck(reputation))
                checks.add(CheckResult("Границы проверки",
                    "Проверена ссылка из QR-кода. Содержимое страницы, получатель платежа и возможные последующие перенаправления не проверялись.",
                    Level.INFO, "Важно"))
                val verdict = DetectionPolicy.verdict(local, reputation)
                val expected = local.flags.firstNotNullOfOrNull { it.expectedDomain }
                AnalysisResult(u.original, expected ?: u.domain, u.host, expected != null,
                    verdict, local.score, checks, recommendations(verdict),
                    System.currentTimeMillis(), u.normalized)
            }
        }
    }

    private fun nonWeb(raw: String, verdict: Verdict, reason: String) = AnalysisResult(
        raw.take(8192), "", "", false, verdict, 0,
        listOf(CheckResult("Содержимое QR-кода", reason, Level.INFO, "Без перехода")),
        listOf("Автоматический переход отключён. Не вводите личные данные по непроверенному адресу."),
        System.currentTimeMillis())

    fun reputationCheck(r: ReputationResult): CheckResult {
        val time = SimpleDateFormat("dd.MM.yyyy HH:mm:ss", Locale.getDefault()).format(Date(r.checkedAt))
        val detail = when (r.state) {
            ReputationState.PHISHING -> "Яндекс относит адрес к социальной инженерии (фишинг или мошенничество)."
            ReputationState.NOT_LISTED -> "Адрес не найден в проверяемой категории социальной инженерии. Это не гарантия безопасности."
            ReputationState.NOT_CONFIGURED -> "Ключ Яндекс Safe Browsing не добавлен разработчиком. Онлайн-проверка не выполнена."
            ReputationState.DISABLED -> "Онлайн-проверка выключена в настройках."
            ReputationState.AUTH_ERROR -> "Яндекс отклонил ключ или доступ к Safe Browsing. Проверка не выполнена."
            ReputationState.RATE_LIMITED -> "Достигнут лимит запросов Яндекса. Повторите проверку позже."
            ReputationState.UNAVAILABLE -> "Нет ответа Яндекса: возможна ошибка сети, тайм-аут или недоступность сервиса."
            ReputationState.INVALID_RESPONSE -> "Ответ Яндекса не удалось достоверно разобрать. Он не считается результатом «угроз нет»."
            ReputationState.LOCAL_ADDRESS -> "Локальный адрес или ссылка с данными пользователя не переданы во внешний сервис."
        }
        val complete = r.state in setOf(ReputationState.PHISHING, ReputationState.NOT_LISTED)
        return CheckResult("Яндекс Safe Browsing", detail +
            if (complete) "\n" + (if (r.fromCache) "Сохранённый ответ от " else "Проверено: ") + time else "",
            when (r.state) { ReputationState.PHISHING -> Level.BAD; ReputationState.NOT_LISTED -> Level.OK; else -> Level.INFO },
            when (r.state) { ReputationState.PHISHING -> "Фишинг"; ReputationState.NOT_LISTED -> "Нет совпадения"; else -> "Не выполнена" })
    }

    private fun recommendations(verdict: Verdict): List<String> = when (verdict) {
        Verdict.MALICIOUS -> listOf("Не открывайте адрес и не вводите логины, пароли или коды из СМС.",
            "Откройте нужную организацию через её официальное приложение или сохранённый адрес.")
        Verdict.SUSPICIOUS -> listOf("Есть признаки подделки. Не вводите личные или платёжные данные.",
            "Уточните адрес организации независимо от QR-кода.")
        Verdict.UNKNOWN -> listOf("Подлинность ссылки не подтверждена. Не считайте отсутствие результата разрешением на переход.",
            "Проверьте подключение и повторите анализ или откройте нужное приложение организации.")
        else -> listOf("Известных признаков фишинга не найдено; безопасность содержимого сайта не гарантируется.",
            "Перед оплатой отдельно проверьте получателя, а перед входом — домен.")
    }
}
