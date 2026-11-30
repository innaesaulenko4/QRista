package ru.diploma.qrshield.core

import android.os.Parcelable
import kotlinx.parcelize.Parcelize

/** Уровень отдельной проверки. */
enum class Level { OK, WARN, BAD, INFO }

/**
 * Результат одной проверки (репутационный сервис, эвристика или чёрный список).
 * [term] — техническое слово, для которого в интерфейсе доступно всплывающее пояснение.
 */
@Parcelize
data class CheckResult(
    val source: String,
    val detail: String,
    val level: Level,
    val badge: String,
    val term: String? = null
) : Parcelable

/** Полный результат анализа одной ссылки. */
@Parcelize
data class AnalysisResult(
    val rawUrl: String,
    val shownDomain: String,
    val realDomain: String,
    val domainMismatch: Boolean,
    val verdict: Verdict,
    val score: Int,
    val checks: List<CheckResult>,
    val recommendations: List<String>,
    val timestamp: Long,
    val normalizedUrl: String? = null
) : Parcelable
