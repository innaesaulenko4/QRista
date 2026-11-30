package ru.diploma.qrshield.core

// SAFE is retained for compatibility with the 1.0 journal; UI never promises safety.
enum class Verdict { SAFE, SUSPICIOUS, MALICIOUS, UNKNOWN, INVALID, NOT_A_LINK }
enum class ReputationState { PHISHING, NOT_LISTED, NOT_CONFIGURED, DISABLED, AUTH_ERROR,
    RATE_LIMITED, UNAVAILABLE, INVALID_RESPONSE, LOCAL_ADDRESS }

data class ReputationResult(
    val state: ReputationState,
    val checkedAt: Long = System.currentTimeMillis(),
    val cacheMillis: Long = 0,
    val fromCache: Boolean = false
)

object DetectionPolicy {
    fun verdict(local: LocalAssessment, reputation: ReputationResult): Verdict = when {
        reputation.state == ReputationState.PHISHING -> Verdict.MALICIOUS
        local.suspicious -> Verdict.SUSPICIOUS
        reputation.state != ReputationState.NOT_LISTED || local.unresolvedRedirect -> Verdict.UNKNOWN
        else -> Verdict.SAFE
    }
}
