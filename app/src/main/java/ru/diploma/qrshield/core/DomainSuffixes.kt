package ru.diploma.qrshield.core

import java.net.IDN
import java.util.Locale

/** Offline public-suffix rules, including private hosting boundaries. No DNS requests. */
class DomainSuffixes(lines: Sequence<String>) {
    private val exact = HashSet<String>()
    private val wildcard = HashSet<String>()
    private val exceptions = HashSet<String>()

    init {
        lines.map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("//") }.forEach {
            val rule = it.removePrefix("!").removePrefix("*.")
            val ascii = rule.split('.').joinToString(".") { label ->
                IDN.toASCII(label, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
            }
            when {
                it.startsWith("!") -> exceptions.add(ascii)
                it.startsWith("*.") -> wildcard.add(ascii)
                else -> exact.add(ascii)
            }
        }
    }

    fun registrableDomain(host: String): String {
        if (host.contains(':') || host.all { it.isDigit() || it == '.' }) return host
        val labels = host.split('.')
        var suffixSize = 1
        for (i in labels.indices) {
            val suffix = labels.drop(i).joinToString(".")
            if (suffix in exceptions) return labels.takeLast(labels.size - i).joinToString(".")
            if (suffix in exact) suffixSize = maxOf(suffixSize, labels.size - i)
            if (i > 0 && suffix in wildcard) suffixSize = maxOf(suffixSize, labels.size - i + 1)
        }
        return labels.takeLast(minOf(labels.size, suffixSize + 1)).joinToString(".")
    }
}
