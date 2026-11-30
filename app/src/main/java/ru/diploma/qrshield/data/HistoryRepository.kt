package ru.diploma.qrshield.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import ru.diploma.qrshield.core.Verdict
import java.io.File
import android.util.AtomicFile

/** Одна запись журнала сканирований. */
data class ScanEntry(
    val url: String,
    val domain: String,
    val verdict: Verdict,
    val timestamp: Long
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("url", url); put("domain", domain); put("verdict", verdict.name)
        put("timestamp", timestamp)
        put("schema", 2)
    }

    companion object {
        fun fromJson(o: JSONObject) = ScanEntry(
            url = o.getString("url"),
            domain = o.getString("domain"),
            verdict = if (o.optInt("schema", 1) < 2) Verdict.UNKNOWN
                else runCatching { Verdict.valueOf(o.getString("verdict")) }.getOrDefault(Verdict.UNKNOWN),
            timestamp = o.getLong("timestamp")
        )
    }
}

/** Журнал сканирований на основе JSON-файла во внутренней памяти. */
class HistoryRepository(private val context: Context) {

    private val file: File get() = File(context.filesDir, "history.json")

    fun all(): List<ScanEntry> = synchronized(HistoryRepository::class.java) {
        if (!file.exists() && !File(file.path + ".bak").exists()) return@synchronized emptyList()
        runCatching {
            val arr = JSONArray(AtomicFile(file).openRead().bufferedReader(Charsets.UTF_8).use { it.readText() })
            (0 until arr.length()).map { ScanEntry.fromJson(arr.getJSONObject(it)) }
                .sortedByDescending { it.timestamp }
        }.getOrDefault(emptyList())
    }

    fun add(entry: ScanEntry) = synchronized(HistoryRepository::class.java) {
        val list = all().toMutableList()
        list.add(0, entry)
        val trimmed = list.take(500)
        val arr = JSONArray()
        trimmed.forEach { arr.put(it.toJson()) }
        val atomic = AtomicFile(file)
        val stream = atomic.startWrite()
        try {
            stream.write(arr.toString().toByteArray(Charsets.UTF_8))
            atomic.finishWrite(stream)
        } catch (e: Exception) {
            atomic.failWrite(stream)
            throw e
        }
    }

    fun clear() = synchronized(HistoryRepository::class.java) { AtomicFile(file).delete() }

    fun stats(list: List<ScanEntry> = all()): Stats {
        val threats = list.count { it.verdict in setOf(Verdict.MALICIOUS, Verdict.SUSPICIOUS) }
        val topDomains = list.filter { it.verdict in setOf(Verdict.MALICIOUS, Verdict.SUSPICIOUS) }
            .groupingBy { it.domain }.eachCount()
            .entries.sortedByDescending { it.value }.take(3)
            .map { it.key to it.value }
        return Stats(total = list.size, threats = threats, topDomains = topDomains)
    }

    data class Stats(val total: Int, val threats: Int, val topDomains: List<Pair<String, Int>>)
}
