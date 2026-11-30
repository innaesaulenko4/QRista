package ru.diploma.qrshield.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.net.SocketTimeoutException
import java.io.IOException

object ReputationApi {
    suspend fun yandexSafeBrowsing(url: String, key: String, suffixes: DomainSuffixes): ReputationResult =
      withTimeoutOrNull(12_000) {
        withContext(Dispatchers.IO) {
            ensureActive()
            if (key.isBlank()) return@withContext ReputationResult(ReputationState.NOT_CONFIGURED)
            val conn = (URL("https://sba.yandex.net/v4/threatMatches:find?key=" +
                URLEncoder.encode(key, "UTF-8")).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                instanceFollowRedirects = false // Never forward the credential to a redirect target.
                doOutput = true
                connectTimeout = 4000
                readTimeout = 5000
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "QRista/1.2")
            }
            try {
                val address = YandexProtocol.withoutFragment(url)
                conn.outputStream.use { it.write(YandexProtocol.requestBody(address).toByteArray(Charsets.UTF_8)) }
                ensureActive()
                val status = conn.responseCode
                val body = if (status == 200) conn.inputStream.bufferedReader(Charsets.UTF_8).use {
                    val buffer = CharArray(4096)
                    val text = StringBuilder()
                    while (true) {
                        ensureActive()
                        val count = it.read(buffer)
                        if (count < 0) break
                        text.append(buffer, 0, count)
                        if (text.length > 1_048_576) return@withContext ReputationResult(ReputationState.INVALID_RESPONSE)
                    }
                    text.toString()
                } else ""
                ensureActive()
                YandexProtocol.decode(status, body, address, suffixes)
            } catch (_: SocketTimeoutException) {
                ReputationResult(ReputationState.UNAVAILABLE)
            } catch (_: IOException) {
                ReputationResult(ReputationState.UNAVAILABLE)
            } finally {
                conn.disconnect()
            }
        }
      } ?: ReputationResult(ReputationState.UNAVAILABLE)
}
