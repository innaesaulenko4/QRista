package ru.diploma.qrshield.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import ru.diploma.qrshield.R
import ru.diploma.qrshield.core.Verdict
import ru.diploma.qrshield.data.HistoryRepository
import ru.diploma.qrshield.data.ScanEntry
import ru.diploma.qrshield.databinding.FragmentHistoryBinding
import ru.diploma.qrshield.databinding.ItemDomainBinding
import ru.diploma.qrshield.databinding.ItemHistoryBinding
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class HistoryFragment : Fragment() {

    private var _b: FragmentHistoryBinding? = null
    private val b get() = _b!!
    private var renderJob: Job? = null
    private val timeFmt = SimpleDateFormat("dd.MM HH:mm", Locale.getDefault())

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, s: Bundle?): View {
        _b = FragmentHistoryBinding.inflate(inflater, container, false)
        return b.root
    }

    override fun onViewCreated(view: View, s: Bundle?) {
        b.btnClear.setOnClickListener {
            val ctx = requireContext().applicationContext
            viewLifecycleOwner.lifecycleScope.launch {
                withContext(Dispatchers.IO) { HistoryRepository(ctx).clear() }
                render()
            }
        }
        render()
    }

    override fun onResume() { super.onResume(); render() }

    private fun render() {
        if (_b == null) return
        renderJob?.cancel()
        val ctx = requireContext().applicationContext
        renderJob = viewLifecycleOwner.lifecycleScope.launch {
        val (stats, list) = withContext(Dispatchers.IO) {
            val repo = HistoryRepository(ctx)
            val entries = repo.all()
            repo.stats(entries) to entries
        }
        if (_b == null) return@launch
        b.statThreats.text = stats.threats.toString()
        b.statTotal.text = stats.total.toString()

        // Топ опасных доменов
        b.topDomains.removeAllViews()
        val maxCount = stats.topDomains.maxOfOrNull { it.second } ?: 1
        if (stats.topDomains.isEmpty()) {
            b.topDomainsCard.visibility = View.GONE
        } else {
            b.topDomainsCard.visibility = View.VISIBLE
            stats.topDomains.forEach { (domain, count) ->
                val row = ItemDomainBinding.inflate(layoutInflater, b.topDomains, false)
                row.domainName.text = domain
                row.domainCount.text = count.toString()
                row.domainBar.layoutParams.width = (200 * count / maxCount).coerceAtLeast(24)
                b.topDomains.addView(row.root)
            }
        }

        // Журнал
        b.historyList.removeAllViews()
        if (list.isEmpty()) {
            b.emptyState.visibility = View.VISIBLE
            b.historyCard.visibility = View.GONE
        } else {
            b.emptyState.visibility = View.GONE
            b.historyCard.visibility = View.VISIBLE
            list.take(50).forEach { addHistoryRow(it) }
        }
        }
    }

    private fun addHistoryRow(entry: ScanEntry) {
        val row = ItemHistoryBinding.inflate(layoutInflater, b.historyList, false)
        row.hDomain.text = entry.domain
        val (label, colorRes) = when (entry.verdict) {
            Verdict.MALICIOUS -> "Вредоносный" to R.color.bad
            Verdict.SUSPICIOUS -> "Подозрительный" to R.color.warn
            Verdict.SAFE -> "Не найдено признаков" to R.color.ok
            Verdict.UNKNOWN -> "Проверка неполная" to R.color.muted
            Verdict.INVALID -> "Некорректный адрес" to R.color.warn
            Verdict.NOT_A_LINK -> "Не веб-ссылка" to R.color.muted
        }
        row.hVerdict.text = label
        val color = ContextCompat.getColor(requireContext(), colorRes)
        row.hDot.setColorFilter(color)
        row.hVerdict.setTextColor(color)
        row.hTime.text = timeFmt.format(Date(entry.timestamp))
        b.historyList.addView(row.root)
    }

    override fun onDestroyView() { renderJob?.cancel(); super.onDestroyView(); _b = null }
}
