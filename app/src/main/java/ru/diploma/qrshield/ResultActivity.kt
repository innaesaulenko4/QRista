package ru.diploma.qrshield

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ru.diploma.qrshield.core.AnalysisResult
import ru.diploma.qrshield.core.CheckResult
import ru.diploma.qrshield.core.Level
import ru.diploma.qrshield.core.Verdict
import ru.diploma.qrshield.core.LinkOpening
import ru.diploma.qrshield.core.LinkOpeningPolicy
import ru.diploma.qrshield.data.HistoryRepository
import ru.diploma.qrshield.data.ScanEntry
import ru.diploma.qrshield.databinding.ActivityResultBinding
import ru.diploma.qrshield.databinding.ItemCheckBinding
import ru.diploma.qrshield.util.Glossary

class ResultActivity : AppCompatActivity() {

    private lateinit var binding: ActivityResultBinding
    private var linkDialog: AlertDialog? = null

    companion object {
        private const val EXTRA = "analysis_result"
        fun intent(context: Context, result: AnalysisResult): Intent =
            Intent(context, ResultActivity::class.java).putExtra(EXTRA, result)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityResultBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val result: AnalysisResult? =
            if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(EXTRA, AnalysisResult::class.java)
            else @Suppress("DEPRECATION") intent.getParcelableExtra(EXTRA)

        if (result == null) { finish(); return }

        binding.toolbar.setNavigationOnClickListener { finish() }
        bind(result)

        if (savedInstanceState == null) lifecycleScope.launch {
            val saved = withContext(Dispatchers.IO) { runCatching { saveToHistory(result) }.isSuccess }
            if (!saved) android.widget.Toast.makeText(this@ResultActivity,
                "Результат показан, но сохранить историю не удалось.", android.widget.Toast.LENGTH_SHORT).show()
        }
    }

    private fun bind(r: AnalysisResult) {
        // --- Баннер вердикта ---
        val (title, subtitle, colorRes, iconRes) = when (r.verdict) {
            Verdict.MALICIOUS -> Quad("Обнаружен фишинг", "Адрес отмечен Яндексом: не открывайте", R.color.bad, R.drawable.ic_shield_alert)
            Verdict.SUSPICIOUS -> Quad("Есть признаки подделки", "Изучите причины предупреждения ниже", R.color.warn, R.drawable.ic_alert)
            Verdict.SAFE -> Quad("Признаков фишинга не найдено", "Это не гарантия безопасности сайта", R.color.ok, R.drawable.ic_check)
            Verdict.UNKNOWN -> Quad("Проверка неполная", "Подлинность ссылки не подтверждена", R.color.muted, R.drawable.ic_alert)
            Verdict.INVALID -> Quad("Некорректный адрес", "Переход по этой записи отключён", R.color.warn, R.drawable.ic_alert)
            Verdict.NOT_A_LINK -> Quad("В QR-коде не веб-ссылка", "Проверка на фишинг неприменима", R.color.muted, R.drawable.ic_alert)
        }
        val color = ContextCompat.getColor(this, colorRes)
        binding.verdictTitle.text = title
        binding.verdictSubtitle.text = subtitle
        binding.verdictIcon.setImageResource(iconRes)
        binding.verdictBanner.setCardBackgroundColor(withAlpha(color, 0.14f))
        binding.verdictIcon.setColorFilter(color)
        binding.verdictTitle.setTextColor(color)

        // --- Адрес / несоответствие домена ---
        binding.urlText.text = r.rawUrl
        if (r.domainMismatch) {
            binding.mismatchCard.visibility = View.VISIBLE
            binding.shownDomain.text = r.shownDomain
            binding.realDomain.text = r.realDomain
        } else {
            binding.mismatchCard.visibility = View.GONE
        }

        // --- Список проверок ---
        binding.checksContainer.removeAllViews()
        r.checks.forEach { addCheck(it) }

        // --- Рекомендации ---
        binding.recsContainer.removeAllViews()
        r.recommendations.forEach { rec ->
            val tv = layoutInflater.inflate(R.layout.item_recommendation, binding.recsContainer, false) as android.widget.TextView
            tv.text = "•  $rec"
            binding.recsContainer.addView(tv)
        }

        // --- Кнопки действий ---
        val opening = LinkOpeningPolicy.action(r.verdict, r.normalizedUrl)
        if (opening == LinkOpening.CONFIRM) {
            binding.btnPrimary.text = "Открыть ссылку"
            binding.btnPrimary.setOnClickListener { confirmOpen(r) }
        } else {
            binding.btnPrimary.text = "Не открывать"
            binding.btnPrimary.setBackgroundColor(color)
            binding.btnPrimary.setOnClickListener { finish() }
        }
        binding.btnOpenAnyway.visibility =
            if (opening == LinkOpening.WARN_AND_CONFIRM) View.VISIBLE else View.GONE
        binding.btnOpenAnyway.setOnClickListener { confirmOpen(r) }
        binding.btnReport.setOnClickListener { report(r) }
    }

    private fun confirmOpen(r: AnalysisResult) {
        if (linkDialog?.isShowing == true) return
        val action = LinkOpeningPolicy.action(r.verdict, r.normalizedUrl)
        if (action == LinkOpening.BLOCKED) return
        val url = r.normalizedUrl ?: return
        val risky = action == LinkOpening.WARN_AND_CONFIRM
        val warning = when (r.verdict) {
            Verdict.MALICIOUS -> "Яндекс отметил адрес как фишинг или мошенничество. На сайте могут украсть пароль, платёжные данные или деньги."
            Verdict.SUSPICIOUS -> "В ссылке обнаружены признаки подделки. Не вводите пароли, данные карты и коды из СМС."
            Verdict.UNKNOWN -> "Проверка не завершена полностью. Подлинность адреса не подтверждена."
            else -> "Признаков фишинга не найдено, но безопасность содержимого сайта не гарантируется."
        }
        linkDialog = AlertDialog.Builder(this)
            .setTitle(if (risky) "Вы уверены, что хотите перейти?" else "Открыть сайт?")
            .setMessage(warning + "\n\nФактический домен:\n" + r.realDomain +
                "\n\n" + url + "\n\nПоследующие перенаправления и получатель платежа не проверены.")
            .setNegativeButton("Отмена", null)
            .setPositiveButton(if (risky) "Всё равно перейти" else "Открыть") { _, _ -> openUrl(url) }
            .create().also { dialog ->
                dialog.setOnDismissListener { linkDialog = null }
                dialog.show()
                if (risky) dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                    .setTextColor(ContextCompat.getColor(this, R.color.bad))
            }
    }

    private fun addCheck(c: CheckResult) {
        val row = ItemCheckBinding.inflate(layoutInflater, binding.checksContainer, false)
        // Название проверки — при наличии термина делаем его кликабельным
        if (Glossary.hasTerm(c.term)) {
            val word = when (c.term) {
                "признак" -> "Признаки"
                "антивирус" -> "Антивирусные"
                else -> c.source.substringBefore(' ')
            }
            Glossary.linkify(row.checkTitle, c.source, word, c.term!!)
        } else {
            row.checkTitle.text = c.source
        }
        row.checkDetail.text = c.detail
        row.checkBadge.text = c.badge
        val fg = badgeColor(c.level)
        row.checkBadge.setTextColor(fg)
        row.checkBadge.backgroundTintList = android.content.res.ColorStateList.valueOf(withAlpha(fg, 0.16f))
        binding.checksContainer.addView(row.root)
    }

    private fun badgeColor(level: Level): Int {
        val res = when (level) {
            Level.BAD -> R.color.bad
            Level.WARN -> R.color.warn
            Level.OK -> R.color.ok
            Level.INFO -> R.color.muted
        }
        return ContextCompat.getColor(this, res)
    }

    private fun saveToHistory(r: AnalysisResult) {
        HistoryRepository(this).add(
            ScanEntry(
                url = r.rawUrl,
                domain = r.realDomain,
                verdict = r.verdict,
                timestamp = r.timestamp
            )
        )
    }

    private fun openUrl(url: String) {
        val uri = Uri.parse(url)
        if (uri.scheme !in setOf("https", "http") || uri.host.isNullOrEmpty()) return
        runCatching { startActivity(Intent(Intent.ACTION_VIEW, uri)) }.onFailure {
            android.widget.Toast.makeText(this, "Не удалось открыть ссылку. Проверьте наличие браузера.",
                android.widget.Toast.LENGTH_SHORT).show()
        }
    }

    private fun report(r: AnalysisResult) {
        val body = "Подозрительный QR-код\nСсылка: ${r.rawUrl}\nВердикт: ${r.verdict}"
        val intent = Intent(Intent.ACTION_SENDTO).apply {
            data = Uri.parse("mailto:")
            putExtra(Intent.EXTRA_SUBJECT, "Жалоба на QR-код (квишинг)")
            putExtra(Intent.EXTRA_TEXT, body)
        }
        runCatching { startActivity(Intent.createChooser(intent, "Сообщить об угрозе")) }
    }

    private fun withAlpha(color: Int, alpha: Float): Int {
        val a = (alpha * 255).toInt()
        return (a shl 24) or (color and 0x00FFFFFF)
    }

    private data class Quad(val a: String, val b: String, val c: Int, val d: Int)

    override fun onDestroy() {
        linkDialog?.dismiss()
        linkDialog = null
        super.onDestroy()
    }
}
