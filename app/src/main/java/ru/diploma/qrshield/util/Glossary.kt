package ru.diploma.qrshield.util

import android.content.Context
import android.text.SpannableString
import android.text.Spanned
import android.text.method.LinkMovementMethod
import android.text.style.ClickableSpan
import android.text.style.UnderlineSpan
import android.view.View
import android.widget.TextView
import androidx.appcompat.app.AlertDialog

/**
 * Словарь понятных объяснений для технических терминов. Термин в тексте
 * подчёркивается и по нажатию показывает простое пояснение — чтобы обычный
 * пользователь не встречал непонятных слов вроде «детект» или «движок».
 */
object Glossary {

    private val TERMS: Map<String, Pair<String, String>> = mapOf(
        "признак" to ("Признак обмана" to
            "Это подозрительная особенность ссылки — например, цифры вместо названия сайта или тревожное слово. " +
            "Один признак ещё не значит обман, но чем их больше, тем выше риск."),
        "антивирус" to ("Антивирусные сервисы" to
            "Ссылку одновременно проверяют десятки независимых защитных программ разных компаний. " +
            "Чем больше из них считают её опасной, тем серьёзнее угроза."),
        "детект" to ("Обнаружение угрозы" to
            "Так называют момент, когда защитная система распознала в ссылке что-то опасное."),
        "движок" to ("Проверяющая программа" to
            "Отдельная антивирусная программа, которая самостоятельно проверяет ссылку. " +
            "Их много, и решение принимается по совокупности."),
        "фишинг" to ("Фишинг" to
            "Обман, когда поддельный сайт притворяется настоящим (банком, госуслугами, магазином), " +
            "чтобы выманить логин, пароль или деньги."),
        "квишинг" to ("Квишинг" to
            "Фишинг через QR-код: под безобидным квадратиком прячется ссылка на поддельный сайт."),
        "https" to ("Защищённое соединение (HTTPS)" to
            "Значок замка означает, что данные между вами и сайтом передаются в зашифрованном виде. " +
            "Его отсутствие — повод насторожиться."),
        "домен" to ("Домен" to
            "Настоящее имя сайта, например sberbank.ru. Мошенники часто делают похожие адреса, " +
            "например sbrbank-verify.xyz.")
    )

    fun hasTerm(term: String?) = term != null && TERMS.containsKey(term)

    fun show(context: Context, term: String) {
        val entry = TERMS[term] ?: return
        AlertDialog.Builder(context)
            .setTitle(entry.first)
            .setMessage(entry.second)
            .setPositiveButton("Понятно", null)
            .show()
    }

    /**
     * Делает первое вхождение слова [word] в [text] кликабельным. По нажатию
     * показывает пояснение из словаря по ключу [term].
     */
    fun linkify(tv: TextView, text: String, word: String, term: String) {
        val spannable = SpannableString(text)
        val start = text.indexOf(word, ignoreCase = true)
        if (start >= 0) {
            val end = start + word.length
            spannable.setSpan(object : ClickableSpan() {
                override fun onClick(widget: View) = show(tv.context, term)
            }, start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            spannable.setSpan(UnderlineSpan(), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        tv.text = spannable
        tv.movementMethod = LinkMovementMethod.getInstance()
    }
}
