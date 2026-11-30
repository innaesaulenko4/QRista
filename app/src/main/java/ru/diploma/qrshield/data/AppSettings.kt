package ru.diploma.qrshield.data

import android.content.Context
import androidx.appcompat.app.AppCompatDelegate

object Settings {
    const val THEME_SYSTEM = 0
    const val THEME_LIGHT = 1
    const val THEME_DARK = 2
    private fun prefs(c: Context) = c.getSharedPreferences("qrshield_settings", Context.MODE_PRIVATE)
    fun theme(c: Context) = prefs(c).getInt("theme", THEME_SYSTEM)
    fun setTheme(c: Context, value: Int) { prefs(c).edit().putInt("theme", value).apply() }
    fun onlineEnabled(c: Context) = prefs(c).getBoolean("yandex_online", true)
    fun setOnlineEnabled(c: Context, value: Boolean) { prefs(c).edit().putBoolean("yandex_online", value).apply() }
    fun yandexKey(): String = BundledYandexKey.value
    fun applyTheme(c: Context) {
        AppCompatDelegate.setDefaultNightMode(when (theme(c)) {
            THEME_LIGHT -> AppCompatDelegate.MODE_NIGHT_NO
            THEME_DARK -> AppCompatDelegate.MODE_NIGHT_YES
            else -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
        })
    }
}
