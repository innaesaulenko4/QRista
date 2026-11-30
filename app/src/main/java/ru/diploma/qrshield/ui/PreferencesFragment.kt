package ru.diploma.qrshield.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ru.diploma.qrshield.core.UrlAnalyzer
import ru.diploma.qrshield.data.ReputationCache
import ru.diploma.qrshield.data.Settings
import ru.diploma.qrshield.databinding.FragmentSettingsV2Binding

class SettingsFragment : Fragment() {
    private var binding: FragmentSettingsV2Binding? = null
    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, s: Bundle?): View =
        FragmentSettingsV2Binding.inflate(inflater, container, false).also { binding = it }.root

    override fun onViewCreated(view: View, s: Bundle?) {
        val b = binding ?: return
        val ctx = requireContext().applicationContext
        when (Settings.theme(ctx)) {
            Settings.THEME_LIGHT -> b.themeLight.isChecked = true
            Settings.THEME_DARK -> b.themeDark.isChecked = true
            else -> b.themeSystem.isChecked = true
        }
        b.themeGroup.setOnCheckedChangeListener { _, id ->
            Settings.setTheme(ctx, when (id) {
                b.themeLight.id -> Settings.THEME_LIGHT
                b.themeDark.id -> Settings.THEME_DARK
                else -> Settings.THEME_SYSTEM
            })
            Settings.applyTheme(ctx)
        }
        b.switchYandex.isChecked = Settings.onlineEnabled(ctx)
        b.switchYandex.setOnCheckedChangeListener { _, checked -> Settings.setOnlineEnabled(ctx, checked) }
        b.connectionStatus.text = if (Settings.yandexKey().isBlank())
            "Ключ не добавлен разработчиком. Доступны локальные правила."
            else "Ключ добавлен в приложение. Пользователю вводить его не нужно."
        b.btnTestConnection.setOnClickListener {
            b.btnTestConnection.isEnabled = false
            b.connectionStatus.text = "Проверяем соединение с Яндексом…"
            viewLifecycleOwner.lifecycleScope.launch {
                try {
                    val result = UrlAnalyzer.analyze(ctx, "https://example.org/")
                    binding?.connectionStatus?.text = result.checks.firstOrNull {
                        it.source == "Яндекс Safe Browsing"
                    }?.detail ?: "Проверка не выполнена."
                } catch (e: CancellationException) { throw e }
                catch (_: Exception) { binding?.connectionStatus?.text = "Не удалось выполнить проверку." }
                finally { binding?.btnTestConnection?.isEnabled = true }
            }
        }
        b.btnClearCache.setOnClickListener {
            viewLifecycleOwner.lifecycleScope.launch {
                withContext(Dispatchers.IO) { ReputationCache.clear(ctx) }
                binding?.connectionStatus?.text = "Сохранённые ответы удалены."
            }
        }
        b.btnYandexInfo.setOnClickListener {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://yandex.ru/dev/safebrowsing/")))
        }
    }
    override fun onDestroyView() { binding = null; super.onDestroyView() }
}
