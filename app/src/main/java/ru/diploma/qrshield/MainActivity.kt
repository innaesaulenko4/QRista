package ru.diploma.qrshield

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.Fragment
import ru.diploma.qrshield.databinding.ActivityMainBinding
import ru.diploma.qrshield.ui.HistoryFragment
import ru.diploma.qrshield.ui.ScannerFragment
import ru.diploma.qrshield.ui.SettingsFragment

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        if (savedInstanceState == null) select(ScannerFragment(), getString(R.string.app_name))

        binding.bottomNav.setOnItemSelectedListener { item ->
            when (item.itemId) {
                R.id.nav_scanner -> select(ScannerFragment(), getString(R.string.app_name))
                R.id.nav_history -> select(HistoryFragment(), "История")
                R.id.nav_settings -> select(SettingsFragment(), "Настройки")
                else -> false
            }
        }
    }

    private fun select(fragment: Fragment, title: String): Boolean {
        supportFragmentManager.beginTransaction()
            .replace(binding.container.id, fragment)
            .commit()
        binding.toolbar.title = title
        return true
    }
}
