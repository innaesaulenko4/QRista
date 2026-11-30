package ru.diploma.qrshield

import android.app.Application
import ru.diploma.qrshield.data.Settings

class App : Application() {
    override fun onCreate() {
        super.onCreate()
        Settings.applyTheme(this)
    }
}
