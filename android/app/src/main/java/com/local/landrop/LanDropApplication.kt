package com.local.landrop

import android.app.Application
import androidx.appcompat.app.AppCompatDelegate

class LanDropApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        val mode = getSharedPreferences(LanDropEngine.PREFS, MODE_PRIVATE)
            .getString("theme_mode", "auto") ?: "auto"
        AppCompatDelegate.setDefaultNightMode(
            when (mode) {
                "light" -> AppCompatDelegate.MODE_NIGHT_NO
                "dark" -> AppCompatDelegate.MODE_NIGHT_YES
                else -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
            }
        )
        // The transfer service is process-wide and must be ready before any Activity.
        LanDropEngine.get(this)
    }
}
