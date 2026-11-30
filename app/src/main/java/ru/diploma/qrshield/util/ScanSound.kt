package ru.diploma.qrshield.util

import android.content.Context
import android.media.AudioAttributes
import android.media.SoundPool
import ru.diploma.qrshield.R

/** Preload the supplied short clip; play exactly once when QR content was decoded. */
class ScanSound(context: Context) {
    private val pool = SoundPool.Builder()
        .setMaxStreams(1)
        .setAudioAttributes(AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_ASSISTANCE_SONIFICATION)
            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
            .build())
        .build()
    private var loaded = false
    private var pending = false
    private var released = false
    private var sampleId = 0

    init {
        pool.setOnLoadCompleteListener { _, id, status ->
            if (!released && id == sampleId) {
                loaded = status == 0
                if (loaded && pending) { pending = false; play() }
            }
        }
        sampleId = pool.load(context.applicationContext, R.raw.scan_success, 1)
    }

    fun play() {
        if (released) return
        if (!loaded) { pending = true; return }
        pool.play(sampleId, 1f, 1f, 1, 0, 1f)
    }

    fun release() {
        if (released) return
        released = true
        pending = false
        pool.setOnLoadCompleteListener(null)
        pool.release()
    }
}
