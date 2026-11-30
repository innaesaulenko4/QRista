package ru.diploma.qrshield.util

import android.graphics.Bitmap
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer

/**
 * Устойчивое распознавание QR-кода на фотографии. Реальные коды бывают
 * цветными (например, красными на белом), сняты под бликом и на изогнутой
 * поверхности, поэтому пробуем несколько стратегий:
 *   - два алгоритма бинаризации (Hybrid и GlobalHistogram);
 *   - обычное и инвертированное изображение (для «вывернутых» по цвету кодов);
 *   - режим TRY_HARDER.
 */
object QrDecoder {

    private val hints = mapOf(
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.CHARACTER_SET to "UTF-8"
    )

    fun decode(bitmap: Bitmap): String? {
        val w = bitmap.width
        val h = bitmap.height
        val pixels = IntArray(w * h)
        bitmap.getPixels(pixels, 0, w, 0, 0, w, h)
        val source = RGBLuminanceSource(w, h, pixels)
        return tryAll(source)
    }

    private fun tryAll(source: LuminanceSource): String? {
        val sources = listOf(source, source.invert())
        for (src in sources) {
            for (binary in binarizers(src)) {
                val text = attempt(binary)
                if (text != null) return text
            }
        }
        return null
    }

    private fun binarizers(src: LuminanceSource): List<BinaryBitmap> = listOf(
        BinaryBitmap(HybridBinarizer(src)),
        BinaryBitmap(GlobalHistogramBinarizer(src))
    )

    private fun attempt(binary: BinaryBitmap): String? = try {
        MultiFormatReader().decode(binary, hints).text
    } catch (e: Exception) {
        null
    }
}
