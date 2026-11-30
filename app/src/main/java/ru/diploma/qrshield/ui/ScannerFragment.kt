package ru.diploma.qrshield.ui

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext
import ru.diploma.qrshield.ResultActivity
import ru.diploma.qrshield.core.UrlAnalyzer
import ru.diploma.qrshield.databinding.FragmentScannerBinding
import ru.diploma.qrshield.util.QrDecoder
import ru.diploma.qrshield.util.ScanSound
import androidx.core.view.ViewCompat
import androidx.core.view.AccessibilityDelegateCompat
import androidx.core.view.accessibility.AccessibilityNodeInfoCompat

class ScannerFragment : Fragment() {

    private var _b: FragmentScannerBinding? = null
    private val b get() = _b!!
    private var work: Job? = null
    private var scanSound: ScanSound? = null

    // Сканирование камерой
    private val scanLauncher = registerForActivityResult(ScanContract()) { result ->
        result.contents?.let { handleDecoded(it) }
    }
    private val cameraPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) launchCamera() else toast("Без доступа к камере сканирование недоступно")
    }

    // Загрузка изображения из галереи
    private val pickImage = registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        uri?.let { decodeFromImage(it) }
    }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, s: Bundle?): View {
        _b = FragmentScannerBinding.inflate(inflater, container, false)
        return b.root
    }

    override fun onViewCreated(view: View, s: Bundle?) {
        scanSound = ScanSound(requireContext())
        b.scanCameraCard.setOnClickListener { ensureCameraAndScan() }
        ViewCompat.setAccessibilityDelegate(b.scanCameraCard, object : AccessibilityDelegateCompat() {
            override fun onInitializeAccessibilityNodeInfo(host: View, info: AccessibilityNodeInfoCompat) {
                super.onInitializeAccessibilityNodeInfo(host, info)
                info.className = "android.widget.Button"
            }
        })
        b.btnGallery.setOnClickListener { pickImage.launch("image/*") }
        b.btnPaste.setOnClickListener {
            val text = b.inputUrl.text?.toString()?.trim().orEmpty()
            if (text.isEmpty()) toast("Вставьте ссылку в поле выше")
            else handleDecoded(text, playSound = false)
        }
    }

    private fun ensureCameraAndScan() {
        val ok = ContextCompat.checkSelfPermission(requireContext(), Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        if (ok) launchCamera() else cameraPermission.launch(Manifest.permission.CAMERA)
    }

    private fun launchCamera() {
        val options = ScanOptions().apply {
            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            setPrompt("Наведите камеру на QR-код")
            setBeepEnabled(false)
            setOrientationLocked(false)
            setCaptureActivity(ScanActivity::class.java)
        }
        scanLauncher.launch(options)
    }

    private fun decodeFromImage(uri: Uri) {
        if (work?.isActive == true) return
        val ctx = requireContext().applicationContext
        setBusy(true)
        work = viewLifecycleOwner.lifecycleScope.launch {
            try {
                val bitmap = withContext(Dispatchers.IO) { loadBitmap(ctx, uri) }
                if (bitmap == null) { toast("Не удалось открыть изображение"); return@launch }
                val text = withContext(Dispatchers.Default) {
                    try { QrDecoder.decode(bitmap) } finally { bitmap.recycle() }
                }
                if (text == null) toast("QR-код не найден. Попробуйте более чёткое изображение.")
                else {
                    scanSound?.play()
                    showResult(text)
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { if (isAdded) toast("Не удалось обработать изображение.") }
            finally { setBusy(false) }
        }
    }

    /** Загружает изображение, уменьшая слишком большие фото (для скорости и надёжности). */
    private fun loadBitmap(ctx: android.content.Context, uri: Uri): Bitmap? {
      return try {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        ctx.contentResolver.openInputStream(uri)?.use {
            BitmapFactory.decodeStream(it, null, bounds)
        }
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        var sample = 1
        val maxDim = 2000
        while (bounds.outWidth / sample > maxDim || bounds.outHeight / sample > maxDim) sample *= 2
        val opts = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        ctx.contentResolver.openInputStream(uri)?.use {
            BitmapFactory.decodeStream(it, null, opts)
        }
    } catch (e: Exception) {
        null
      }
    }

    private fun handleDecoded(content: String, playSound: Boolean = true) {
        if (work?.isActive == true || _b == null) return
        if (playSound) scanSound?.play()
        setBusy(true)
        work = viewLifecycleOwner.lifecycleScope.launch {
            try { showResult(content) }
            catch (e: CancellationException) { throw e }
            catch (_: Exception) { if (isAdded) toast("Проверку завершить не удалось. Повторите попытку.") }
            finally { setBusy(false) }
        }
    }

    private suspend fun showResult(content: String) {
        val result = UrlAnalyzer.analyze(requireContext().applicationContext, content)
        if (_b != null && isAdded) startActivity(ResultActivity.intent(requireContext(), result))
    }

    private fun setBusy(value: Boolean) { _b?.let {
        it.progress.visibility = if (value) View.VISIBLE else View.GONE
        it.scanCameraCard.isEnabled = !value
        it.scanCameraCard.alpha = if (value) 0.55f else 1f
        it.btnGallery.isEnabled = !value
        it.btnPaste.isEnabled = !value
    } }

    private fun toast(m: String) = Toast.makeText(requireContext(), m, Toast.LENGTH_SHORT).show()

    override fun onDestroyView() {
        work?.cancel()
        scanSound?.release()
        scanSound = null
        super.onDestroyView()
        _b = null
    }
}
