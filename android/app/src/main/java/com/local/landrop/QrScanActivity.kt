package com.local.landrop

import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import android.util.Size
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.animation.AccelerateDecelerateInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.FocusMeteringAction
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import java.util.EnumMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.max
import kotlin.math.min

class QrScanActivity : AppCompatActivity() {
    companion object {
        const val EXTRA_QR_RESULT = "qr_result"
        private const val INVALID_TOAST_INTERVAL_MS = 2200L
        private const val MAX_DECODE_DIM = 1600
    }

    private lateinit var previewView: PreviewView
    private lateinit var overlayView: ScannerOverlayView
    private lateinit var torchBtn: TextView

    private val analysisExecutor = Executors.newSingleThreadExecutor()
    private val handled = AtomicBoolean(false)
    private var camera: Camera? = null
    private var torchOn = false
    private var frameCount = 0
    private var lastInvalidToastAt = 0L
    private var reusableYBuffer = ByteArray(0)

    private val liveReader = MultiFormatReader().apply {
        val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java)
        hints[DecodeHintType.POSSIBLE_FORMATS] = listOf(BarcodeFormat.QR_CODE)
        hints[DecodeHintType.CHARACTER_SET] = "UTF-8"
        hints[DecodeHintType.TRY_HARDER] = true
        setHints(hints)
    }

    private val galleryReader = MultiFormatReader().apply {
        val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java)
        hints[DecodeHintType.POSSIBLE_FORMATS] = listOf(BarcodeFormat.QR_CODE)
        hints[DecodeHintType.CHARACTER_SET] = "UTF-8"
        hints[DecodeHintType.TRY_HARDER] = true
        setHints(hints)
    }

    private val galleryPicker = registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@registerForActivityResult
        analysisExecutor.execute { decodeQrFromUri(uri) }
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        WindowCompat.setDecorFitsSystemWindows(window, false)
        window.statusBarColor = Color.TRANSPARENT
        window.navigationBarColor = Color.TRANSPARENT
        WindowCompat.getInsetsController(window, window.decorView)?.apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }

        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK)
        }

        previewView = PreviewView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
            scaleType = PreviewView.ScaleType.FILL_CENTER
            setOnTouchListener { _, event ->
                if (event.action == MotionEvent.ACTION_UP) {
                    val cam = camera
                    if (cam != null) {
                        val point = meteringPointFactory.createPoint(event.x, event.y)
                        val action = FocusMeteringAction.Builder(point).build()
                        cam.cameraControl.startFocusAndMetering(action)
                    }
                }
                true
            }
        }
        root.addView(previewView)

        overlayView = ScannerOverlayView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }
        root.addView(overlayView)

        // Top overlay bar
        val topBar = FrameLayout(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.TOP,
            )
            setPadding(dp(16), dp(14), dp(16), dp(12))
        }

        val closeBtn = makePillButton("关闭", dp(16), dp(8)).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.START or Gravity.CENTER_VERTICAL,
            )
            setOnClickListener {
                setResult(RESULT_CANCELED)
                finish()
            }
        }
        topBar.addView(closeBtn)

        val titleView = TextView(this).apply {
            text = "扫描电脑端二维码"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            paint.isFakeBoldText = true
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER,
            )
        }
        topBar.addView(titleView)
        root.addView(topBar)

        // Bottom overlay bar
        val bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM,
            )
            setPadding(dp(20), dp(12), dp(20), dp(28))
        }

        val hintView = TextView(this).apply {
            text = "对准 LanDrop 电脑端「跨网直连」二维码即可自动连接"
            setTextColor(0xE6FFFFFF.toInt())
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(6), dp(12), dp(16))
        }
        bottomBar.addView(hintView)

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }

        torchBtn = makePillButton("手电筒", dp(20), dp(11)).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
            visibility = View.INVISIBLE
            setOnClickListener {
                val cam = camera ?: return@setOnClickListener
                if (!cam.cameraInfo.hasFlashUnit()) return@setOnClickListener
                torchOn = !torchOn
                cam.cameraControl.enableTorch(torchOn)
                text = if (torchOn) "关闭手电筒" else "手电筒"
            }
        }

        val galleryBtn = makePillButton("相册选图", dp(20), dp(11)).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(8)
            }
            setOnClickListener {
                try {
                    galleryPicker.launch("image/*")
                } catch (_: Exception) {
                    Toast.makeText(this@QrScanActivity, "无法打开系统相册", Toast.LENGTH_SHORT).show()
                }
            }
        }

        btnRow.addView(torchBtn)
        btnRow.addView(galleryBtn)
        bottomBar.addView(btnRow)
        root.addView(bottomBar)

        setContentView(root)

        ViewCompat.setOnApplyWindowInsetsListener(root) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            topBar.setPadding(dp(16), bars.top + dp(14), dp(16), dp(12))
            bottomBar.setPadding(dp(20), dp(12), dp(20), bars.bottom + dp(28))
            insets
        }

        startCamera()
    }

    override fun onResume() {
        super.onResume()
        overlayView.startAnimationLoop()
    }

    override fun onPause() {
        overlayView.stopAnimationLoop()
        super.onPause()
    }

    override fun onDestroy() {
        overlayView.stopAnimationLoop()
        analysisExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun startCamera() {
        val future = ProcessCameraProvider.getInstance(this)
        future.addListener({
            try {
                val provider = future.get()
                val preview = Preview.Builder().build().also {
                    it.surfaceProvider = previewView.surfaceProvider
                }
                val resSelector = ResolutionSelector.Builder()
                    .setResolutionStrategy(
                        ResolutionStrategy(
                            Size(1920, 1080),
                            ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                        ),
                    )
                    .build()
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .setResolutionSelector(resSelector)
                    .build()
                analysis.setAnalyzer(analysisExecutor) { imageProxy ->
                    analyzeFrame(imageProxy)
                }

                provider.unbindAll()
                val bound = try {
                    provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
                } catch (_: Exception) {
                    provider.bindToLifecycle(this, CameraSelector.DEFAULT_FRONT_CAMERA, preview, analysis)
                }
                camera = bound
                val hasFlash = bound.cameraInfo.hasFlashUnit()
                torchBtn.visibility = if (hasFlash) View.VISIBLE else View.GONE
            } catch (_: Exception) {
                Toast.makeText(this, "无法启动相机，可使用下方「相册选图」识别二维码", Toast.LENGTH_LONG).show()
            }
        }, ContextCompat.getMainExecutor(this))
    }

    private fun analyzeFrame(imageProxy: ImageProxy) {
        try {
            if (handled.get()) return
            val yPlane = imageProxy.planes.firstOrNull() ?: return
            val width = imageProxy.width
            val height = imageProxy.height
            if (width <= 0 || height <= 0) return
            val total = width * height
            if (reusableYBuffer.size != total) {
                reusableYBuffer = ByteArray(total)
            }
            val buffer = yPlane.buffer
            buffer.rewind()
            val rowStride = yPlane.rowStride
            val pixelStride = yPlane.pixelStride
            if (pixelStride == 1 && rowStride == width && buffer.remaining() >= total) {
                buffer.get(reusableYBuffer, 0, total)
            } else {
                val rowData = ByteArray(rowStride)
                for (row in 0 until height) {
                    val rowStart = row * rowStride
                    val available = buffer.limit() - rowStart
                    if (available <= 0) break
                    val toCopy = min(rowStride, available)
                    buffer.position(rowStart)
                    buffer.get(rowData, 0, toCopy)
                    val outOffset = row * width
                    for (col in 0 until width) {
                        val srcIdx = col * pixelStride
                        reusableYBuffer[outOffset + col] = if (srcIdx < toCopy) rowData[srcIdx] else 0
                    }
                }
            }

            val source = PlanarYUVLuminanceSource(
                reusableYBuffer,
                width,
                height,
                0,
                0,
                width,
                height,
                false,
            )
            val frameMod = frameCount++ % 3
            var decoded: String? = null
            val tryDecode: (BinaryBitmap) -> String? = { bmp ->
                try {
                    liveReader.decodeWithState(bmp).text
                } catch (_: NotFoundException) {
                    null
                } finally {
                    liveReader.reset()
                }
            }
            decoded = tryDecode(BinaryBitmap(HybridBinarizer(source)))
            if (decoded == null) {
                decoded = tryDecode(BinaryBitmap(GlobalHistogramBinarizer(source)))
            }
            if (decoded == null && frameMod == 1) {
                val cropW = (width * 0.68f).toInt().coerceAtLeast(1)
                val cropH = (height * 0.68f).toInt().coerceAtLeast(1)
                val cropL = (width - cropW) / 2
                val cropT = (height - cropH) / 2
                val cropped = PlanarYUVLuminanceSource(
                    reusableYBuffer,
                    width,
                    height,
                    cropL,
                    cropT,
                    cropW,
                    cropH,
                    false,
                )
                decoded = tryDecode(BinaryBitmap(HybridBinarizer(cropped)))
            } else if (decoded == null && frameMod == 2) {
                decoded = tryDecode(BinaryBitmap(HybridBinarizer(source.invert())))
            }

            if (!decoded.isNullOrBlank()) {
                onQrDecoded(decoded, fromGallery = false)
            }
        } catch (_: Exception) {
        } finally {
            imageProxy.close()
        }
    }

    private fun decodeQrFromUri(uri: Uri) {
        var bitmap: Bitmap? = null
        try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            contentResolver.openInputStream(uri)?.use { stream ->
                BitmapFactory.decodeStream(stream, null, bounds)
            }
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) {
                showToastOnUi("无法读取所选图片")
                return
            }
            var sampleSize = 1
            val maxDim = max(bounds.outWidth, bounds.outHeight)
            while (maxDim / sampleSize > MAX_DECODE_DIM) {
                sampleSize *= 2
            }
            val opts = BitmapFactory.Options().apply {
                inSampleSize = sampleSize
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
            bitmap = contentResolver.openInputStream(uri)?.use { stream ->
                BitmapFactory.decodeStream(stream, null, opts)
            }
            val bmp = bitmap ?: run {
                showToastOnUi("无法解码所选图片")
                return
            }
            val w = bmp.width
            val h = bmp.height
            val pixels = IntArray(w * h)
            bmp.getPixels(pixels, 0, w, 0, 0, w, h)
            val source = RGBLuminanceSource(w, h, pixels)

            val candidates = listOf(
                { BinaryBitmap(HybridBinarizer(source)) },
                { BinaryBitmap(GlobalHistogramBinarizer(source)) },
                { BinaryBitmap(HybridBinarizer(source.invert())) },
            )
            var decoded: String? = null
            for (makeBitmap in candidates) {
                try {
                    decoded = galleryReader.decodeWithState(makeBitmap()).text
                    if (!decoded.isNullOrBlank()) break
                } catch (_: NotFoundException) {
                } finally {
                    galleryReader.reset()
                }
            }
            if (decoded.isNullOrBlank()) {
                showToastOnUi("未识别到有效的 LanDrop 隧道二维码")
            } else {
                onQrDecoded(decoded, fromGallery = true)
            }
        } catch (_: Exception) {
            showToastOnUi("识别图片二维码失败")
        } finally {
            bitmap?.recycle()
        }
    }

    private fun onQrDecoded(rawText: String, fromGallery: Boolean) {
        val text = rawText.trim()
        val lower = text.lowercase()
        val valid = lower.startsWith("landrop://") || lower.startsWith("https://")
        if (!valid) {
            val now = SystemClock.elapsedRealtime()
            if (fromGallery || now - lastInvalidToastAt >= INVALID_TOAST_INTERVAL_MS) {
                lastInvalidToastAt = now
                showToastOnUi("未识别到有效的 LanDrop 隧道二维码")
            }
            return
        }
        if (!handled.compareAndSet(false, true)) return
        runOnUiThread {
            overlayView.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
            setResult(RESULT_OK, Intent().putExtra(EXTRA_QR_RESULT, text))
            finish()
        }
    }

    private fun showToastOnUi(message: String) {
        runOnUiThread {
            if (!isFinishing && !isDestroyed) {
                Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun makePillButton(label: String, hPad: Int, vPad: Int): TextView =
        TextView(this).apply {
            text = label
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            paint.isFakeBoldText = true
            gravity = Gravity.CENTER
            setPadding(hPad, vPad, hPad, vPad)
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(999).toFloat()
                setColor(0x66162232.toInt())
                setStroke(dp(1), 0x4DFFFFFF.toInt())
            }
        }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics).toInt()

    private class ScannerOverlayView(context: Context) : View(context) {
        private val density = resources.displayMetrics.density
        private val maskPath = Path().apply { fillType = Path.FillType.EVEN_ODD }
        private val frameRect = RectF()
        private val maskPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = 0x88000000.toInt()
            style = Paint.Style.FILL
        }
        private val borderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = 0x44FFFFFF.toInt()
            style = Paint.Style.STROKE
            strokeWidth = 1.2f * density
        }
        private val cornerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#60A5FA")
            style = Paint.Style.STROKE
            strokeWidth = 3.5f * density
            strokeCap = Paint.Cap.ROUND
            strokeJoin = Paint.Join.ROUND
        }
        private val beamPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.FILL
        }
        private var beamFraction = 0f
        private var beamAnimator: ValueAnimator? = null

        fun startAnimationLoop() {
            if (beamAnimator?.isRunning == true) return
            beamAnimator = ValueAnimator.ofFloat(0.06f, 0.94f).apply {
                duration = 2100L
                repeatCount = ValueAnimator.INFINITE
                repeatMode = ValueAnimator.REVERSE
                interpolator = AccelerateDecelerateInterpolator()
                addUpdateListener {
                    beamFraction = it.animatedValue as Float
                    invalidate()
                }
                start()
            }
        }

        fun stopAnimationLoop() {
            beamAnimator?.cancel()
            beamAnimator = null
        }

        override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
            super.onSizeChanged(w, h, oldw, oldh)
            val boxSize = min(w * 0.68f, 270f * density)
            val left = (w - boxSize) / 2f
            val top = (h - boxSize) / 2f - 24f * density
            frameRect.set(left, top, left + boxSize, top + boxSize)

            val cornerRadius = 18f * density
            maskPath.reset()
            maskPath.addRect(0f, 0f, w.toFloat(), h.toFloat(), Path.Direction.CW)
            maskPath.addRoundRect(frameRect, cornerRadius, cornerRadius, Path.Direction.CW)
        }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            if (frameRect.isEmpty) return

            // Dark scrim outside cutout (hardware-accelerated EVEN_ODD path)
            canvas.drawPath(maskPath, maskPaint)

            val cornerRadius = 18f * density
            canvas.drawRoundRect(frameRect, cornerRadius, cornerRadius, borderPaint)

            // 4 corner brackets
            val len = 26f * density
            val l = frameRect.left
            val t = frameRect.top
            val r = frameRect.right
            val b = frameRect.bottom

            val p = Path().apply {
                moveTo(l, t + len); lineTo(l, t + cornerRadius)
                quadTo(l, t, l + cornerRadius, t); lineTo(l + len, t)

                moveTo(r - len, t); lineTo(r - cornerRadius, t)
                quadTo(r, t, r, t + cornerRadius); lineTo(r, t + len)

                moveTo(l, b - len); lineTo(l, b - cornerRadius)
                quadTo(l, b, l + cornerRadius, b); lineTo(l + len, b)

                moveTo(r - len, b); lineTo(r - cornerRadius, b)
                quadTo(r, b, r, b - cornerRadius); lineTo(r, b - len)
            }
            canvas.drawPath(p, cornerPaint)

            // Smooth horizontal scan beam inside cutout
            val beamY = t + frameRect.height() * beamFraction
            val beamHalfH = 1.6f * density
            val inset = 14f * density
            beamPaint.shader = LinearGradient(
                l + inset,
                beamY,
                r - inset,
                beamY,
                intArrayOf(0x0060A5FA, 0xCC60A5FA.toInt(), 0xE6BFDBFE.toInt(), 0xCC60A5FA.toInt(), 0x0060A5FA),
                floatArrayOf(0f, 0.25f, 0.5f, 0.75f, 1f),
                Shader.TileMode.CLAMP,
            )
            canvas.drawRoundRect(
                l + inset,
                beamY - beamHalfH,
                r - inset,
                beamY + beamHalfH,
                beamHalfH,
                beamHalfH,
                beamPaint,
            )
        }
    }
}
