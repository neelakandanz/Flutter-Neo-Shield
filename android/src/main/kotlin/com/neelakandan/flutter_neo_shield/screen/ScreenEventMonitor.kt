package com.neelakandan.flutter_neo_shield.screen

import android.app.Activity
import android.content.Context
import android.hardware.display.DisplayManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.annotation.RequiresApi
import io.flutter.plugin.common.EventChannel
import java.util.function.Consumer

/**
 * Sends screenshot and recording events to Flutter.
 *
 * - Screenshots: Android 14+ (API 34). Not reported while FLAG_SECURE is set,
 *   because the screenshot is blocked.
 * - Recording: Android 15+ (API 35) uses the system callback. Older versions
 *   watch for virtual displays, which also covers casting.
 */
class ScreenEventMonitor(private val detector: ScreenRecordingDetector) {
    private var sink: EventChannel.EventSink? = null
    private var activity: Activity? = null
    private var stop: (() -> Unit)? = null
    private var lastRecording = false

    fun setSink(value: EventChannel.EventSink?) {
        sink = value
        restart()
    }

    fun setActivity(value: Activity?) {
        activity = value
        restart()
    }

    private fun restart() {
        stop?.invoke()
        stop = null
        val host = activity ?: return
        if (sink == null) return

        val cleanups = mutableListOf<() -> Unit>()
        if (Build.VERSION.SDK_INT >= 34) {
            attempt { cleanups += watchScreenshots(host) }
        }
        if (Build.VERSION.SDK_INT >= 35) {
            attempt { cleanups += watchRecording(host) }
        } else {
            attempt { cleanups += watchDisplays(host) }
        }
        stop = { cleanups.forEach { attempt(it) } }
    }

    private fun reportRecording(isRecording: Boolean) {
        if (isRecording == lastRecording) return
        lastRecording = isRecording
        sink?.success(mapOf("type" to "recording", "isRecording" to isRecording))
    }

    @RequiresApi(34)
    private fun watchScreenshots(host: Activity): () -> Unit {
        val callback = Activity.ScreenCaptureCallback {
            sink?.success(mapOf("type" to "screenshot"))
        }
        host.registerScreenCaptureCallback(host.mainExecutor, callback)
        return { host.unregisterScreenCaptureCallback(callback) }
    }

    @RequiresApi(35)
    private fun watchRecording(host: Activity): () -> Unit {
        val callback = Consumer<Int> { state ->
            reportRecording(state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE)
        }
        val manager = host.windowManager
        callback.accept(manager.addScreenRecordingCallback(host.mainExecutor, callback))
        return { manager.removeScreenRecordingCallback(callback) }
    }

    private fun watchDisplays(host: Activity): () -> Unit {
        val manager = host.getSystemService(Context.DISPLAY_SERVICE) as DisplayManager
        val update = { reportRecording(detector.isRecordingOrMirroring(host)) }
        val listener = object : DisplayManager.DisplayListener {
            override fun onDisplayAdded(displayId: Int) = update()
            override fun onDisplayRemoved(displayId: Int) = update()
            override fun onDisplayChanged(displayId: Int) {}
        }
        manager.registerDisplayListener(listener, Handler(Looper.getMainLooper()))
        update()
        return { manager.unregisterDisplayListener(listener) }
    }

    /** These APIs throw if the host app removed the matching permission. */
    private fun attempt(block: () -> Unit) {
        try { block() } catch (_: Exception) {}
    }
}
