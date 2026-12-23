package com.neelakandan.flutter_neo_shield.rasp

import android.app.Activity
import android.os.Build
import android.os.SystemClock
import android.view.KeyboardShortcutGroup
import android.view.Menu
import android.view.MotionEvent
import android.view.Window
import androidx.annotation.RequiresApi

/**
 * Tapjacking protection. Android has no API to list other apps' overlays, but
 * it marks touches that arrive while another window covers this one.
 */
class OverlayDetector {
    private companion object {
        const val RECENT_MS = 5_000L
    }

    private var activity: Activity? = null
    private var filtering = false

    @Volatile
    private var lastObscuredAt = 0L

    /** Call on the main thread whenever the host activity changes. */
    fun setActivity(value: Activity?) {
        activity?.window?.let { old ->
            // Leave the callback alone if someone else has wrapped ours since.
            (old.callback as? TouchWatcher)?.let { old.callback = it.base }
        }
        activity = value
        value?.window?.let { window ->
            window.callback?.let { window.callback = TouchWatcher(it, ::onTouch) }
            window.decorView.filterTouchesWhenObscured = filtering
        }
    }

    /** Call on the main thread. Returns whether the setting was applied. */
    fun setFiltering(enabled: Boolean): Boolean {
        val window = activity?.window ?: return false
        filtering = enabled
        window.decorView.filterTouchesWhenObscured = enabled
        return true
    }

    /** True if a touch came through a covered window in the last few seconds. */
    fun check(): Boolean =
        lastObscuredAt != 0L && SystemClock.elapsedRealtime() - lastObscuredAt < RECENT_MS

    private fun onTouch(event: MotionEvent) {
        var obscured = MotionEvent.FLAG_WINDOW_IS_OBSCURED
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            obscured = obscured or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
        }
        if (event.flags and obscured != 0) lastObscuredAt = SystemClock.elapsedRealtime()
    }

    private class TouchWatcher(
        val base: Window.Callback,
        private val onTouch: (MotionEvent) -> Unit
    ) : Window.Callback by base {
        override fun dispatchTouchEvent(event: MotionEvent?): Boolean {
            event?.let(onTouch)
            return base.dispatchTouchEvent(event)
        }

        // Kotlin delegation skips Java default methods, so forward these by hand.
        @RequiresApi(Build.VERSION_CODES.N)
        override fun onProvideKeyboardShortcuts(
            data: MutableList<KeyboardShortcutGroup>?, menu: Menu?, deviceId: Int
        ) = base.onProvideKeyboardShortcuts(data, menu, deviceId)

        @RequiresApi(Build.VERSION_CODES.O)
        override fun onPointerCaptureChanged(hasCapture: Boolean) =
            base.onPointerCaptureChanged(hasCapture)
    }
}
