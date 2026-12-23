package com.neelakandan.flutter_neo_shield.rasp

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.camera2.CameraManager
import android.media.AudioManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.util.concurrent.ConcurrentHashMap

class PermissionDetector(private val context: Context) {
    private val busyCameras = ConcurrentHashMap<String, Boolean>()
    private val cameraManager =
        context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
    private val cameraCallback = object : CameraManager.AvailabilityCallback() {
        override fun onCameraAvailable(cameraId: String) { busyCameras.remove(cameraId) }
        override fun onCameraUnavailable(cameraId: String) { busyCameras[cameraId] = true }
    }

    init {
        // Reports the current state of every camera right after registering.
        // Needs no permission.
        try {
            cameraManager?.registerAvailabilityCallback(
                cameraCallback, Handler(Looper.getMainLooper())
            )
        } catch (_: Exception) {}
    }

    fun isCameraInUse(): Boolean = busyCameras.isNotEmpty()

    fun isMicrophoneInUse(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return false
        val audio = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
        return audio?.activeRecordingConfigurations?.isNotEmpty() ?: false
    }

    /** Whether this app may use location in the background. */
    fun canAccessLocationInBackground(): Boolean {
        // Before Android 10, foreground permission also covered the background.
        val permissions = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            listOf(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
        } else {
            listOf(
                Manifest.permission.ACCESS_FINE_LOCATION,
                Manifest.permission.ACCESS_COARSE_LOCATION
            )
        }
        return permissions.any {
            context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
        }
    }

    fun dispose() {
        try { cameraManager?.unregisterAvailabilityCallback(cameraCallback) } catch (_: Exception) {}
    }
}
