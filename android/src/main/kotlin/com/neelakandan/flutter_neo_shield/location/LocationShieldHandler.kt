package com.neelakandan.flutter_neo_shield.location

import android.content.Context
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Build
import android.os.Bundle
import android.os.Looper
import com.neelakandan.flutter_neo_shield.ShieldCodec
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/**
 * Handles all Location Shield method calls from Flutter.
 * Dispatches to individual detection layers and aggregates results.
 */
class LocationShieldHandler(private val context: Context) : EventChannel.StreamHandler {

    private val mockProviderDetector = MockProviderDetector(context)
    private val spoofingAppDetector = SpoofingAppDetector(context)
    private val locationHookDetector = LocationHookDetector()
    private val gpsSignalAnalyzer = GpsSignalAnalyzer(context)
    private val sensorFusionValidator = SensorFusionValidator(context)
    private val temporalAnomalyDetector = TemporalAnomalyDetector()
    private val locationIntegrityChecker = LocationIntegrityChecker()

    fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            ShieldCodec.decode(ShieldCodec.M_CHECK_FAKE_LOCATION) -> {
                // validateLocation() sends a fix; a plain check sends only settings.
                val latitude = call.argument<Number>("latitude")
                val longitude = call.argument<Number>("longitude")
                if (latitude != null && longitude != null) {
                    addFix(
                        TemporalAnomalyDetector.LocationSnapshot(
                            latitude = latitude.toDouble(),
                            longitude = longitude.toDouble(),
                            altitude = call.argument<Number>("altitude")?.toDouble() ?: 0.0,
                            speed = call.argument<Number>("speed")?.toFloat() ?: 0f,
                            bearing = call.argument<Number>("bearing")?.toFloat() ?: 0f,
                            accuracy = call.argument<Number>("accuracy")?.toFloat() ?: 0f,
                            timestamp = call.argument<Number>("timestamp")?.toLong()
                                ?: System.currentTimeMillis()
                        )
                    )
                }
                result.success(runFullCheck(isMock = false))
            }
            ShieldCodec.decode(ShieldCodec.M_CHECK_MOCK_PROVIDER) -> {
                result.success(mockProviderDetector.check())
            }
            ShieldCodec.decode(ShieldCodec.M_CHECK_SPOOFING_APPS) -> {
                val apps = spoofingAppDetector.checkInstalledSpoofingApps()
                val defaultMock = spoofingAppDetector.checkDefaultMockLocationApp()
                result.success(hashMapOf(
                    "detected" to apps.isNotEmpty(),
                    "detectedApps" to apps,
                    "defaultMockApp" to defaultMock
                ))
            }
            ShieldCodec.decode(ShieldCodec.M_CHECK_LOCATION_HOOKS) -> {
                result.success(locationHookDetector.check())
            }
            ShieldCodec.decode(ShieldCodec.M_CHECK_GPS_ANOMALY) -> {
                result.success(gpsSignalAnalyzer.getLastAnomalyScore())
            }
            ShieldCodec.decode(ShieldCodec.M_CHECK_SENSOR_FUSION) -> {
                result.success(sensorFusionValidator.getLastCorrelationScore())
            }
            ShieldCodec.decode(ShieldCodec.M_CHECK_TEMPORAL_ANOMALY) -> {
                result.success(temporalAnomalyDetector.getLastScore())
            }
            else -> result.notImplemented()
        }
    }

    private var locationListener: LocationListener? = null

    override fun onListen(arguments: Any?, events: EventChannel.EventSink) {
        stopUpdates()
        val manager = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
        val providers = listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)
            .filter { manager?.allProviders?.contains(it) == true }
        if (manager == null || providers.isEmpty()) {
            events.error("UNAVAILABLE", "No location provider on this device", null)
            return
        }

        val listener = object : LocationListener {
            override fun onLocationChanged(location: Location) {
                addFix(
                    TemporalAnomalyDetector.LocationSnapshot(
                        latitude = location.latitude,
                        longitude = location.longitude,
                        altitude = location.altitude,
                        speed = location.speed,
                        bearing = location.bearing,
                        accuracy = location.accuracy,
                        timestamp = location.time
                    )
                )
                events.success(runFullCheck(isMock = isMock(location)))
            }

            // Abstract before Android 11, so these must exist on older devices.
            override fun onProviderEnabled(provider: String) {}
            override fun onProviderDisabled(provider: String) {}
            @Deprecated("Never called on Android 10+")
            override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) {}
        }
        locationListener = listener

        // The network provider still works when only coarse location is granted.
        val started = providers.count { provider ->
            try {
                manager.requestLocationUpdates(
                    provider, 1000L, 0f, listener, Looper.getMainLooper()
                )
                true
            } catch (_: SecurityException) { false }
        }
        if (started == 0) {
            locationListener = null
            events.error("PERMISSION_DENIED", "Location permission is not granted", null)
        }
    }

    override fun onCancel(arguments: Any?) = stopUpdates()

    fun dispose() {
        stopUpdates()
        gpsSignalAnalyzer.dispose()
        sensorFusionValidator.dispose()
    }

    private fun stopUpdates() {
        locationListener?.let {
            (context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager)
                ?.removeUpdates(it)
        }
        locationListener = null
    }

    @Suppress("DEPRECATION")
    private fun isMock(location: Location): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) location.isMock
        else location.isFromMockProvider

    /** Feeds a location fix to the layers that compare fixes over time. */
    private fun addFix(fix: TemporalAnomalyDetector.LocationSnapshot) {
        sensorFusionValidator.updateWithGpsSpeed(fix.speed)
        temporalAnomalyDetector.addLocation(fix)
    }

    /** [isMock] is true if the system marked the current fix as mocked. */
    private fun runFullCheck(isMock: Boolean): Map<String, Any> {
        return try {
            val scores = HashMap<String, Double>()
            val detectedMethods = mutableListOf<String>()

            // Layer 1: Mock Provider Detection
            val mockDetected = isMock || mockProviderDetector.check()
            val mockScore = if (mockDetected) 1.0 else 0.0
            scores["mockProvider"] = mockScore
            if (mockDetected) detectedMethods.add("mockProvider")

            // Layer 2: Spoofing App Detection
            val spoofApps = spoofingAppDetector.checkInstalledSpoofingApps()
            val spoofRunning = spoofingAppDetector.checkRunningSpoofers()
            val spoofScore = when {
                spoofApps.isNotEmpty() && spoofRunning -> 1.0
                spoofApps.isNotEmpty() -> 0.8
                spoofRunning -> 0.7
                else -> 0.0
            }
            scores["spoofingApp"] = spoofScore
            if (spoofScore > 0.3) detectedMethods.add("spoofingApp")

            // Layer 3: Location Hook Detection
            val hooksDetected = locationHookDetector.check()
            val hookScore = if (hooksDetected) 0.95 else 0.0
            scores["locationHook"] = hookScore
            if (hooksDetected) detectedMethods.add("locationHook")

            // Layer 4: GPS Signal Anomaly
            val gpsScore = gpsSignalAnalyzer.getLastAnomalyScore()
            scores["gpsSignal"] = gpsScore
            if (gpsScore > 0.3) detectedMethods.add("gpsSignal")

            // Layer 5: Sensor Fusion
            val sensorScore = sensorFusionValidator.getLastCorrelationScore()
            scores["sensorFusion"] = sensorScore
            if (sensorScore > 0.3) detectedMethods.add("sensorFusion")

            // Layer 6: Temporal Anomaly
            val temporalScore = temporalAnomalyDetector.getLastScore()
            scores["temporalAnomaly"] = temporalScore
            if (temporalScore > 0.3) detectedMethods.add("temporalAnomaly")

            // Layer 7: Cross-reference integrity
            val confidence = locationIntegrityChecker.computeConfidence(scores)
            scores["integrity"] = confidence

            val isSpoofed = confidence >= 0.5

            hashMapOf(
                "isSpoofed" to isSpoofed,
                "confidence" to confidence,
                "detectedMethods" to detectedMethods,
                "layerScores" to scores,
                "summary" to if (isSpoofed) "Fake location detected (confidence: ${"%.2f".format(confidence)})" else "Location appears authentic"
            )
        } catch (e: Exception) {
            // Fail-closed
            hashMapOf(
                "isSpoofed" to true,
                "confidence" to 1.0,
                "detectedMethods" to listOf("error"),
                "layerScores" to emptyMap<String, Double>(),
                "summary" to "Detection error — assuming spoofed (fail-closed): ${e.message}"
            )
        }
    }
}
