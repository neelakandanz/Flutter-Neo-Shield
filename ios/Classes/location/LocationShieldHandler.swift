import Foundation
import Flutter
import CoreLocation

/// Handles all Location Shield method calls from Flutter.
class LocationShieldHandler: NSObject {

    private let mockProviderDetector = MockProviderDetector()
    private let spoofingAppDetector = SpoofingAppDetector()
    private let locationHookDetector = LocationHookDetector()
    private let gpsSignalAnalyzer = GpsSignalAnalyzer()
    private let sensorFusionValidator = SensorFusionValidator()
    private let temporalAnomalyDetector = TemporalAnomalyDetector()
    private let locationIntegrityChecker = LocationIntegrityChecker()

    private var locationManager: CLLocationManager?
    private var eventSink: FlutterEventSink?

    func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let method = call.method

        if method == ShieldCodec.mCheckFakeLocation {
            if let fix = location(from: call.arguments) { addFix(fix) }
            result(runFullCheck(isSimulated: false))
        } else if method == ShieldCodec.mCheckMockProvider {
            result(mockProviderDetector.check())
        } else if method == ShieldCodec.mCheckSpoofingApps {
            let tweaks = spoofingAppDetector.checkLocationTweakDylibs()
            let paths = spoofingAppDetector.checkSpoofingToolPaths()
            let detected = tweaks > 0.0 || paths > 0.0
            result([
                "detected": detected,
                "detectedApps": spoofingAppDetector.detectedTweakNames,
                "defaultMockApp": nil as String?
            ] as [String: Any?])
        } else if method == ShieldCodec.mCheckLocationHooks {
            result(locationHookDetector.check())
        } else if method == ShieldCodec.mCheckGpsAnomaly {
            result(gpsSignalAnalyzer.getLastAnomalyScore())
        } else if method == ShieldCodec.mCheckSensorFusion {
            result(sensorFusionValidator.getLastCorrelationScore())
        } else if method == ShieldCodec.mCheckTemporalAnomaly {
            result(temporalAnomalyDetector.getLastScore())
        } else {
            result(FlutterMethodNotImplemented)
        }
    }

    /// Feeds a location fix to the layers that analyze fixes.
    private func addFix(_ location: CLLocation) {
        _ = gpsSignalAnalyzer.analyzeLocation(location)
        _ = sensorFusionValidator.correlateWithGPS(gpsSpeed: location.speed)
        _ = temporalAnomalyDetector.addCLLocation(location)
    }

    /// [isSimulated] is true if the system marked the current fix as simulated.
    private func runFullCheck(isSimulated: Bool) -> [String: Any] {
        var scores: [String: Double] = [:]
        var detectedMethods: [String] = []

        // Layer 1: Mock Provider
        let mockDetected = isSimulated || mockProviderDetector.check()
        let mockScore: Double = mockDetected ? 1.0 : 0.0
        scores["mockProvider"] = mockScore
        if mockDetected { detectedMethods.append("mockProvider") }

        // Layer 2: Spoofing Apps/Tweaks
        let tweakScore = spoofingAppDetector.checkLocationTweakDylibs()
        let pathScore = spoofingAppDetector.checkSpoofingToolPaths()
        let spoofScore = max(tweakScore, pathScore)
        scores["spoofingApp"] = spoofScore
        if spoofScore > 0.3 { detectedMethods.append("spoofingApp") }

        // Layer 3: Location Hooks
        let hooksDetected = locationHookDetector.check()
        let hookScore: Double = hooksDetected ? 0.95 : 0.0
        scores["locationHook"] = hookScore
        if hooksDetected { detectedMethods.append("locationHook") }

        // Layer 4: GPS Signal Anomaly
        let gpsScore = gpsSignalAnalyzer.getLastAnomalyScore()
        scores["gpsSignal"] = gpsScore
        if gpsScore > 0.3 { detectedMethods.append("gpsSignal") }

        // Layer 5: Sensor Fusion
        let sensorScore = sensorFusionValidator.getLastCorrelationScore()
        scores["sensorFusion"] = sensorScore
        if sensorScore > 0.3 { detectedMethods.append("sensorFusion") }

        // Layer 6: Temporal Anomaly
        let temporalScore = temporalAnomalyDetector.getLastScore()
        scores["temporalAnomaly"] = temporalScore
        if temporalScore > 0.3 { detectedMethods.append("temporalAnomaly") }

        // Layer 7: Integrity aggregation
        let confidence = locationIntegrityChecker.computeConfidence(scores: scores)
        scores["integrity"] = confidence

        let isSpoofed = confidence >= 0.5

        return [
            "isSpoofed": isSpoofed,
            "confidence": confidence,
            "detectedMethods": detectedMethods,
            "layerScores": scores,
            "summary": isSpoofed
                ? "Fake location detected (confidence: \(String(format: "%.2f", confidence)))"
                : "Location appears authentic"
        ]
    }

    /// Builds a fix from validateLocation() arguments. Returns nil for a plain
    /// check, which sends no coordinates.
    private func location(from arguments: Any?) -> CLLocation? {
        guard let args = arguments as? [String: Any],
              let latitude = args["latitude"] as? Double,
              let longitude = args["longitude"] as? Double else { return nil }
        let millis = (args["timestamp"] as? NSNumber)?.doubleValue
        return CLLocation(
            coordinate: CLLocationCoordinate2D(latitude: latitude, longitude: longitude),
            altitude: args["altitude"] as? Double ?? 0,
            horizontalAccuracy: args["accuracy"] as? Double ?? 0,
            verticalAccuracy: 0, // not sent by Dart; 0 keeps the altitude valid
            course: args["bearing"] as? Double ?? 0,
            speed: args["speed"] as? Double ?? 0,
            timestamp: millis.map { Date(timeIntervalSince1970: $0 / 1000) } ?? Date()
        )
    }
}

// MARK: - Continuous monitoring
extension LocationShieldHandler: FlutterStreamHandler, CLLocationManagerDelegate {
    func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        stopUpdates()
        eventSink = events
        let manager = CLLocationManager()
        manager.delegate = self
        manager.desiredAccuracy = kCLLocationAccuracyBest
        locationManager = manager
        manager.startUpdatingLocation()
        return nil
    }

    func onCancel(withArguments arguments: Any?) -> FlutterError? {
        stopUpdates()
        return nil
    }

    private func stopUpdates() {
        locationManager?.stopUpdatingLocation()
        locationManager?.delegate = nil
        locationManager = nil
        eventSink = nil
    }

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let latest = locations.last else { return }
        locations.forEach(addFix)
        eventSink?(runFullCheck(isSimulated: isSimulated(latest)))
    }

    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        // Other errors are temporary; Core Location keeps trying.
        guard (error as? CLError)?.code == .denied else { return }
        eventSink?(FlutterError(
            code: "PERMISSION_DENIED",
            message: "Location permission is not granted",
            details: nil
        ))
    }

    private func isSimulated(_ location: CLLocation) -> Bool {
        if #available(iOS 15.0, macOS 12.0, *) {
            return location.sourceInformation?.isSimulatedBySoftware ?? false
        }
        return false
    }
}
