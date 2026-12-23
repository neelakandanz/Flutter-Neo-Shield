import CoreLocation
class PermissionDetector {
    // iOS has no API that tells an app whether the camera or mic is in use.
    static func isCameraInUse() -> Bool { return false }
    static func isMicrophoneInUse() -> Bool { return false }
    static func isLocationAccessedInBackground() -> Bool { return CLLocationManager.authorizationStatus() == .authorizedAlways }
}
