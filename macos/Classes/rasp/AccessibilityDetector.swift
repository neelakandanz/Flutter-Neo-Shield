import Cocoa
class AccessibilityDetector {
    // macOS does not reveal which other apps have accessibility access.
    // AXIsProcessTrusted() describes this app, so it is not a threat signal.
    static func check() -> Bool { return false }
    static func getEnabledServices() -> String { return AXIsProcessTrusted() ? "AccessibilityTrusted" : "" }
    static func isScreenReaderActive() -> Bool { return NSWorkspace.shared.isVoiceOverEnabled }
}
