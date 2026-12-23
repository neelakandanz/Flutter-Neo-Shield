import Foundation
class ObfuscationDetector {
    /// True if this class was renamed by an obfuscator.
    static func check() -> Bool { return !NSStringFromClass(ObfuscationDetector.self).contains("ObfuscationDetector") }
}
