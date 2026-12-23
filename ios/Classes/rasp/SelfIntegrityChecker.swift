import Foundation
import ObjectiveC

/// Self-integrity checker for iOS that detects if our plugin
/// has been tampered with via method swizzling, DYLD injection,
/// or suspicious framework loading.
public class SelfIntegrityChecker {

    /// Returns true if tampering is detected.
    public static func isHooked() -> Bool {
        return checkPluginSwizzling() ||
               checkDYLDInjection() ||
               checkSuspiciousClasses()
    }

    /// Check 1: Verify that the FlutterNeoShieldPlugin class (which IS
    /// an NSObject subclass via FlutterPlugin) hasn't been swizzled.
    private static func checkPluginSwizzling() -> Bool {
        // Use the type itself: the runtime name of a Swift class includes its
        // module, so NSClassFromString("FlutterNeoShieldPlugin") finds nothing.
        let sel = NSSelectorFromString("handleMethodCall:result:")
        guard let method = class_getInstanceMethod(FlutterNeoShieldPlugin.self, sel) else {
            return false // method not found is OK (may use different selector)
        }

        // The implementation must live in the same binary as this code.
        let imp = UnsafeRawPointer(method_getImplementation(method))
        var info = Dl_info()
        guard dladdr(imp, &info) != 0, let imageBase = info.dli_fbase else {
            return true // fail-closed: code outside any loaded image
        }
        return UnsafeRawPointer(imageBase) != UnsafeRawPointer(#dsohandle)
    }

    /// Check 2: Verify no DYLD injection environment variables are set.
    private static func checkDYLDInjection() -> Bool {
        let env = ProcessInfo.processInfo.environment
        let dangerousVars = [
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "DYLD_FRAMEWORK_PATH"
        ]

        for varName in dangerousVars {
            if env[varName] != nil {
                return true
            }
        }

        return false
    }

    /// Check 3: Look for suspicious Objective-C classes that indicate
    /// hook frameworks are loaded.
    private static func checkSuspiciousClasses() -> Bool {
        let suspiciousClassNames = [
            "SubstrateHook",
            "CydiaSubstrate",
            "MSHookFunction",
            "FridaAgent",
            "FridaGadget",
            "SubstituteHook",
        ]

        for name in suspiciousClassNames {
            if objc_getClass(name) != nil {
                return true
            }
        }

        return false
    }
}
