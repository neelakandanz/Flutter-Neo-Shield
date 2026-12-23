import LocalAuthentication
class BiometricHandler {
    static func checkAvailability() -> [String: Any] {
        let ctx = LAContext(); var error: NSError?
        let can = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        var types: [String] = []
        if #available(iOS 17.0, *), ctx.biometryType == .opticID {
            types.append("opticID")
        } else if ctx.biometryType == .faceID {
            types.append("faceID")
        } else if ctx.biometryType == .touchID {
            types.append("touchID")
        }
        return ["available": can, "types": types, "canAuth": can]
    }
    static func authenticate(reason: String, allowDeviceCredential: Bool, completion: @escaping ([String: Any]) -> Void) {
        let ctx = LAContext()
        let policy: LAPolicy = allowDeviceCredential ? .deviceOwnerAuthentication : .deviceOwnerAuthenticationWithBiometrics
        ctx.evaluatePolicy(policy, localizedReason: reason) { success, error in
            DispatchQueue.main.async {
                completion(success ? ["success": true] : ["success": false, "error": error?.localizedDescription ?? "Failed"])
            }
        }
    }
}
