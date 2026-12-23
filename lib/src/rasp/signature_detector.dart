import '../platform/rasp_channel.dart';
import '../platform/shield_codec.dart';
import 'security_result.dart';

/// Detects APK/IPA repackaging by verifying the signing certificate
/// and binary integrity at the native level.
///
/// On Android: Verifies APK signing certificate hash, checks for debug
/// certificates, and optionally validates classes.dex hashes.
///
/// On iOS: Verifies code signature integrity, checks for DYLD injection
/// environment variables, and validates entitlements.
///
/// This is the **#1 defense against APK repackaging** — the most common
/// desktop-based reverse engineering attack.
class SignatureDetector {
  static final String _m = ShieldCodec.d(ShieldCodec.mCheckSignature);
  static final String _mHash = ShieldCodec.d(ShieldCodec.mGetSignatureHash);

  /// Executes the signature verification check on the native platform.
  ///
  /// Optionally provide [expectedSignatureHash] (SHA-256 of your signing
  /// certificate) for strict verification. Without it, heuristic checks
  /// are used (debug cert detection, multiple signers).
  ///
  /// Use [RaspShield.getSignatureHash()] to obtain your app's current
  /// signing certificate hash during development.
  ///
  /// [expectedDexHashes] are the SHA-256 hashes of `classes.dex`,
  /// `classes2.dex`, and so on. Both parameters are enforced on **Android
  /// only**; other platforms ignore them and run their own checks.
  static Future<SecurityResult> check({
    String? expectedSignatureHash,
    List<String>? expectedDexHashes,
  }) async {
    final isDetected = await RaspChannel.invokeDetection(_m, {
      if (expectedSignatureHash != null)
        'expectedSignatureHash': expectedSignatureHash,
      if (expectedDexHashes != null) 'expectedDexHashes': expectedDexHashes,
    });
    return SecurityResult(
      isDetected: isDetected,
      message: isDetected ? 'Signature anomaly detected' : null,
    );
  }

  /// Returns the current app's signing certificate SHA-256 hash.
  ///
  /// Call this during development to obtain the hash, then embed it
  /// in your app for runtime verification.
  ///
  /// Returns null on platforms that don't support this.
  static Future<String?> getSignatureHash() async {
    try {
      final hash = await RaspChannel.invokeStringMethod(_mHash);
      return hash;
    } catch (e) {
      return null;
    }
  }
}
