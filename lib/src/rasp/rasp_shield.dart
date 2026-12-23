import 'dart:developer' as developer;

import 'debugger_detector.dart';
import 'developer_mode_detector.dart';
import 'emulator_detector.dart';
import 'frida_detector.dart';
import 'hook_detector.dart';
import 'integrity_detector.dart';
import 'native_debug_detector.dart';
import 'network_threat_detector.dart';
import 'root_detector.dart';
import 'security_mode.dart';
import 'security_result.dart';
import 'signature_detector.dart';

/// Runtime App Self Protection (RASP) main interface.
///
/// Provides individual and full-scan security checks with configurable
/// response modes via [SecurityMode].
class RaspShield {
  RaspShield._();

  /// Checks for active debuggers.
  static Future<SecurityResult> checkDebugger() => DebuggerDetector.check();

  /// Checks for device rooted / jailbreak status.
  static Future<SecurityResult> checkRoot() => RootDetector.check();

  /// Checks if running inside an emulator.
  static Future<SecurityResult> checkEmulator() => EmulatorDetector.check();

  /// Checks for Frida injection.
  static Future<SecurityResult> checkFrida() => FridaDetector.check();

  /// Checks for hooking frameworks (Xposed, Substrate, Magisk modules).
  static Future<SecurityResult> checkHooks() => HookDetector.check();

  /// Checks application binary integrity against tampering.
  static Future<SecurityResult> checkIntegrity() => IntegrityDetector.check();

  /// Checks if Developer Options (Android) or Developer Mode (iOS 16+) is enabled.
  static Future<SecurityResult> checkDeveloperMode() =>
      DeveloperModeDetector.check();

  /// Checks APK/IPA signing certificate integrity (detects repackaging).
  ///
  /// This is the **#1 defense** against desktop-based APK reverse engineering.
  /// When an attacker decompiles, modifies, and re-signs your APK, the
  /// signing certificate changes.
  ///
  /// On Android you **must** pass [expectedSignatureHash] (from
  /// [getSignatureHash]) to catch that. Without it, only debug certificates
  /// and multiple signers are detected. Other platforms ignore both arguments.
  static Future<SecurityResult> checkSignature({
    String? expectedSignatureHash,
    List<String>? expectedDexHashes,
  }) =>
      SignatureDetector.check(
        expectedSignatureHash: expectedSignatureHash,
        expectedDexHashes: expectedDexHashes,
      );

  /// Checks for native-level debuggers (GDB, LLDB, strace) attached via desktop.
  ///
  /// Goes deeper than [checkDebugger] which only checks Java/Swift level.
  /// This checks /proc/self/status TracerPid (Android), Mach exception
  /// ports (iOS), and timing anomalies.
  static Future<SecurityResult> checkNativeDebug() =>
      NativeDebugDetector.check();

  /// Checks for HTTP proxy or VPN (possible MITM from desktop).
  ///
  /// Detects Burp Suite, mitmproxy, Charles Proxy, and VPN tunnels
  /// commonly used alongside APK reverse engineering.
  static Future<SecurityResult> checkNetworkThreats() =>
      NetworkThreatDetector.check();

  /// Returns the current app's signing certificate SHA-256 hash.
  ///
  /// Call this during development to obtain your hash. Then use it
  /// for runtime verification. Returns null on unsupported platforms.
  static Future<String?> getSignatureHash() =>
      SignatureDetector.getSignatureHash();

  /// Perform a full security scan returning all results.
  ///
  /// All checks run in parallel to minimise the TOCTOU window
  /// (time-of-check to time-of-use).
  ///
  /// When [mode] is [SecurityMode.strict], a [SecurityException] is
  /// thrown if any threat is detected. When [mode] is [SecurityMode.warn],
  /// a warning is logged. When [mode] is [SecurityMode.custom], the
  /// [onThreat] callback is invoked with the report.
  ///
  /// Pass [expectedSignatureHash] to detect repackaged Android apps (see
  /// [checkSignature]).
  ///
  /// Many genuine users have Developer Options or a VPN turned on. Set
  /// [includeDeveloperMode] or [includeNetworkThreats] to `false` to skip
  /// those checks, so they do not make the report unsafe.
  static Future<SecurityReport> fullSecurityScan({
    SecurityMode mode = SecurityMode.silent,
    void Function(SecurityReport report)? onThreat,
    String? expectedSignatureHash,
    bool includeDeveloperMode = true,
    bool includeNetworkThreats = true,
  }) async {
    const skipped = SecurityResult(isDetected: false, message: 'Skipped');
    final results = await Future.wait([
      checkDebugger(),
      checkRoot(),
      checkEmulator(),
      checkFrida(),
      checkHooks(),
      checkIntegrity(),
      includeDeveloperMode ? checkDeveloperMode() : Future.value(skipped),
      checkSignature(expectedSignatureHash: expectedSignatureHash),
      checkNativeDebug(),
      includeNetworkThreats ? checkNetworkThreats() : Future.value(skipped),
    ]);

    final report = SecurityReport(
      debuggerDetected: results[0].isDetected,
      rootDetected: results[1].isDetected,
      emulatorDetected: results[2].isDetected,
      fridaDetected: results[3].isDetected,
      hookDetected: results[4].isDetected,
      integrityTampered: results[5].isDetected,
      developerModeDetected: results[6].isDetected,
      signatureTampered: results[7].isDetected,
      nativeDebugDetected: results[8].isDetected,
      networkThreatDetected: results[9].isDetected,
    );

    if (!report.isSafe) {
      switch (mode) {
        case SecurityMode.strict:
          throw SecurityException(
            'Security threats detected: $report',
          );
        case SecurityMode.warn:
          developer.log(
            'RASP WARNING: $report',
            name: 'RaspShield',
          );
        case SecurityMode.custom:
          onThreat?.call(report);
        case SecurityMode.silent:
          break;
      }
    }

    return report;
  }
}
