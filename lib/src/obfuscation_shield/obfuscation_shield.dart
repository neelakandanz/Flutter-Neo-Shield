import 'package:flutter/foundation.dart';

import '../platform/rasp_channel.dart';
import '../platform/shield_codec.dart';

/// Obfuscation Health Check Shield — Verifies that app code is properly obfuscated.
class ObfuscationShield {
  ObfuscationShield._();
  /// Singleton instance of [ObfuscationShield].
  static final ObfuscationShield instance = ObfuscationShield._();

  /// Checks whether the app was built with obfuscation.
  ///
  /// Returns `true` only if Dart symbols were renamed (`--obfuscate`) and, on
  /// Android, R8/ProGuard also renamed the plugin's classes. Returns `false`
  /// if the native check is unavailable.
  static Future<bool> isObfuscated() async {
    if (instance.checkDartSymbols()) return false;
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return true;
    return RaspChannel.invokeBool(
      ShieldCodec.d(ShieldCodec.mCheckObfuscation),
      fallback: false,
    );
  }

  /// Checks if Dart symbol names are still readable (not obfuscated).
  ///
  /// Returns `true` if the class name matches the unobfuscated original,
  /// indicating that `--obfuscate` was **not** applied during build.
  bool checkDartSymbols() {
    final name = runtimeType.toString();
    return name == 'ObfuscationShield';
  }
}
