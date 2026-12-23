import '../platform/rasp_channel.dart';
import '../platform/shield_codec.dart';

/// Permission Shield — Runtime permission monitoring.
class PermissionShield {
  PermissionShield._();
  /// Singleton instance of [PermissionShield].
  static final PermissionShield instance = PermissionShield._();

  final Set<String> _expectedPermissions = {};

  /// Registers a set of [permissions] the app expects to use at runtime.
  void registerExpectedPermissions(Set<String> permissions) => _expectedPermissions.addAll(permissions);

  /// Checks whether the device camera is currently in use.
  ///
  /// Android and macOS only; other platforms offer no such API and return
  /// `false`.
  static Future<bool> isCameraInUse() =>
      RaspChannel.invokeDetection(ShieldCodec.d(ShieldCodec.mCheckCameraInUse));

  /// Checks whether the device microphone is currently in use.
  ///
  /// Android 7+ and macOS only; other platforms offer no such API and return
  /// `false`.
  static Future<bool> isMicrophoneInUse() =>
      RaspChannel.invokeDetection(ShieldCodec.d(ShieldCodec.mCheckMicInUse));

  /// Checks whether **this app** is allowed to use location in the background.
  ///
  /// No platform lets an app see other apps' location use.
  static Future<bool> isLocationAccessedInBackground() =>
      RaspChannel.invokeDetection(ShieldCodec.d(ShieldCodec.mCheckBgLocation));

  /// Clears all registered expected permissions.
  void reset() => _expectedPermissions.clear();
}
