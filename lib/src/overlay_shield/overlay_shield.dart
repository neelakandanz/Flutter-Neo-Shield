import '../platform/rasp_channel.dart';
import '../platform/shield_codec.dart';

/// Overlay/Tapjacking Shield — detects malicious overlays that steal taps.
///
/// On Android, detects touches that arrive while another window covers yours.
/// On iOS, not applicable (OS prevents overlay attacks by design).
/// On Web, detects iframe embedding (clickjacking).
class OverlayShield {
  OverlayShield._();
  /// Singleton instance of [OverlayShield].
  static final OverlayShield instance = OverlayShield._();

  bool _filterTouchesEnabled = false;

  /// Whether touch filtering is currently enabled.
  bool get isFilteringTouches => _filterTouchesEnabled;

  /// Enable touch filtering — rejects touches when app window is obscured.
  ///
  /// Returns `true` if the protection is active. Always `false` on desktop and
  /// web, where it is not available. On iOS the OS already prevents overlays.
  Future<bool> enableTouchFiltering() async {
    _filterTouchesEnabled = await RaspChannel.invokeBool(
      ShieldCodec.d(ShieldCodec.mEnableOverlayProtection),
      fallback: false,
    );
    return _filterTouchesEnabled;
  }

  /// Disable touch filtering.
  Future<void> disableTouchFiltering() async {
    await RaspChannel.invokeBool(
      ShieldCodec.d(ShieldCodec.mDisableOverlayProtection),
      fallback: false,
    );
    _filterTouchesEnabled = false;
  }

  /// Check if another window was recently covering the app.
  ///
  /// Android does not let an app list overlays, so this reports whether a
  /// touch arrived through an obscured window in the last few seconds. It
  /// cannot see an overlay before the user touches the screen.
  static Future<bool> checkOverlayAttack() async {
    return RaspChannel.invokeDetection(
      ShieldCodec.d(ShieldCodec.mCheckOverlay),
    );
  }

  /// Check if the app is embedded in an iframe (clickjacking).
  static Future<bool> checkClickjacking() async {
    return RaspChannel.invokeDetection(
      ShieldCodec.d(ShieldCodec.mCheckClickjacking),
    );
  }
}
