import 'dart:async';
import 'dart:developer' as developer;
import '../rasp/rasp_shield.dart';
import '../rasp/security_mode.dart';
import '../rasp/security_result.dart';

/// Continuous RASP Monitor — Background watchdog for security threats.
class RaspMonitor {
  RaspMonitor._();
  /// Singleton instance of [RaspMonitor].
  static final RaspMonitor instance = RaspMonitor._();

  Timer? _timer;
  bool _isRunning = false;
  int _threatCount = 0;
  SecurityReport? _lastReport;

  /// Whether the monitor is actively running periodic scans.
  bool get isRunning => _isRunning;

  /// Total number of threat reports detected since monitoring started.
  int get threatCount => _threatCount;

  /// The most recent [SecurityReport] from the last scan cycle.
  SecurityReport? get lastReport => _lastReport;

  final _controller = StreamController<SecurityReport>.broadcast();

  /// A broadcast stream of [SecurityReport]s emitted after each scan.
  Stream<SecurityReport> get reports => _controller.stream;

  /// Starts periodic background security scans at the given [interval].
  ///
  /// [mode] controls the response behavior (see [SecurityMode]).
  /// [onThreat] is invoked in every mode when a threat is found.
  ///
  /// A timer has no caller to throw to, so [SecurityMode.strict] delivers its
  /// [SecurityException] as an error on [reports]. Listen with `onError`.
  ///
  /// See [RaspShield.fullSecurityScan] for the remaining parameters.
  void startMonitoring({
    Duration interval = const Duration(seconds: 30),
    SecurityMode mode = SecurityMode.silent,
    void Function(SecurityReport report)? onThreat,
    String? expectedSignatureHash,
    bool includeDeveloperMode = true,
    bool includeNetworkThreats = true,
  }) {
    if (_isRunning) return;
    _isRunning = true;
    _threatCount = 0;
    Future<SecurityReport> scan() => RaspShield.fullSecurityScan(
          expectedSignatureHash: expectedSignatureHash,
          includeDeveloperMode: includeDeveloperMode,
          includeNetworkThreats: includeNetworkThreats,
        );
    _runScan(scan, mode, onThreat);
    _timer = Timer.periodic(interval, (_) => _runScan(scan, mode, onThreat));
  }

  /// Stops the periodic scanning timer.
  void stopMonitoring() {
    _timer?.cancel();
    _timer = null;
    _isRunning = false;
  }

  Future<void> _runScan(
    Future<SecurityReport> Function() scan,
    SecurityMode mode,
    void Function(SecurityReport)? onThreat,
  ) async {
    try {
      final report = await scan();
      _lastReport = report;
      if (!_controller.isClosed) _controller.add(report);
      if (!report.isSafe) {
        _threatCount++;
        switch (mode) {
          case SecurityMode.strict:
            // With no listener the error would be dropped silently, so log it.
            developer.log('RASP MONITOR: $report', name: 'RaspMonitor');
            if (!_controller.isClosed && _controller.hasListener) {
              _controller.addError(SecurityException('Continuous RASP: $report'));
            }
          case SecurityMode.warn: developer.log('RASP MONITOR: $report', name: 'RaspMonitor');
          case SecurityMode.custom:
          case SecurityMode.silent:
            break;
        }
        onThreat?.call(report);
      }
    } catch (e) {
      developer.log('RASP monitor scan failed: $e', name: 'RaspMonitor');
    }
  }

  /// Stops monitoring and resets the threat counter and last report.
  void reset() { stopMonitoring(); _threatCount = 0; _lastReport = null; }

  /// Stops monitoring and closes the [reports] stream permanently.
  void dispose() { stopMonitoring(); _controller.close(); }
}
