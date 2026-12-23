import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_neo_shield/flutter_neo_shield.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.neelakandan.flutter_neo_shield/rasp');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  late List<MethodCall> calls;
  late Map<String, Object?> replies;

  setUp(() {
    calls = [];
    replies = {};
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return replies[call.method] ?? false;
    });
  });

  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    debugDefaultTargetPlatformOverride = null;
    RaspMonitor.instance.reset();
  });

  group('signature check', () {
    test('sends the expected hashes to native code', () async {
      await RaspShield.checkSignature(
        expectedSignatureHash: 'ab:cd',
        expectedDexHashes: ['ef'],
      );
      expect(calls.single.method, 'checkSignature');
      expect(calls.single.arguments, {
        'expectedSignatureHash': 'ab:cd',
        'expectedDexHashes': ['ef'],
      });
    });

    test('fullSecurityScan passes the signature hash on', () async {
      await RaspShield.fullSecurityScan(expectedSignatureHash: 'abcd');
      final call = calls.singleWhere((c) => c.method == 'checkSignature');
      expect(call.arguments, {'expectedSignatureHash': 'abcd'});
    });
  });

  test('fullSecurityScan can skip the noisy checks', () async {
    replies = {'checkDeveloperMode': true, 'checkNetworkThreats': true};
    expect((await RaspShield.fullSecurityScan()).isSafe, isFalse);

    calls.clear();
    final report = await RaspShield.fullSecurityScan(
      includeDeveloperMode: false,
      includeNetworkThreats: false,
    );
    expect(report.isSafe, isTrue);
    expect(
      calls.map((c) => c.method),
      isNot(anyOf(
        contains('checkDeveloperMode'),
        contains('checkNetworkThreats'),
      )),
    );
  });

  group('overlay filtering', () {
    test('is on when native code reports success', () async {
      replies = {'enableOverlayProtection': true};
      expect(await OverlayShield.instance.enableTouchFiltering(), isTrue);
      expect(OverlayShield.instance.isFilteringTouches, isTrue);
      await OverlayShield.instance.disableTouchFiltering();
      expect(OverlayShield.instance.isFilteringTouches, isFalse);
    });

    test('is off when the platform has no implementation', () async {
      messenger.setMockMethodCallHandler(channel, null);
      expect(await OverlayShield.instance.enableTouchFiltering(), isFalse);
      expect(OverlayShield.instance.isFilteringTouches, isFalse);
    });
  });

  test('an unobfuscated build is not reported as obfuscated', () async {
    replies = {'checkObfuscation': true};
    expect(await ObfuscationShield.isObfuscated(), isFalse);
  });

  group('RaspMonitor', () {
    test('strict mode sends an error to the stream', () async {
      replies = {'checkFrida': true};
      final next = expectLater(
        RaspMonitor.instance.reports,
        emitsInOrder([isA<SecurityReport>(), emitsError(isA<SecurityException>())]),
      );
      RaspMonitor.instance.startMonitoring(mode: SecurityMode.strict);
      await next;
    });

    test('strict mode without listeners does not throw', () async {
      replies = {'checkFrida': true};
      RaspMonitor.instance.startMonitoring(mode: SecurityMode.strict);
      await pumpEventQueue();
      expect(RaspMonitor.instance.threatCount, 1);
    });

    test('calls onThreat in the default mode', () async {
      replies = {'checkFrida': true};
      final reports = <SecurityReport>[];
      RaspMonitor.instance.startMonitoring(onThreat: reports.add);
      await pumpEventQueue();
      expect(reports.single.fridaDetected, isTrue);
    });
  });

  test('monitorLocation reports unsupported platforms', () {
    debugDefaultTargetPlatformOverride = TargetPlatform.windows;
    expect(
      LocationShield.instance.monitorLocation(),
      emitsError(isA<UnsupportedError>()),
    );
  });
}
