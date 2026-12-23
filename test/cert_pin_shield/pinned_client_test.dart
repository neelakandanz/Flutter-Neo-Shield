import 'dart:io';

import 'package:flutter_neo_shield/src/cert_pin_shield/cert_pin_shield.dart';
import 'package:flutter_neo_shield/src/tls_shield/tls_shield.dart';
import 'package:flutter_test/flutter_test.dart';

/// Runs against a real local TLS server using the self-signed test certificate
/// in test/fixtures (valid for localhost only, used by nothing else).
void main() {
  const certPath = 'test/fixtures/localhost_cert.pem';
  const keyPath = 'test/fixtures/localhost_key.pem';
  const wrongPin = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
  final shield = CertPinShield.instance;

  late HttpServer server;
  late List<String?> receivedTokens;

  Future<int> send() async {
    final client = shield.createPinnedClient()!;
    try {
      final request =
          await client.getUrl(Uri.https('localhost:${server.port}', '/'));
      request.headers.set('authorization', 'secret');
      final response = await request.close();
      await response.drain<void>();
      return response.statusCode;
    } finally {
      client.close(force: true);
    }
  }

  /// The server certificate, read without any pinning.
  Future<X509Certificate> serverCertificate() async {
    final socket = await SecureSocket.connect(
      'localhost',
      server.port,
      onBadCertificate: (_) => true,
    );
    final cert = socket.peerCertificate!;
    socket.destroy();
    return cert;
  }

  setUp(() async {
    shield.unpinAll();
    receivedTokens = [];
    server = await HttpServer.bindSecure(
      'localhost',
      0,
      SecurityContext()
        ..useCertificateChain(certPath)
        ..usePrivateKey(keyPath),
    );
    server.listen((request) {
      receivedTokens.add(request.headers.value('authorization'));
      request.response.close();
    });
  });

  tearDown(() async {
    shield.unpinAll();
    await server.close(force: true);
  });

  test('accepts an untrusted certificate that matches the pin', () async {
    final pin = shield.certificateSha256(await serverCertificate());
    shield.pin('LOCALHOST', [pin]);
    expect(await send(), 200);
    expect(receivedTokens, ['secret']);
  });

  test('rejects an untrusted certificate for an unpinned host', () async {
    await expectLater(send(), throwsA(isA<HandshakeException>()));
    expect(receivedTokens, isEmpty);
  });

  test('TlsShield reports a host with an untrusted certificate', () async {
    expect(
      await TlsShield.instance.validateHost('localhost', port: server.port),
      isNotNull,
    );
  });

  // Last: the certificate cannot be removed from the default context again.
  test('rejects a trusted certificate that is not pinned, sending nothing',
      () async {
    SecurityContext.defaultContext.setTrustedCertificates(certPath);
    expect(await send(), 200, reason: 'trusted while the host is unpinned');
    receivedTokens.clear();

    shield.pin('localhost', [wrongPin]);
    await expectLater(send(), throwsA(isA<HandshakeException>()));
    expect(receivedTokens, isEmpty);
  });
}
