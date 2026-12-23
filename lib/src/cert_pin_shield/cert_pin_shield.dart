import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';

/// Certificate Pinning Shield — prevents MITM attacks by pinning TLS
/// certificates to known-good SHA-256 hashes.
///
/// A "pin" is the **Base64-encoded SHA-256 digest of the certificate's DER
/// encoding**. Compute the pin for a live certificate with
/// [certificateSha256], or from the CLI:
///
/// ```sh
/// openssl s_client -connect example.com:443 </dev/null 2>/dev/null \
///   | openssl x509 -outform der | openssl dgst -sha256 -binary | base64
/// ```
///
/// Enforcement model:
/// * [createPinnedClient] checks the server's leaf certificate right after the
///   TLS handshake and **before any request data is sent**. For a pinned host,
///   a certificate that is not pinned is rejected even if a trusted CA signed
///   it. A pinned self-signed or private-CA certificate is accepted.
/// * Hosts without pins use normal system trust.
/// * Pinned hosts are always contacted directly, never through a proxy.
class CertPinShield {
  CertPinShield._();

  /// Singleton instance of [CertPinShield].
  static final CertPinShield instance = CertPinShield._();

  final Map<String, Set<String>> _pins = {};

  /// Pin a [host] to one or more Base64 SHA-256 certificate hashes.
  void pin(String host, List<String> sha256Hashes) {
    _pins[host.toLowerCase()] = sha256Hashes.map(_normalize).toSet();
  }

  /// Remove pins for a [host].
  void unpin(String host) => _pins.remove(host.toLowerCase());

  /// Remove all pins.
  void unpinAll() => _pins.clear();

  /// Get pinned hashes for a [host].
  Set<String>? getPins(String host) => _pins[host.toLowerCase()];

  /// Whether any pins are configured.
  bool get hasPins => _pins.isNotEmpty;

  /// Whether a [host] has at least one configured pin.
  bool isPinned(String host) => getPins(host)?.isNotEmpty ?? false;

  /// Computes the pin for [cert] — the Base64-encoded SHA-256 digest of its
  /// DER encoding. This is the value stored via [pin] and compared during
  /// validation.
  String certificateSha256(X509Certificate cert) =>
      base64.encode(sha256.convert(cert.der).bytes);

  /// Validates a live [cert] against the pins configured for [host].
  ///
  /// Fail-closed: returns `false` when [host] is pinned but [cert] is `null`
  /// or its hash is not among the pins. Returns `true` only when the hash
  /// matches, or when [host] has no pins configured (pinning not requested
  /// for that host).
  bool validateCertificateChain(String host, X509Certificate? cert) {
    final pins = getPins(host);
    if (pins == null || pins.isEmpty) return true;
    if (cert == null) return false;
    return pins.contains(certificateSha256(cert));
  }

  /// Validates a pre-computed [certHash] (Base64 SHA-256 of the cert DER)
  /// against the pins for [host].
  ///
  /// Fail-closed: returns `false` when [host] is pinned and [certHash] does not
  /// match. Returns `true` when [host] has no pins configured.
  bool validateCertificate(String host, String certHash) {
    final pins = getPins(host);
    if (pins == null || pins.isEmpty) return true;
    return pins.contains(_normalize(certHash));
  }

  /// Creates an [HttpClient] that enforces certificate pinning.
  ///
  /// A request to a pinned host fails with a [HandshakeException] before any
  /// data is sent if the certificate does not match a pin. Returns `null` on
  /// web where [HttpClient] is unavailable.
  ///
  /// Do not replace the client's `connectionFactory`; that removes pinning.
  HttpClient? createPinnedClient() {
    if (kIsWeb) return null;
    return HttpClient()
      ..findProxy = (uri) {
        return isPinned(uri.host)
            ? 'DIRECT'
            : HttpClient.findProxyFromEnvironment(uri);
      }
      ..connectionFactory = _connect;
  }

  Future<ConnectionTask<Socket>> _connect(
    Uri uri,
    String? proxyHost,
    int? proxyPort,
  ) async {
    if (proxyHost != null) {
      // The TLS handshake through a proxy tunnel happens inside HttpClient,
      // where the certificate cannot be checked before data is sent.
      if (uri.isScheme('https') && isPinned(uri.host)) {
        throw HandshakeException(
          'Refusing to reach pinned host ${uri.host} through a proxy',
        );
      }
      return Socket.startConnect(proxyHost, proxyPort!);
    }
    if (!uri.isScheme('https')) return Socket.startConnect(uri.host, uri.port);

    final task = await SecureSocket.startConnect(
      uri.host,
      uri.port,
      // Accept an untrusted chain only if the host is pinned and it matches.
      onBadCertificate: (cert) =>
          isPinned(uri.host) && validateCertificateChain(uri.host, cert),
    );
    final checked = task.socket.then<Socket>((socket) {
      if (validateCertificateChain(uri.host, socket.peerCertificate)) {
        return socket;
      }
      socket.destroy();
      throw HandshakeException('Certificate pin mismatch for ${uri.host}');
    });
    return ConnectionTask.fromSocket(checked, task.cancel);
  }

  String _normalize(String hash) =>
      hash.trim().replaceFirst(RegExp(r'^sha256/', caseSensitive: false), '');
}
