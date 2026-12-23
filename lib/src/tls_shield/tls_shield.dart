import 'dart:io';
import 'package:flutter/foundation.dart';

/// TLS Configuration Shield — Enforces secure TLS settings.
class TlsShield {
  TlsShield._();
  /// The singleton [TlsShield] instance.
  static final TlsShield instance = TlsShield._();

  static SecurityContext _context(TlsProtocolVersion minimum) =>
      SecurityContext(withTrustedRoots: true)
        ..minimumTlsProtocolVersion = minimum;

  /// Creates an [HttpClient] that refuses TLS versions older than
  /// [minimumVersion] (TLS 1.2 by default).
  ///
  /// Returns `null` on web where [HttpClient] is not available.
  HttpClient? createSecureClient({
    TlsProtocolVersion minimumVersion = TlsProtocolVersion.tls1_2,
  }) {
    if (kIsWeb) return null;
    return HttpClient(context: _context(minimumVersion));
  }

  /// Validates the TLS configuration of [host] on the given [port].
  ///
  /// Returns `null` if the host completes a handshake using [minimumVersion]
  /// or newer, or an error message if it cannot or the connection fails.
  Future<String?> validateHost(
    String host, {
    int port = 443,
    TlsProtocolVersion minimumVersion = TlsProtocolVersion.tls1_2,
  }) async {
    if (kIsWeb) return null;
    try {
      final socket = await SecureSocket.connect(
        host,
        port,
        context: _context(minimumVersion),
        timeout: const Duration(seconds: 10),
      );
      socket.destroy();
      return null;
    } catch (e) { return 'TLS connection to $host failed: $e'; }
  }

  /// Validates TLS for multiple [hosts] and returns a map of failures.
  ///
  /// Keys are host names; values are error messages. An empty map means all passed.
  Future<Map<String, String>> validateHosts(List<String> hosts) async {
    final failures = <String, String>{};
    for (final host in hosts) {
      final error = await validateHost(host);
      if (error != null) failures[host] = error;
    }
    return failures;
  }
}
