// Authenticated Accounts Center HTTP session and password envelope.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:pinenacl/x25519.dart' as nacl;

import 'web_cookie_jar.dart';

class WebSessionFailure implements Exception {
  final String message;
  final String? operation, severity;
  final int? code;
  WebSessionFailure(this.message, {this.operation, this.code, this.severity});
  @override
  String toString() => message;
}

// AES-256-GCM with a fresh key, sealed using the page's Curve25519 public key.
// Layout: version byte, key ID byte, uint16 LE sealed length, sealed key,
// 16-byte GCM tag, ciphertext. Compatible with Python AESGCM + PyNaCl SealedBox.
Future<String> encryptWebPassword(
  String password,
  Map<String, dynamic> configuration, {
  int? timestamp,
}) async {
  final id = configuration['key_id'], public = configuration['public_key'];
  final version = configuration['version'];
  if (!(id is String || id is int) ||
      !RegExp(r'^[0-9]{1,3}$').hasMatch(id.toString()) ||
      int.parse(id.toString()) > 255 ||
      public is! String ||
      !RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(public) ||
      !RegExp(r'^[0-9]{1,2}$').hasMatch(version.toString())) {
    throw WebSessionFailure(
      'A página não forneceu uma chave de senha reconhecida.',
    );
  }
  final when = (timestamp ?? DateTime.now().millisecondsSinceEpoch ~/ 1000)
      .toString();
  final random = Random.secure();
  final key = Uint8List.fromList(List.generate(32, (_) => random.nextInt(256)));
  final clearText = Uint8List.fromList(utf8.encode(password));
  final secretKey = SecretKeyData(key);
  try {
    final encrypted = await AesGcm.with256bits().encrypt(
      clearText,
      secretKey: secretKey,
      nonce: Uint8List(12),
      aad: ascii.encode(when),
    );
    final publicBytes = Uint8List.fromList([
      for (var i = 0; i < public.length; i += 2)
        int.parse(public.substring(i, i + 2), radix: 16),
    ]);
    final sealed = nacl.SealedBox(nacl.PublicKey(publicBytes)).encrypt(key);
    final envelope = <int>[
      1,
      int.parse(id.toString()),
      sealed.length & 255,
      (sealed.length >> 8) & 255,
      ...sealed,
      ...encrypted.mac.bytes,
      ...encrypted.cipherText,
    ];
    return '#PWD_BROWSER:$version:$when:${base64Encode(envelope)}';
  } finally {
    key.fillRange(0, key.length, 0);
    clearText.fillRange(0, clearText.length, 0);
    secretKey.destroy();
  }
}

class WebSessionReply {
  final int status;
  final String text;
  final Map<String, String> headers;
  final int size;
  WebSessionReply(this.status, this.text, [this.headers = const {}, int? size])
    : size = size ?? utf8.encode(text).length;
}

// Separate HTTP/1.1 session, matching requests.Session in the supplied script.
// Accounts Center uses its own cookie session and headers.
class WebSessionTransport extends WebCookieJar {
  final HttpClient _client;
  final Uri Function(Uri)? endpoint;
  final String userAgent;
  final List<Map<String, dynamic>> requestTrace = [];
  WebSessionTransport({
    HttpClient? client,
    this.endpoint,
    this.userAgent = 'python-requests/2.34.2',
  }) : _client = client ?? HttpClient() {
    _client.connectionTimeout = const Duration(seconds: 30);
    _client.userAgent = userAgent;
  }
  String get transportName => 'dart-http1.1';
  String get tlsDescription => 'padrao do sistema na Central de Contas';
  Map<String, String> get runtimeInfo => const {};
  void close() => _client.close(force: true);
  Future<WebSessionReply> request(
    String method,
    Uri url, {
    Map<String, String> fields = const {},
    Map<String, String> headers = const {},
    Duration timeout = const Duration(seconds: 30),
  }) async {
    final uri = endpoint?.call(url) ?? url;
    final sentCookies =
        cookieSnapshot()
            .map((c) => c['name'])
            .whereType<String>()
            .toSet()
            .toList()
          ..sort();
    final entry = <String, dynamic>{
      'metodo': method,
      'host': url.host,
      'caminho': url.path,
      'cookies_disponiveis': sentCookies,
      'http': null,
    };
    requestTrace.add(entry);
    final req = await _client.openUrl(method, uri).timeout(timeout);
    req.followRedirects = false;
    req.headers.set('Accept', '*/*', preserveHeaderCase: true);
    req.headers.set(
      'Accept-Language',
      'pt-BR,pt;q=0.9',
      preserveHeaderCase: true,
    );
    req.headers.set(
      'Accept-Encoding',
      'gzip, deflate',
      preserveHeaderCase: true,
    );
    req.headers.set('Connection', 'keep-alive', preserveHeaderCase: true);
    headers.forEach(
      (key, value) => req.headers.set(key, value, preserveHeaderCase: true),
    );
    final cookies = cookieHeaderFor(url.host, url);
    if (cookies.isNotEmpty)
      req.headers.set('Cookie', cookies, preserveHeaderCase: true);
    if (method == 'POST') {
      req.headers.set(
        'Content-Type',
        'application/x-www-form-urlencoded',
        preserveHeaderCase: true,
      );
      final body = utf8.encode(
        fields.entries
            .map(
              (e) =>
                  '${Uri.encodeQueryComponent(e.key)}=${Uri.encodeQueryComponent(e.value)}',
            )
            .join('&'),
      );
      req.contentLength = body.length;
      req.add(body);
    }
    final response = await req.close().timeout(timeout);
    entry['http'] = response.statusCode;
    acceptCookies(
      url.host,
      url,
      response.headers[HttpHeaders.setCookieHeader] ?? [],
    );
    final out = <String, String>{};
    response.headers.forEach(
      (key, value) => out[key.toLowerCase()] = value.join(', '),
    );
    final bytes = <int>[];
    final Stream<List<int>> decoded =
        response.headers.value('content-encoding') == 'deflate'
        ? zlib.decoder.bind(response)
        : response;
    await for (final chunk in decoded.timeout(timeout)) {
      bytes.addAll(chunk);
      if (bytes.length > 4 * 1024 * 1024) {
        throw WebSessionFailure(
          'A configuração recebida excedeu o tamanho esperado.',
        );
      }
    }
    return WebSessionReply(
      response.statusCode,
      utf8.decode(bytes, allowMalformed: true),
      out,
      bytes.length,
    );
  }

  void setCsrf(String csrf) {
    acceptCookies(
      'www.instagram.com',
      Uri.parse('https://www.instagram.com/'),
      ['csrftoken=$csrf; Domain=.instagram.com; Path=/; Secure'],
    );
  }
}
