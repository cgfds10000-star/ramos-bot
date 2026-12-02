import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../lib/auth/http2_transport.dart';
import '../lib/auth/http_transport.dart';
import '../lib/auth/login_client.dart';

typedef Emit = void Function(Map<String, dynamic>);

class ParentChannel {
  final StreamIterator<String> input;
  final Emit emit;
  ParentChannel(this.input, this.emit);
  Future<Map<String, dynamic>> read() async {
    if (!await input.moveNext()) throw const FormatException('closed');
    return jsonDecode(input.current) as Map<String, dynamic>;
  }
  Future<Map<String, dynamic>> call(String type, Map<String, dynamic> values) async {
    emit({'type': type, ...values});
    final result = await read();
    if (result['ok'] != true) throw LoginFailure('A etapa no servidor não foi concluída.');
    return result;
  }
}

// Android MethodChannel replacement; the API protocol remains in LoginClient.
class ServerCrypto implements LoginCrypto, DeviceRegistrationStore {
  final ParentChannel parent;
  final Map<String, String> device;
  ServerCrypto(this.parent, this.device);
  @override
  Future<Map<String, String>> identity() async => device;
  @override
  Future<void> markDeviceRegistered() async {
    await parent.call('registered', {});
    device['registered'] = 'true';
  }
  @override
  Future<String> encrypt(String password, String publicKey, String keyId) async {
    final reply = await parent.call('encrypt', {
      'password': password, 'public_key': publicKey, 'key_id': keyId,
    });
    return reply['encrypted'] as String;
  }
}

// A selected proxy stays on the proxy. Cookies and API flow stay in Dart.
class ProxyTransport extends LoginCookieJar {
  final ParentChannel parent;
  ProxyTransport(this.parent);
  Future<WireReply> send(String host, String path, Map<String, String> body,
      Map<String, String> headers) async {
    final uri = Uri.parse('https://$host$path');
    final cookies = cookiesFor(host, uri);
    final reply = await parent.call('proxy_request', {
      'host': host, 'path': path, 'body': body,
      'headers': {...headers, if (cookies.isNotEmpty)
        'Cookie': cookies.map((c) => '${c.name}=${c.value}').join('; ')},
    });
    acceptCookies(host, uri, List<String>.from(reply['set_cookies'] as List));
    return decodeReply(reply['status'] as int, base64Decode(reply['body'] as String),
        Map<String, String>.from(reply['headers'] as Map),
        const {'http_version': '1.1', 'alpn': 'proxy'});
  }
}

Future<void> runLogin(Map<String, dynamic> initial, ParentChannel parent,
    {SendRequest? testSend, LoginCrypto? testCrypto,
    Future<void> Function(Duration)? pause}) async {
  final direct = Http2Transport();
  final proxy = ProxyTransport(parent);
  final useProxy = initial['proxy'] == true;
  final LoginCookieJar jar = useProxy ? proxy : direct;
  jar.restoreCookies(initial['cookies']);
  final crypto = testCrypto ?? ServerCrypto(parent,
      Map<String, String>.from(initial['identity'] as Map));
  late LoginClient client;
  var traceIndex = 0;
  client = LoginClient(
    crypto: crypto,
    send: testSend ?? (useProxy ? proxy.send : direct.send),
    templates: Map<String, dynamic>.from(initial['templates'] as Map),
    // LocalLogin in the supplied ZIP defaults to authenticatorOnly=true.
    authenticatorOnly: initial['authenticator_only'] != false,
    clearCookies: jar.clearCookies,
    pause: pause,
    onChange: () {
      while (traceIndex < client.trace.length) {
        parent.emit({'type': 'log', 'tone': 'info',
          'message': client.trace[traceIndex++]});
      }
    },
    onCheckpoint: () async {
      final snapshot = client.snapshot();
      jar.applyLoginCookies(snapshot['session'] as String,
          snapshot['userId'] as String);
      parent.emit({'type': 'checkpoint', 'client': snapshot,
        'cookies': jar.cookieSnapshot()});
    },
  );
  try {
    if (initial['client'] is Map) {
      client.restore(Map<String, dynamic>.from(initial['client'] as Map));
    }
    final handle = initial['username'] as String;
    var password = initial.remove('password') as String? ?? '';
    if (password.isEmpty && client.userId.isNotEmpty) {
      await client.adoptRegisteredSession(client.snapshot());
    } else {
      await client.login(handle, password);
    }
    password = '';
    var firstCode = initial.remove('verification_code') as String? ?? '';
    while (client.stage == LoginStage.code || client.stage == LoginStage.approval) {
      if (client.stage == LoginStage.approval) {
        parent.emit({'type': 'input_required', 'kind': 'approval',
          'message': client.message});
        final input = await parent.read();
        if (input['approval'] != true) throw const FormatException('approval');
        await client.checkApproval();
      } else {
        String value;
        if (firstCode.isNotEmpty) {
          value = firstCode;
          firstCode = '';
        } else {
          parent.emit({'type': 'input_required',
            'kind': client.acceptsAuthenticatorSecret
              ? (client.acceptsBackupCode ? 'two_factor' : 'authenticator') : 'code',
            'message': client.message});
          final input = await parent.read();
          value = (input['secret'] ?? input['code']) as String? ?? '';
        }
        await client.submitCode(value);
        value = '';
      }
    }
    parent.emit({'type': 'diagnostic', 'data': client.diagnostic()});
    if (client.stage != LoginStage.success ||
        client.username.toLowerCase() != handle.toLowerCase()) {
      parent.emit({'type': 'log', 'tone': 'error', 'message': client.message});
      parent.emit({'type': 'done', 'ok': false, 'authenticated': false});
      return;
    }
    parent.emit({'type': 'authenticated', 'handoff': await client.serverSession(),
      'client': client.snapshot(), 'cookies': jar.cookieSnapshot()});
  } finally {
    direct.close();
  }
}

Future<void> main() async {
  final input = StreamIterator(stdin.transform(utf8.decoder)
      .transform(const LineSplitter()));
  final parent = ParentChannel(input, (event) => stdout.writeln(jsonEncode(event)));
  try {
    await runLogin(await parent.read(), parent);
  } catch (_) {
    parent.emit({'type': 'log', 'tone': 'error',
      'message': 'O login do aplicativo foi interrompido. Nenhuma etapa foi repetida.'});
    parent.emit({'type': 'done', 'ok': false, 'authenticated': false});
  } finally {
    await input.cancel();
  }
}
