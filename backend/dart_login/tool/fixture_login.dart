// Test executable only. Production Dockerfile compiles bin/login.dart.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import '../bin/login.dart';
import '../lib/auth/login_client.dart';
import 'test_login.dart' show FakeCrypto, ScriptedServer, preflight, embeddedSession, ok;

class FixtureCrypto extends FakeCrypto {
  final Map<String, String> device;
  FixtureCrypto(this.device);
  @override
  Future<Map<String, String>> identity() async => device;
}

Future<void> main() async {
  final input = StreamIterator(stdin.transform(utf8.decoder).transform(const LineSplitter()));
  final parent = ParentChannel(input, (event) => stdout.writeln(jsonEncode(event)));
  try {
    final initial = await parent.read();
    final name = initial['username'];
    final replies = name == 'saved_user'
      ? [(String p, Map<String, String> b) => ok({'user': {'pk': '123', 'username': name}})]
      : preflight(name == 'no_context' ? {'status': 'ok'}
        : name == 'limit_user' ? {'status': 'ok'}
        : {'two_step_verification_context': 'fixture-context', 'totp_two_factor_on': true});
    if (name == 'limit_user') {
      replies[0] = (p, b) => WireReply(429, {}, {'retry-after': '60'}, false);
    } else if (!['no_context', 'saved_user'].contains(name)) {
      if (name == 'missing_aac') replies[1] = (_, _) => ok({});
      if (name == 'missing_nonce') replies[2] = (_, _) => ok({});
      if (name == 'launcher_key_401') {
        replies[4] = (_, _) => WireReply(401, {'status': 'fail', 'message': 'login_required'}, {
          'ig-set-password-encryption-pub-key': 'key',
          'ig-set-password-encryption-key-id': '1',
        });
      }
      if (name == 'launcher_no_key_401') {
        replies[4] = (_, _) => WireReply(401,
            {'status': 'fail', 'message': 'Please wait a few minutes before you try again.'});
      }
      if (name == 'large_home') {
        replies[1] = (_, _) => ok({'layout': {'bloks_payload': {
          'data': [{'data': {'key': 'CAA_ACCOUNT_ACCESS_CONTEXT:aac', 'initial': 'server-aac'}}],
          'tree': List.filled(65000, 0),
        }}});
      }
      for (var i = 0; i < 4; i++) replies.add((p, b) => ok({}));
      replies.add((p, b) {
        if (!p.contains('verify_code')) throw StateError('verify order');
        final params = jsonDecode(b['params']!) as Map;
        final code = params['client_input_params']['code'];
        if (code != '123456' && name != 'secret_user') throw StateError('code mismatch');
        final session = embeddedSession();
        // Bind the synthetic response to the login username.
        session['fixture_user'] = {'logged_in_user': {'pk': '123', 'username': name}};
        return ok(session);
      });
    }
    final server = ScriptedServer(replies);
    await runLogin(initial, parent, testSend: server.send,
      testCrypto: FixtureCrypto(Map<String, String>.from(initial['identity'] as Map)),
      pause: (_) async {});
    stdout.writeln(jsonEncode({'type': 'fixture_paths', 'paths': server.paths}));
  } finally { await input.cancel(); }
}
