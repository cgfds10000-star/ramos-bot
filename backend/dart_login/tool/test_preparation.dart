import 'dart:convert';
import 'dart:io';
import '../lib/auth/login_client.dart';
import '../lib/auth/caa_preparation.dart';
import 'test_login.dart' show FakeCrypto, ScriptedServer, preflight, embeddedSession, ok, check;

Future<void> main() async {
  final templates = jsonDecode(File('assets/login_payloads.json').readAsStringSync()) as Map<String, dynamic>;
  final replies = preflight(embeddedSession());
  replies[1] = (p, b) => ok({'layout': {'bloks_payload': {
    'data': [{'data': {'key': 'CAA_ACCOUNT_ACCESS_CONTEXT:aac', 'initial': 'server-aac'}}],
    'tree': List.filled(65000, 0),
  }}});
  final server = ScriptedServer(replies);
  final client = LoginClient(crypto: FakeCrypto(), send: server.send,
      templates: templates, pause: (_) async {});
  await client.login('test', 'pass');
  check(client.stage == LoginStage.success,
      'Large homepage lost canonical AAC before password: ${client.message}');
  check(!jsonEncode(client.diagnostic()).contains('server-aac'), 'AAC leaked in diagnostic');

  Map<String, dynamic> home(Object initial, {Object? lispy}) => {
    'layout': {'bloks_payload': {'data': [
      {'data': {'key': 'CAA_ACCOUNT_ACCESS_CONTEXT:aac', 'initial': initial,
        if (lispy != null) 'initial_lispy': lispy}},
    ]}},
  };
  check(readCaaAccessContext(home('ctx')).value == 'ctx', 'canonical state');
  check(readCaaAccessContext(home('', lispy: '(const "ctx")')).value == 'ctx', 'literal state');
  final encoded = {'layout': jsonEncode({'bloks_payload': jsonEncode({
    'data': jsonEncode([{'data': jsonEncode({'key': 'CAA_ACCOUNT_ACCESS_CONTEXT:aac', 'initial': 'ctx'})}]),
  })})};
  check(readCaaAccessContext(encoded).value == 'ctx', 'encoded state envelope');
  check(readCaaAccessContext({'payload': {'key': 'CAA_ACCOUNT_ACCESS_CONTEXT:aac', 'initial': 'ctx'}}).value == 'ctx', 'alternate envelope');
  final conflicting = home('first');
  ((conflicting['layout'] as Map)['bloks_payload']['data'] as List).add(
    {'data': {'key': 'CAA_ACCOUNT_ACCESS_CONTEXT:aac', 'initial': 'second'}});
  var rejected = false;
  try { readCaaAccessContext(conflicting); } on FormatException { rejected = true; }
  check(rejected, 'conflicting contexts accepted');

  for (final missing in ['aac', 'nonce', 'both', 'invalid_nonce']) {
    final pre = preflight(embeddedSession());
    if (missing == 'aac' || missing == 'both') pre[1] = (_, _) => ok({});
    if (missing == 'nonce' || missing == 'both') pre[2] = (_, _) => ok({});
    if (missing == 'invalid_nonce') pre[2] = (_, _) => ok({'challenge_nonce': {'private': 'not-a-nonce'}});
    final provider = ScriptedServer(pre);
    final failed = LoginClient(crypto: FakeCrypto(), send: provider.send,
        templates: templates, pause: (_) async {});
    await failed.login('test', 'pass');
    check(failed.stage == LoginStage.failed && provider.paths.length == 3,
        'credentials sent without preparation: $missing');
    final report = failed.diagnostic();
    final preparation = report['preparacao'] as Map;
    check(preparation['aac_presente'] == !(missing == 'aac' || missing == 'both'), 'AAC evidence');
    check(preparation['nonce_presente'] == (missing == 'aac'), 'nonce evidence');
    check(failed.failureKind != 'fluxo_login', 'ambiguous failure category');
    final serialized = jsonEncode(report);
    for (final secret in ['server-aac', 'not-a-nonce']) {
      check(!serialized.contains(secret), 'preparation value leaked');
    }
  }
  print('CAA preparation passed: large/encoded/literal state, ambiguity, missing AAC/nonce, no credential submission and redacted diagnostics.');
}
