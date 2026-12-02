import 'dart:convert';
import 'dart:io';
import '../lib/auth/login_client.dart';
import '../lib/auth/password_key_response.dart';
import 'test_login.dart' show FakeCrypto, ScriptedServer, preflight, embeddedSession, check;

const keyHeaders = {'ig-set-password-encryption-pub-key': 'key',
  'ig-set-password-encryption-key-id': '1'};

class CountingCrypto extends FakeCrypto {
  int encryptions = 0;
  @override
  Future<String> encrypt(String password, String publicKey, String keyId) async {
    encryptions++;
    check(publicKey == 'key' && keyId == '1', 'key headers changed');
    return super.encrypt(password, publicKey, keyId);
  }
}

Future<void> main() async {
  final templates = jsonDecode(File('assets/login_payloads.json').readAsStringSync()) as Map<String, dynamic>;
  for (final reply in [
    WireReply(401, {'status': 'fail', 'message': 'login_required'}, keyHeaders),
    WireReply(401, {}, keyHeaders, false),
    WireReply(200, {}, keyHeaders, false),
  ]) {
    final replies = preflight(embeddedSession());
    replies[4] = (_, _) => reply;
    final server = ScriptedServer(replies);
    final crypto = CountingCrypto();
    final client = LoginClient(crypto: crypto, send: server.send,
      templates: templates, pause: (_) async {});
    await client.login('test', 'pass');
    check(client.stage == LoginStage.success, 'public key not accepted: ${client.message}');
    check(crypto.encryptions == 1 && server.paths.length == 6, 'key/login request repeated');
    check(server.paths.where((p) => p.contains('launcher/sync')).length == 1, 'launcher repeated');
    final diag = client.diagnostic()['chave_senha'] as Map;
    check(diag['cabecalhos_completos'] == true, 'key evidence missing');
    check(diag['chave_recebida_com_http_401'] == (reply.status == 401), '401 evidence incorrect');
  }

  for (final reply in [
    WireReply(401, {'message': 'Please wait a few minutes before you try again.'}),
    WireReply(401, {}, {'ig-set-password-encryption-pub-key': 'key'}),
    WireReply(401, {}, {'ig-set-password-encryption-key-id': '1'}),
    WireReply(401, {}, {...keyHeaders, 'ig-set-password-encryption-key-id': '256'}),
    WireReply(401, {}, {...keyHeaders, 'ig-set-password-encryption-key-id': '0x1'}),
    WireReply(401, {}, {...keyHeaders, 'ig-set-password-encryption-pub-key': ' '}),
    WireReply(403, {}, keyHeaders),
    WireReply(429, {}, {...keyHeaders, 'retry-after': '60'}),
  ]) {
    final replies = preflight(embeddedSession());
    replies[4] = (_, _) => reply;
    final server = ScriptedServer(replies);
    final crypto = CountingCrypto();
    final client = LoginClient(crypto: crypto, send: server.send,
      templates: templates, pause: (_) async {});
    await client.login('test', 'pass');
    check(client.stage == LoginStage.failed, 'refused key request accepted');
    check(crypto.encryptions == 0 && server.paths.length == 5,
      'credentials sent or key request repeated after refusal');
  }

  // The exception never applies to authenticated API calls or login responses.
  final refusedLogin = preflight({'status': 'fail'});
  refusedLogin[5] = (_, _) => WireReply(401, {'message': 'login_required'}, keyHeaders);
  final server = ScriptedServer(refusedLogin);
  final client = LoginClient(crypto: CountingCrypto(), send: server.send,
      templates: templates, pause: (_) async {});
  await client.login('test', 'pass');
  check(client.stage == LoginStage.failed && client.failureKind == 'http_401', '401 outside launcher was accepted');

  final sensitive = WireReply(401, {'message': 'private synthetic-token'},
      {...keyHeaders, 'set-cookie': 'sessionid=synthetic-session', 'retry-after': '60'});
  final diag = passwordKeyDiagnostic(sensitive);
  check(diag['mensagem_provedor'] == 'outra_mensagem' && diag['aguardar_segundos'] == 60, 'safe refusal metadata');
  for (final hidden in ['synthetic-token', 'synthetic-session', 'ig-set-password', 'private']) {
    check(!jsonEncode(diag).contains(hidden), 'raw provider value exported');
  }
  check(passwordKeyProviderMessage(WireReply(401,
    {'message': 'Aguarde alguns minutos antes de tentar novamente.'})) == 'aguardar_alguns_minutos', 'Portuguese pause ignored');
  print('Password-key tests passed: 401 public headers, incomplete keys, no retries, 403/429, refusal metadata and endpoint isolation.');
}
