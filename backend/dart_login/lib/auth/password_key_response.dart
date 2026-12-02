import 'http_transport.dart';

// instagrapi PasswordMixin.password_publickeys() reads these public headers
// from the first launcher response, including a 401 response. This exception
// belongs only to the pre-login key lookup; it never authenticates a session.
bool hasPasswordKeyHeaders(WireReply reply) {
  final public = reply.headers['ig-set-password-encryption-pub-key'];
  final rawId = reply.headers['ig-set-password-encryption-key-id'];
  final id = rawId != null && RegExp(r'^[0-9]{1,3}$').hasMatch(rawId)
      ? int.tryParse(rawId) : null;
  return public != null && public.trim().isNotEmpty && public.length <= 16384 &&
      id != null && id >= 0 && id <= 255;
}

String passwordKeyProviderMessage(WireReply reply) {
  if (!reply.isJsonObject) return 'resposta_sem_json';
  final message = reply.data['message'];
  if (message is! String) return 'indisponivel';
  final text = message.trim().toLowerCase();
  if (text.startsWith('please wait a few minutes') ||
      text.startsWith('aguarde alguns minutos')) return 'aguardar_alguns_minutos';
  if (const {'login_required', 'checkpoint_required', 'challenge_required'}.contains(text)) {
    return text;
  }
  return 'outra_mensagem';
}

Map<String, dynamic> passwordKeyDiagnostic(WireReply reply) {
  final retry = reply.headers['retry-after'];
  final seconds = retry != null && RegExp(r'^[0-9]{1,8}$').hasMatch(retry)
      ? int.parse(retry) : null;
  return {
    'http': reply.status,
    'identificador_recebido': (reply.headers['ig-set-password-encryption-key-id'] ?? '').isNotEmpty,
    'chave_publica_recebida': (reply.headers['ig-set-password-encryption-pub-key'] ?? '').isNotEmpty,
    'cabecalhos_completos': hasPasswordKeyHeaders(reply),
    'mensagem_provedor': passwordKeyProviderMessage(reply),
    'aguardar_segundos': seconds,
    // This concerns the public-key request itself, before encrypting a password.
    'senha_enviada_na_consulta': false,
    'codigo_2fa_enviado_na_consulta': false,
  };
}
