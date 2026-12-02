part of 'login_client.dart';

typedef SendBinaryRequest =
    Future<WireReply> Function(
      String host,
      String path,
      List<int> bytes,
      Map<String, String> headers,
    );

class AccountPhoto {
  final List<int> bytes;
  final int width, height;
  AccountPhoto({
    required this.bytes,
    required this.width,
    required this.height,
  });
  void validate({bool profile = false}) {
    if (bytes.length < 4 ||
        bytes.length > 15 * 1024 * 1024 ||
        bytes[0] != 0xff ||
        bytes[1] != 0xd8 ||
        width <= 0 ||
        height <= 0 ||
        width > 1080 ||
        height > 1080) {
      throw LoginFailure('Selecione uma foto JPEG válida de até 1080 pixels.');
    }
    final ratio = width / height;
    if (profile ? width != height : ratio < .8 || ratio > 1.92) {
      throw LoginFailure(
        profile
            ? 'A foto de perfil precisa ser quadrada.'
            : 'Use uma foto com proporção entre 4:5 e 1,91:1.',
      );
    }
  }
}

// Authenticated actions only. No login, account creation, timers or retry loops.
class AccountActionsClient extends LoginClient {
  final SendBinaryRequest sendBinary;
  final DateTime Function() now;
  AccountActionsClient({
    required super.crypto,
    required super.send,
    required this.sendBinary,
    super.onCheckpoint,
    super.onChange,
    DateTime Function()? now,
  }) : now = now ?? DateTime.now,
       super(templates: const {});

  static String mediaPk(String input, {bool story = false}) {
    var value = input.trim();
    if (value.startsWith('http')) {
      final uri = Uri.tryParse(value);
      if (uri == null ||
          uri.scheme != 'https' ||
          uri.userInfo.isNotEmpty ||
          !{'instagram.com', 'www.instagram.com'}.contains(uri.host) ||
          uri.port != 443) {
        throw LoginFailure('Informe um link HTTPS do Instagram.');
      }
      final parts = uri.pathSegments.where((s) => s.isNotEmpty).toList();
      if (story && parts.length == 3 && parts[0] == 'stories') {
        value = parts[2];
      } else if (!story &&
          parts.length == 2 &&
          {'reel', 'reels', 'p'}.contains(parts[0])) {
        const alphabet =
            'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
        var id = BigInt.zero;
        if (!RegExp(r'^[A-Za-z0-9_-]{1,14}$').hasMatch(parts[1])) {
          throw LoginFailure('O código do Reel é inválido.');
        }
        for (final code in parts[1].split('')) {
          id = id * BigInt.from(64) + BigInt.from(alphabet.indexOf(code));
        }
        value = id.toString();
      } else {
        throw LoginFailure(
          story
              ? 'Informe o link de um Story específico.'
              : 'Informe o link de um Reel.',
        );
      }
    }
    if (!RegExp(r'^[1-9][0-9]{0,29}(?:_[1-9][0-9]{0,29})?$').hasMatch(value)) {
      throw LoginFailure('Informe o ID numérico ou o link desta mídia.');
    }
    return value.split('_').first;
  }

  Future<T> _action<T>(Future<T> Function() action) async {
    if (_busy) throw LoginFailure('Aguarde a operação atual.');
    if (retrySeconds > 0)
      throw LoginFailure(
        'Aguarde $retrySeconds segundos, conforme o Instagram.',
      );
    if (!RegExp(r'^[1-9][0-9]{0,29}$').hasMatch(userId) || _session.isEmpty) {
      throw LoginFailure('Entre na conta antes de usar esta função.');
    }
    _busy = true;
    _notify();
    try {
      if (_identity.isEmpty) _identity = await crypto.identity();
      if (_pigeon.isEmpty) _pigeon = 'UFS-${_uuid()}-1';
      if (_auth.isEmpty) {
        _auth =
            'Bearer IGT:2:${base64Encode(utf8.encode(jsonEncode({'ds_user_id': userId, 'sessionid': _session})))}';
      }
      return await action();
    } finally {
      try {
        await _checkpoint();
      } finally {
        _busy = false;
        _notify();
      }
    }
  }

  Map<String, dynamic> _defaultData() => {
    '_uid': userId,
    '_uuid': _identity['uuid'],
    'device_id': _identity['android'],
    if (_csrf.isNotEmpty) '_csrftoken': _csrf,
  };

  Future<Map<String, dynamic>> _post(
    String route,
    Map<String, dynamic> data, {
    String apiVersion = 'v1',
    bool signed = true,
  }) async {
    final payload = {..._defaultData(), ...data};
    final fields = signed
        ? {'signed_body': 'SIGNATURE.${jsonEncode(payload)}'}
        : payload.map((k, v) => MapEntry(k, v.toString()));
    final reply = await _request(
      route,
      fields,
      apiVersion: apiVersion,
      extra: {if (_csrf.isNotEmpty) 'X-CSRFToken': _csrf},
    );
    if (reply.data['status'] != 'ok') {
      throw LoginFailure(
        'O Instagram não confirmou a operação. Confira a conta antes de repetir.',
      );
    }
    return reply.data;
  }

  Future<Map<String, dynamic>> _profile() async {
    final reply = await _request('accounts/current_user/?edit=true', {});
    final user = reply.data['user'];
    if (reply.data['status'] != 'ok' ||
        user is! Map ||
        user['pk']?.toString() != userId) {
      throw LoginFailure(
        'A sessão não confirmou a mesma conta. Entre novamente.',
      );
    }
    return Map<String, dynamic>.from(user);
  }

  Future<Map<String, dynamic>> currentProfile() => _action(_profile);

  Future<void> setBiography(String biography) => _action(() async {
    if (biography.runes.length > 150 || biography.contains('\u0000')) {
      throw LoginFailure('A biografia deve ter até 150 caracteres.');
    }
    await _profile();
    await _post('accounts/set_biography/', {
      'raw_text': biography,
      'logged_in_uids': jsonEncode([userId]),
    });
  });

  Future<String> _upload(AccountPhoto photo) async {
    final id = now().millisecondsSinceEpoch.toString();
    final name = '${id}_0_${1000000000 + Random.secure().nextInt(1000000000)}';
    final params = {
      'upload_id': id,
      'media_type': '1',
      'xsharing_user_ids': '[]',
      'retry_context': jsonEncode({
        'num_step_auto_retry': 0,
        'num_reupload': 0,
        'num_step_manual_retry': 0,
      }),
      'image_compression': jsonEncode({
        'lib_name': 'moz',
        'lib_version': '3.1.m',
        'quality': '90',
      }),
    };
    final reply = await sendBinary(
      'i.instagram.com',
      '/rupload_igphoto/$name',
      photo.bytes,
      _requestHeaders({
        'X-Instagram-Rupload-Params': jsonEncode(params),
        'X_FB_PHOTO_WATERFALL_ID': _uuid(),
        'X-Entity-Type': 'image/jpeg',
        'X-Entity-Name': name,
        'X-Entity-Length': photo.bytes.length.toString(),
        'Offset': '0',
        'Content-Type': 'application/octet-stream',
        if (_csrf.isNotEmpty) 'X-CSRFToken': _csrf,
      }),
    );
    if (reply.status == 429) {
      final seconds = int.tryParse(reply.headers['retry-after'] ?? '');
      if (seconds != null && seconds > 0)
        retryAt = now().add(Duration(seconds: seconds));
    }
    if (reply.status < 200 ||
        reply.status >= 300 ||
        !reply.isJsonObject ||
        reply.data['status'] != 'ok' ||
        reply.data['upload_id']?.toString() != id) {
      throw LoginFailure(
        'O Instagram não confirmou o upload (HTTP ${reply.status}). Nenhuma foto foi reenviada.',
      );
    }
    return id;
  }

  Future<Map<String, dynamic>> publishPhoto(
    AccountPhoto photo, {
    String caption = '',
  }) => _action(() async {
    photo.validate();
    if (caption.runes.length > 2200)
      throw LoginFailure('A legenda deve ter até 2.200 caracteres.');
    await _profile();
    final id = await _upload(photo);
    final data = await _post('media/configure/', {
      'upload_id': id,
      'caption': caption,
      'source_type': '4',
      'media_folder': 'Camera',
      'timezone_offset': '-10800',
      'multi_sharing': '1',
      'device': {
        'manufacturer': 'Google',
        'model': 'Pixel 8 Pro',
        'android_version': 34,
        'android_release': '14',
      },
      'edits': {
        'crop_original_size': [photo.width.toDouble(), photo.height.toDouble()],
        'crop_center': [0.0, 0.0],
        'crop_zoom': 1.0,
      },
      'extra': {'source_width': photo.width, 'source_height': photo.height},
    });
    final media = data['media'];
    if (media is! Map || media['id'] == null)
      throw LoginFailure(
        'A publicação não retornou um ID. Confira o perfil antes de repetir.',
      );
    return Map<String, dynamic>.from(media);
  });

  Future<void> changeProfilePhoto(AccountPhoto photo) => _action(() async {
    photo.validate(profile: true);
    await _profile();
    final id = await _upload(photo);
    final data = await _post('accounts/change_profile_picture/', {
      'upload_id': id,
      'use_fbuploader': true,
    });
    final user = data['user'];
    if (user is! Map || user['pk']?.toString() != userId) {
      throw LoginFailure(
        'A alteração não confirmou a mesma conta. Confira o perfil.',
      );
    }
  });

  Future<void> markReelSeen(String reel) => _action(() async {
    final id = mediaPk(reel);
    await _post('clips/write_seen_state/', {
      'impressions': jsonEncode([id]),
      'blend_impressions': '[]',
    }, signed: false);
  });

  Future<void> markStorySeen(String story) => _action(() async {
    final pk = mediaPk(story, story: true);
    final reply = await _request('media/$pk/info/', {});
    final items = reply.data['items'];
    if (reply.data['status'] != 'ok' ||
        items is! List ||
        items.length != 1 ||
        items.first is! Map) {
      throw LoginFailure(
        'O Instagram não retornou este Story. Confira se ele ainda está disponível.',
      );
    }
    final item = items.first as Map;
    final user = item['user'];
    final author = user is Map ? user['pk']?.toString() ?? '' : '';
    if (item['pk']?.toString() != pk ||
        !RegExp(r'^[1-9][0-9]{0,29}$').hasMatch(author)) {
      throw LoginFailure('O Story não confirmou seu ID e autor.');
    }
    final stamp = now().millisecondsSinceEpoch ~/ 1000;
    // A seen marker only: no invented playback duration or progress events.
    await _post('media/seen/?reel=1&live_vod=0', {
      'container_module': 'reel_feed_timeline',
      'reels': {
        '${pk}_${author}_$author': ['${stamp}_$stamp'],
      },
      'reel_media_skipped': {},
      'live_vods': {},
      'live_vods_skipped': {},
      'nuxes': {},
      'nuxes_skipped': {},
    }, apiVersion: 'v2');
  });
}
