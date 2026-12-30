// Driven by envarin-server/examples/lab/flutter_check.py with a fresh realm.
import 'dart:io';
import 'dart:convert';
import 'dart:math';
import 'package:envarin_crypto/account.dart';
import 'package:envarin_lab/connected/auth.dart';
import 'package:envarin_lab/connected/loopback.dart';
import 'package:envarin_lab/connected/workspace.dart';

void check(bool valid) {
  if (!valid) throw StateError('Unexpected integration result');
}

Future<void> main(List<String> args) async {
  final settings = Settings(args[0], args[1], args[2]);
  final login = await loopback(settings, (uri) async {
    stdout.writeln(uri);
  });
  var ws = ConnectedWorkspace(login);
  final rng = Random.secure();
  String phrase() =>
      base64Url.encode(List.generate(32, (_) => rng.nextInt(256)));
  final password = phrase(), root = phrase();
  try {
    final keys = await Account.open();
    final data = keys.create(password, root);
    keys.close();
    final registration = await ws.register('Flutter Lab', data['pin']);
    final member = (await ws.memberships()).single;
    check(
      member['id'] == registration['membership'] && member['owner'] == true,
    );
    await ws.select(member, data['bundle'], password, rootPassword: root);
    check((await ws.devices()).single['current'] == true);
    check(
      (await ws.members()).single['subject'] == (await ws.who())['subject'],
    );
    final project = await ws.createProject('Payments');
    final env = await ws.createEnvironment(project, 'Staging');
    final set = await ws.createSet(project, 'Shared');
    var head = await ws.head(project, set);
    final secret = phrase();
    await ws.edit(head, {
      'action': 'add',
      'kind': 'secret',
      'name': 'FLUTTER_PRIVATE_MARKER',
      'value': secret,
      'environment': env,
    }, '');
    try {
      await ws.edit(head, {'action': 'delete', 'entry': 'stale'}, '');
      throw StateError('Missing revision check');
    } on Failure catch (e) {
      check(e.status == 409);
    }
    ws.close();
    final flow = Login(settings, '${settings.web}/');
    stdout.writeln(flow.url);
    final fields = Uri.parse('?${stdin.readLineSync()!}').queryParametersAll;
    final resumed = Login.resume(settings, flow.save());
    ws = ConnectedWorkspace(await resumed.exchange(resumed.validate(fields)));
    await ws.select((await ws.memberships()).single, data['bundle'], password);
    check((await ws.projects()).single['id'] == project);
    check((await ws.environments(project)).single['id'] == env);
    check((await ws.sets(project)).single['id'] == set);
    head = await ws.head(project, set, revision: 2);
    check(!jsonEncode(head).contains(secret));
    final row = ws.view(head, env)['entries'].single;
    check(row['redacted'] == true && row['value'] == null);
    check(await ws.reveal(head, env, row['id']) == secret);
    await exerciseSharing(settings, ws, project, env, set, secret, phrase);
    await ws.edit(await ws.head(project, set, revision: 3), {
      'action': 'delete',
      'entry': row['id'],
    }, '');
    check(
      ws.view(await ws.head(project, set, revision: 4), env)['entries'].isEmpty,
    );
    await ws.revoke(ws.device!);
    try {
      await ws.select(member, data['bundle'], password);
      throw StateError('Revoked device accepted');
    } on Failure catch (e) {
      check(e.status == 403);
    }
    stdout.writeln('PASS');
  } finally {
    ws.close();
  }
}

Future<void> denied(Future<dynamic> action, int status) async {
  try {
    await action;
  } on Failure catch (e) {
    check(e.status == status);
    return;
  }
  throw StateError('Expected request to be rejected');
}

Future<void> exerciseSharing(
  Settings settings,
  ConnectedWorkspace owner,
  String project,
  String env,
  String set,
  String secret,
  String Function() phrase,
) async {
  Future<ConnectedWorkspace> login() async => ConnectedWorkspace(
    await loopback(settings, (uri) async => stdout.writeln(uri)),
  );
  final partner = await login();
  final recipient = await login();
  try {
    Future<Json> register(
      ConnectedWorkspace actor,
      String name, {
      String? join,
      bool personal = false,
    }) async {
      final device = phrase(), root = phrase();
      final engine = await Account.open();
      final vault = engine.create(device, root);
      engine.close();
      final r = await actor.register(
        name,
        vault['pin'],
        invitation: join,
        personal: personal,
      );
      final member = (await actor.memberships()).singleWhere(
        (r2) => r2['id'] == r['membership'],
      );
      await actor.select(member, vault['bundle'], device, rootPassword: root);
      return {'member': member, 'file': vault['bundle'], 'password': device};
    }

    await register(partner, 'Supplier');
    final subject = (await recipient.who())['subject'];
    await partner.invite(subject);
    final join = (await recipient.invitations()).single;
    final partnerDevice = await register(
      recipient,
      'External',
      join: join['id'],
    );
    final invitation = await owner.inviteRecipient(
      project,
      env,
      subject,
      organizationId: partner.organization,
    );
    check((await partner.accessList()).isEmpty);
    Future<Json> find(ConnectedWorkspace actor) async =>
        (await actor.accessList()).singleWhere((r) => r['id'] == invitation);
    await recipient.acceptAccess(await find(recipient));
    final incoming = await find(recipient);
    final code = recipient.review(await recipient.evidence(incoming));
    final accepted = await find(owner);
    await denied(owner.transition(accepted, 'verify', phrase()), 460);
    await denied(owner.transition(accepted, 'approve', code), 409);
    await denied(recipient.received(incoming), 403);
    for (final op in ['verify', 'approve', 'provision']) {
      await owner.transition(await find(owner), op, code);
    }
    await recipient.transition(await find(recipient), 'receive', code);
    final outgoing = await find(owner), active = await find(recipient);
    check(active['state'] == 'active' && outgoing['state'] == 'active');
    await denied(partner.received(active), 403);
    await denied(owner.received(active), 403);
    await denied(owner.share(outgoing, set, 2, {'secret.read'}, phrase()), 460);
    await owner.share(outgoing, set, 2, {'config.read'}, code);
    Future<Json> latest() async => (await recipient.received(active)).single;
    final limited = await latest();
    check((await recipient.readShared(active, limited))['entries'].isEmpty);
    await owner.share(outgoing, set, 2, {'secret.name'}, code);
    final names = await latest();
    final entry = (await recipient.readShared(active, names))['entries'].single;
    check(
      entry['name'] == 'FLUTTER_PRIVATE_MARKER' &&
          entry['value'] == null &&
          entry['redacted'] == null,
    );
    await denied(
      recipient.readShared(active, names, revealEntry: entry['id']),
      460,
    );
    await owner.share(outgoing, set, 2, {'secret.read'}, code);
    await denied(recipient.readShared(active, names), 409);
    final readable = await latest();
    final masked = await recipient.readShared(active, readable);
    check(
      masked['entries'].single['redacted'] == true &&
          !jsonEncode(masked).contains(secret),
    );
    check(
      (await recipient.readShared(
            active,
            readable,
            revealEntry: entry['id'],
          ))['value'] ==
          secret,
    );
    await owner.unshare(set, outgoing);
    check((await recipient.received(active)).isEmpty);
    await denied(recipient.readShared(active, readable), 403);
    await owner.share(outgoing, set, 2, {'secret.read'}, code);
    final personal = await register(recipient, 'Individual', personal: true);
    check((await recipient.accessList()).isEmpty);
    await denied(recipient.received(active), 403);
    final direct = await owner.inviteRecipient(project, env, subject);
    check((await recipient.accessList()).single['id'] == direct);
    check(personal['member']['organizationId'] == '');
    await recipient.select(
      partnerDevice['member'],
      partnerDevice['file'],
      partnerDevice['password'],
    );
    check((await recipient.accessList()).single['id'] == invitation);
    final before = await latest();
    await denied(recipient.readShared(active, before), 460);
    await denied(
      recipient.readShared(active, before, expectedCode: phrase()),
      460,
    );
    await recipient.readShared(active, before, expectedCode: code);
    await owner.edit(await owner.head(project, set, revision: 2), {
      'action': 'replace',
      'environment': env,
      'entry': entry['id'],
      'value': 'updated-test-value',
    }, '');
    check(
      (await latest())['stale'] == true &&
          (await owner.grants(set)).single['stale'] == true,
    );
    await denied(recipient.readShared(active, before), 409);
    await denied(owner.share(outgoing, set, 2, {'secret.read'}, code), 409);
    await owner.share(outgoing, set, 3, {'secret.read'}, code);
    final shared = await latest();
    check(
      (await recipient.readShared(
            active,
            shared,
            revealEntry: entry['id'],
          ))['value'] ==
          'updated-test-value',
    );
    await owner.revokeAccess(outgoing);
    await denied(recipient.received(active), 403);
    await denied(recipient.readShared(active, shared), 403);
  } finally {
    partner.close();
    recipient.close();
  }
}
