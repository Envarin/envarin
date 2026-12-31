// Driven by envarin-server/examples/lab/flutter_check.py with a fresh realm.
import 'dart:io';
import 'package:envarin_lab/connected/import_preview.dart';
import 'package:envarin_crypto/native_export.dart';
import 'dart:convert';
import 'dart:math';
import 'package:envarin_crypto/account.dart';
import 'package:envarin_crypto/lease_profile.dart';
import 'package:envarin_lab/connected/auth.dart';
import 'package:envarin_lab/connected/loopback.dart';
import 'package:envarin_lab/connected/workspace.dart';

void check(bool valid) {
  if (!valid) throw StateError('Unexpected integration result');
}

Future<void> main(List<String> args) async {
  if (args.first == '--device-plan') {
    final settings = Settings(args[1], args[2], args[3]);
    final config = parseOperatorFile(stdin.readLineSync()!);
    final device = DevicePlan.create(config, settings);
    final reopened = DevicePlan.parse(utf8.encode(device.file), settings);
    check(reopened.digest == device.digest && reopened.pinFile);
    stdout.writeln(
      jsonEncode({'files': reopened.files, 'digest': reopened.digest}),
    );
    return;
  }
  if (args.first == '--federation-plan') {
    final plan = FederationPlan('https://id.example.invalid/realms/envarin', [
      FederatedClient(
        'kubernetes',
        'cluster',
        'lab-leased',
        'system:serviceaccount:default:worker',
        issuer: 'https://lab.invalid',
        jwks: 'https://lab.invalid/openid/v1/jwks',
      ),
      FederatedClient(
        'github',
        'actions',
        'lab-schema',
        'repo:example/service:ref:refs/heads/main',
      ),
    ]);
    stdout.writeln(prettyIdentity(plan.export()));
    return;
  }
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
    final setup = FirstProjectPlan('Payments', 'Shared', [
      'Staging',
    ], 'Staging');
    Future<dynamic> invalidSetup(List<String> labels) => ws.api.request(
      'POST',
      '/v1/sets/first-project/${ws.organization}',
      relationship: ws.relationship,
      data: {
        'project': ws.device,
        'set': ws.relationship,
        'name': 'Rollback test',
        'environments': labels,
        'packet': <String, dynamic>{},
      },
    );
    await denied(invalidSetup(['Test', 'test']), 400);
    await denied(invalidSetup(['Test']), 400);
    check((await ws.projects()).isEmpty);
    final initial = await ws.firstProject(setup);
    final project = initial.project,
        env = initial.environments['Staging']!,
        set = initial.set;
    await denied(ws.firstProject(setup), 409);
    check((await ws.projects()).single['name'] == 'Payments');
    check(
      ws.view(await ws.head(project, set, revision: 1), env)['title'] ==
          'Shared',
    );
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
    await ws.select(member, data['bundle'], password);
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
      return {
        'member': member,
        'file': vault['bundle'],
        'password': device,
        'root': root,
      };
    }

    final original = await register(partner, 'Supplier');
    final subject = (await recipient.who())['subject'];
    await partner.invite(subject);
    final join = (await recipient.invitations()).single;
    final partnerDevice = await register(
      recipient,
      'External',
      join: join['id'],
    );
    await denied(
      recipient.api.request(
        'POST',
        '/v1/sets/first-project/${partner.organization}',
        relationship: recipient.relationship,
        data: {
          'project': recipient.device,
          'set': recipient.relationship,
          'name': 'Denied',
          'environments': ['Test'],
          'packet': <String, dynamic>{},
        },
      ),
      403,
    );
    check((await partner.projects()).isEmpty);
    final invitation = await owner.inviteRecipient(
      project,
      env,
      subject,
      organizationId: partner.organization,
    );
    check((await partner.accessList()).isEmpty);
    Future<Json> find(ConnectedWorkspace actor) async =>
        (await actor.accessList()).singleWhere((r) => r['id'] == invitation);
    await recipient.nameDevice('Deployment laptop');
    await recipient.acceptAccess(await find(recipient));
    await owner.alias(invitation, 'Operations team');
    final contact = (await owner.contacts()).single;
    check(
      contact['recipient_name'] == 'External' &&
          contact['organization_alias'] == 'Operations team',
    );
    check((await find(owner))['device_name'] == 'Deployment laptop');
    check((await find(recipient))['organization_alias'] == null);
    await denied(recipient.alias(invitation, 'Spoof'), 403);
    await denied(recipient.distribution.settings(project, env), 403);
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
    final queue = await owner.reviewQueue(env);
    check(
      queue.targets.any((r) => r.category == 'user' && r.title == 'External'),
    );
    check(
      queue.targets.any(
        (r) => r.category == 'organization' && r.title == 'Supplier',
      ),
    );
    await denied(recipient.reviewQueue(env), 403);
    await denied(recipient.reviewHistory(env), 403);
    await denied(recipient.processReviews(env), 403);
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
      (await latest())['stale'] == false &&
          (await owner.grants(set)).single['revision'] == 3,
    );
    await denied(recipient.readShared(active, before), 409);
    await denied(owner.share(outgoing, set, 2, {'secret.read'}, code), 409);

    final shared = await latest();
    check(
      (await recipient.readShared(
            active,
            shared,
            revealEntry: entry['id'],
          ))['value'] ==
          'updated-test-value',
    );
    await exerciseDistribution(
      owner,
      recipient,
      project,
      env,
      outgoing,
      active,
      code,
    );
    await exerciseAgent(owner, recipient, project, env, outgoing, active, code);
    await exerciseRecertification(owner, recipient, env, active, direct);
    await denied(owner.revokeAccess(outgoing), 409);
    final replacement = await owner.inviteRecipient(
      project,
      await owner.createEnvironment(project, "Review isolation"),
      subject,
      organizationId: partner.organization,
    );
    await owner.revokeAccess({'id': replacement});
    await denied(recipient.received(active), 403);
    await denied(recipient.readShared(active, shared), 403);
    await exerciseExchange(
      owner,
      partner,
      recipient,
      subject,
      partner.organization,
      phrase(),
    );
    final successor = await register(recipient, 'New supplier');
    await exerciseRecovery(
      partner,
      original,
      owner,
      recipient,
      personal,
      successor,
      phrase,
    );
    final holder = await register(partner, 'Continuity Lab');
    Future<Json> joinCustodian(
      ConnectedWorkspace custodian,
      String name,
    ) async {
      await partner.invite((await custodian.who())['subject']);
      final invitation = (await custodian.invitations()).singleWhere(
        (r) => r['display_name'] == 'Continuity Lab',
      );
      return register(custodian, name, join: invitation['id']);
    }

    await joinCustodian(owner, 'Custodian One');
    final voter = await joinCustodian(recipient, 'Custodian Two');
    await continuousCheck(partner, holder, owner, recipient, phrase, voter);
  } finally {
    partner.close();
    recipient.close();
  }
}

Future<void> continuousCheck(
  ConnectedWorkspace ws,
  Json holder,
  ConnectedWorkspace first,
  ConnectedWorkspace second,
  String Function() phrase,
  Json voter,
) async {
  final project = await ws.createProject('Protected');
  Future<void> cli(Json user, {String? nonce, String? owner}) async {
    final child = await Process.start(Platform.resolvedExecutable, [
      'run',
      'test/coverage_lab.dart',
      Platform.environment['LAB_ISSUER']!,
      ws.api.origin.toString(),
    ], workingDirectory: '../cli');
    child.stderr.listen(stderr.add);
    final output = child.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter());
    child.stdin.writeln(
      jsonEncode({
        'membership': user['member']['id'],
        'password': user['password'],
        'project': project,
        'nonce': nonce,
        'owner': owner,
        'bundle': jsonDecode(user['file'])..remove('root'),
      }),
    );
    await child.stdin.close();
    await for (final url in output) {
      stdout.writeln(url);
    }
    check(await child.exitCode == 0);
  }

  final prod = await ws.createEnvironment(project, 'Production');
  final test = await ws.createEnvironment(project, 'Testing');
  final set = await ws.createSet(project, 'Main');
  final password = phrase(), root = holder['root'] as String;
  final member = holder['member'] as Json;
  Future<String> pin(ConnectedWorkspace actor) async =>
      (await actor.devices()).singleWhere((d) => d['current'])['fingerprint'];
  final a = await pin(first), b = await pin(second), owner = await pin(ws);
  final plan = await ws.prepareCoverage(
    project,
    {
      test: (required: 1, pins: [a]),
      prod: (required: 2, pins: [a, b]),
    },
    holder['file'],
    root,
    password,
  );
  await ws.activateCoverage(plan);
  await denied(ws.activateCoverage(plan), 412);
  Future<Json> current() => ws.continuityStatus(project, member);
  Future<Json> head() => ws.head(project, set);
  final initial = (await current())['capsule']['transfer']['successor'];
  final unprotected = await ws.distribution.local({
    'action': 'save',
    'project': project,
    'environment': prod,
    'version': 1,
    'policy': (await ws.distribution.settings(project, prod))['rules'],
  });
  await denied(
    ws.api.request(
      'PUT',
      '/v1/sets/distribution/$prod',
      relationship: ws.relationship,
      data: unprotected,
    ),
    412,
  );
  check((await ws.distribution.settings(project, prod))['version'] == 0);
  check((await current())['capsule']['transfer']['successor'] == initial);
  final secret = phrase();
  await ws.edit(await head(), {
    'action': 'add',
    'kind': 'secret',
    'name': 'COVERED',
    'value': secret,
    'environment': prod,
  }, '');
  check((await current())['capsule']['transfer']['successor'] != initial);
  await cli(holder);
  check(
    (await ws.sets(project)).length == 2 &&
        (await current())['schedule']['days'] == 7,
  );
  await denied(ws.scheduleExercises(project, 366), 400);
  await denied(first.scheduleExercises(project, 7), 403);
  final settings = await ws.distribution.settings(project, prod);
  await ws.distribution.save(project, prod, settings);
  check(!jsonEncode(await current()).contains(secret));
  await denied(ws.createEnvironment(project, 'Uncovered'), 412);
  Future<Json> assist(ConnectedWorkspace actor) async {
    final request = (await actor.pendingRecovery()).singleWhere(
      (r) => r['id'] == project,
    );
    await denied(actor.contribution(project, request, phrase()), 489);
    final vote = await actor.contribution(project, request, owner);
    await actor.submitContribution(project, vote);
    return vote;
  }

  await ws.scheduleExercises(project, 30, startNow: true);
  final scheduled = (await current())['challenge']['nonce'] as String;
  await ws.scheduleExercises(project, 30, startNow: true);
  check((await current())['challenge']['nonce'] == scheduled);
  final vote = await assist(first);
  await denied(first.submitContribution(project, vote), 412);
  final status = QuorumStatus.from(await current());
  check(
    status[test]!.approved == 1 &&
        status[prod]!.approved == 1 &&
        status[prod]!.required == 2,
  );
  await denied(
    ws.finishQuorum(member, plan.card, password, root, 'exercise'),
    412,
  );
  await cli(voter, nonce: scheduled, owner: owner);
  check(
    await ws.finishQuorum(member, plan.card, password, root, 'exercise') ==
        null,
  );
  check(
    (await current())['exercise']['successor'] ==
        (await current())['capsule']['transfer']['successor'],
  );
  check((await head())['revision'] == 2 && (await ws.devices()).length == 1);
  final exercised = await current();
  final receipt = exercised['exercise'] as Json;
  check(
    exercised['schedule']['due'] >
        DateTime.now().millisecondsSinceEpoch ~/ 1000 + 29 * 86400,
  );
  final grant = await ws.api.request(
    'POST',
    '/v1/audit/$project/readers',
    relationship: ws.relationship,
    data: {
      'client': 'lab-witness',
      'subject': '00000000-0000-4000-8000-000000000008',
    },
  );
  check(
    (await ws.auditHistory(
      project,
    )).exerciseEvidence(receipt).contains('awaiting'),
  );
  stdout.writeln(
    jsonEncode({
      'project': project,
      'head': grant['anchor'],
      'exercise': scheduled,
    }),
  );
  final response = jsonDecode(stdin.readLineSync()!);
  final archive = await File(response['path']).readAsString();
  final witnessed = ws.attachWitness(
    await ws.auditHistory(project),
    archive,
    response['pin'],
  );
  check(
    witnessed.exerciseEvidence(receipt).contains('independently witnessed'),
  );
  await denied(
    Future.sync(() => witnessed.exerciseEvidence({...receipt, 'expires': '0'})),
    471,
  );
  check(!archive.contains(secret) && !archive.contains('COVERED'));
  await ws.scheduleExercises(project, 0);
  check(((await current())['schedule'] as Json).isEmpty);
  await ws.requestQuorum(project, member, 'replace');
  await assist(first);
  final extra = ws.protectedEnvironment('Integration');
  final updated = await ws.prepareCoverage(
    project,
    {
      test: (required: 1, pins: [a]),
      prod: (required: 2, pins: [a, b]),
      extra['id'] as String: (required: 1, pins: [a, b]),
    },
    holder['file'],
    root,
    password,
    environment: extra,
  );
  await denied(ws.activateCoverage(updated), 412);
  check((await ws.environments(project)).length == 2);
  await assist(second);
  await ws.activateCoverage(updated);
  check((await ws.environments(project)).length == 3);
  final changed = await current();
  check(
    changed['exercise']['successor'] !=
        changed['capsule']['transfer']['successor'],
  );
  await ws.requestQuorum(project, member, 'exercise');
  final obsolete = await assist(first);
  await ws.distribution.save(
    project,
    prod,
    await ws.distribution.settings(project, prod),
  );
  check(((await current())['challenge'] as Json).isEmpty);
  await ws.revoke(ws.device!);
  await ws.requestQuorum(project, member, 'restore');
  await denied(first.submitContribution(project, obsolete), 403);
  await denied(first.submitContribution(project, vote), 403);
  await assist(first);
  await assist(second);
  await denied(
    ws.finishQuorum(member, plan.card, password, root, 'restore'),
    489,
  );
  final replacement = await ws.finishQuorum(
    member,
    updated.card,
    password,
    root,
    'restore',
  );
  final approved = await ws.planRecovery(member, replacement!, password, root);
  await ws.restoreProject(approved);
  final restored = await head();
  check(
    restored['revision'] == 3 &&
        await ws.reveal(
              restored,
              prod,
              ws.view(restored, prod)['entries'].single['id'],
            ) ==
            secret,
  );
  await denied(ws.createSet(project, 'Missing cover'), 412);
  check((await ws.sets(project)).length == 2);
  final fresh = await ws.prepareCoverage(
    project,
    {
      test: (required: 1, pins: [a]),
      prod: (required: 2, pins: [a, b]),
      extra['id'] as String: (required: 1, pins: [a]),
    },
    replacement.file,
    root,
    password,
  );
  await ws.activateCoverage(fresh);
  await second.revoke(second.device!);
  check(
    QuorumStatus.from(await current())[prod]!.health == 'Insufficient quorum',
  );
  await denied(ws.createSet(project, 'Unavailable custodian'), 412);
  check((await ws.sets(project)).length == 2);
}

Future<void> exerciseRecovery(
  ConnectedWorkspace customer,
  Json original,
  ConnectedWorkspace supplier,
  ConnectedWorkspace reader,
  Json direct,
  Json successor,
  String Function() phrase,
) async {
  final project = await customer.createProject('Continuity');
  final env = await customer.createEnvironment(project, 'Production');
  final set = await customer.createSet(project, 'Service');
  final other = await customer.createSet(project, 'Common');
  final subject = (await reader.who())['subject'];
  final provider = (await supplier.who())['subject'];
  final newOrg = reader.organization;
  final oldOrg = supplier.organization;
  final secret = phrase(), password = phrase();
  final member = original['member'] as Json;
  final root = original['root'] as String;
  Future<Json> current() => customer.head(project, set);
  Future<Json> issue(int k, int n) =>
      customer.recoveryKit(project, original['file'], root, password, k, n);
  final stale = await issue(1, 1);
  final oldKit = await RecoveredDevice.open(member, stale['archive'], [
    stale['parts'][0],
  ]);
  await customer.edit(await current(), {
    'action': 'add',
    'kind': 'secret',
    'name': 'RECOVERY_MARKER',
    'value': secret,
    'environment': env,
  }, '');
  await denied(customer.checkKit(oldKit), 484);
  final settings = await customer.distribution.settings(project, env);
  settings['rules']['environment']['new_secrets'] = false;
  await customer.distribution.save(project, env, settings);

  Future<Json> find(ConnectedWorkspace actor, String invite) async =>
      (await actor.accessList()).singleWhere((r) => r['id'] == invite);
  Future<Json> provision(ConnectedWorkspace actor, String invite) async {
    await actor.acceptAccess(await find(actor, invite));
    final code = actor.review(await actor.evidence(await find(actor, invite)));
    for (final step in ['verify', 'approve', 'provision']) {
      await customer.transition(await find(customer, invite), step, code);
    }
    await actor.transition(await find(actor, invite), 'receive', code);
    final active = await find(actor, invite);
    check((await actor.received(active)).isEmpty);
    await customer.share(
      await find(customer, invite),
      set,
      (await current())['revision'],
      {'secret.name'},
      code,
    );
    return active;
  }

  Future<void> read(Json route) async {
    final grant = (await reader.received(route)).single;
    final row = (await reader.readShared(route, grant))['entries'].single;
    check(row['name'] == 'RECOVERY_MARKER' && row['value'] == null);
  }

  final outgoing = await provision(
    supplier,
    await customer.inviteRecipient(
      project,
      env,
      provider,
      organizationId: oldOrg,
    ),
  );
  final pending = await customer.inviteRecipient(
    project,
    env,
    subject,
    organizationId: oldOrg,
  );
  await reader.select(direct['member'], direct['file'], direct['password']);
  final route = await provision(
    reader,
    await customer.inviteRecipient(project, env, subject),
  );
  await denied(
    customer.inviteRecipient(
      project,
      env,
      provider,
      organizationId: oldOrg,
      replaceSupplier: oldOrg,
    ),
    400,
  );
  check((await supplier.received(outgoing)).length == 1);
  final replacement = await customer.inviteRecipient(
    project,
    env,
    subject,
    organizationId: newOrg,
    replaceSupplier: oldOrg,
  );
  check((await find(customer, pending))['state'] == 'revoked');
  await denied(supplier.received(outgoing), 403);
  await read(route);
  await reader.select(
    successor['member'],
    successor['file'],
    successor['password'],
  );
  await read(await provision(reader, replacement));
  final kit = await issue(2, 3);
  check(!jsonEncode(kit).contains(secret));
  customer.lock();
  final parts = [kit['parts'][0] as Json, kit['parts'][2] as Json];
  await denied(
    RecoveredDevice.open(successor['member'], kit['archive'], parts),
    403,
  );
  final recovered = await RecoveredDevice.open(member, kit['archive'], parts);
  await denied(customer.planRecovery(member, oldKit, password, root), 409);
  await customer.planRecovery(member, recovered, password, root);
  customer.lock();
  final plan = await customer.planRecovery(member, recovered, password, root);
  check(plan.summary['sets'] == 2 && plan.summary['retireDevice'] == true);
  final account = await Account.open();
  final transfer =
      account.openRecovery(kit['archive'], parts)['transfer'] as Json;
  account.close();
  Future<dynamic> submit(Json change) => customer.api.request(
    'POST',
    '/v1/sets/recovery/$project/restore',
    relationship: customer.relationship,
    data: {...transfer, ...change},
  );
  await denied(
    submit({
      'signature': {
        'ed25519': base64.encode(List.filled(64, 0)),
        'ml_dsa_65': transfer['signature']['ml_dsa_65'],
      },
    }),
    403,
  );
  await denied(
    submit({
      'updates': {set: transfer['updates'][set]},
    }),
    409,
  );
  check((await find(customer, replacement))['state'] == 'active');
  final restored = await customer.restoreProject(plan);
  check(restored['retireDevice'] == true);
  final former = (restored['previousRecipients'] as List)
      .cast<String>()
      .toSet();
  check(
    former.length == 2 &&
        former.contains(route['id']) &&
        former.contains(replacement),
  );
  await denied(customer.restoreProject(plan), 409);
  check((await customer.head(project, other))['revision'] == 2);
  final head = await current();
  final entry = customer.view(head, env)['entries'].single;
  check(
    head['revision'] == 3 &&
        await customer.reveal(head, env, entry['id']) == secret,
  );
  check((await customer.history(head)).at(3)['source'] == 'recovery');
  check((await customer.distribution.settings(project, env))['version'] == 2);
  check((await find(customer, replacement))['state'] == 'revoked');
  await reader.select(direct['member'], direct['file'], direct['password']);
  await denied(reader.received(route), 403);
  await read(
    await provision(
      reader,
      await customer.inviteRecipient(project, env, subject, accessDays: 1),
    ),
  );
  await denied(
    customer.select(member, original['file'], original['password']),
    403,
  );
  await customer.select(member, recovered.file, password);
  check((await current())['revision'] == 3);

  // The old holder can be revoked as soon as the loss is reported.
  final fresh = await customer.recoveryKit(
    project,
    recovered.file,
    root,
    password,
    1,
    1,
  );
  await customer.revoke(customer.device!);
  final fallback = await RecoveredDevice.open(member, fresh['archive'], [
    fresh['parts'][0],
  ]);
  await customer.restoreProject(
    await customer.planRecovery(member, fallback, password, root),
  );
  final afterLoss = await current();
  check(
    afterLoss['revision'] == 4 &&
        await customer.reveal(afterLoss, env, entry['id']) == secret,
  );
}

Future<void> exerciseExchange(
  ConnectedWorkspace owner,
  ConnectedWorkspace supplier,
  ConnectedWorkspace recipient,
  String subject,
  String organization,
  String token,
) async {
  final project = await owner.createProject('Exchange');
  final set = await owner.createSet(project, 'API');
  final stage = await owner.createEnvironment(project, 'Staging');
  final prod = await owner.createEnvironment(project, 'Production');
  Future<Json> current() => owner.head(project, set);
  Future<void> put(String env, String timeout, String value) async {
    final doc = await current();
    final rows = previewImport(
      parseEnvironment('TIMEOUT=$timeout\nTOKEN=$value'),
      owner.view(doc, env)['entries'],
    );
    for (final r in rows) {
      r.selected = true;
      r.secret = r.name == 'TOKEN';
    }
    await owner.edit(doc, importChange(env, rows), 'Import');
    check((await current())['revision'] == doc['revision'] + 1);
  }

  await put(stage, '30', token);
  await put(prod, '60', token);
  Future<(Json, Json, String)> provision(String env) async {
    final invite = await owner.inviteRecipient(
      project,
      env,
      subject,
      organizationId: organization,
      acceptHours: 2,
      accessDays: 7,
    );
    Future<Json> row(ConnectedWorkspace actor) async =>
        (await actor.accessList()).singleWhere((r) => r['id'] == invite);
    await recipient.acceptAccess(await row(recipient));
    final code = recipient.review(
      await recipient.evidence(await row(recipient)),
    );
    for (final step in ['verify', 'approve', 'provision']) {
      await owner.transition(await row(owner), step, code);
    }
    await recipient.transition(await row(recipient), 'receive', code);
    final active = await row(recipient);
    check(
      active['access_days'] == 7 &&
          active['expires'] - active['accept_until'] >= 597600,
    );
    return (await row(owner), active, code);
  }

  final a = await provision(stage), b = await provision(prod);
  Future<Json> grant(Json row) async => (await recipient.received(row)).single;
  Future<Json> compare() async =>
      recipient.compareShared(a.$2, await grant(a.$2), b.$2, await grant(b.$2));
  for (final side in [a, b]) {
    await owner.share(side.$1, set, 3, {'config.read', 'secret.name'}, side.$3);
  }
  final names = await compare();
  await denied(
    recipient.delivery(
      project,
      set,
      stage,
      3,
      source: (await grant(a.$2))['id'],
    ),
    403,
  );
  await denied(recipient.delivery(project, set, stage, 3), 403);
  check(
    names['rows'].any((r) => r['name'] == 'TOKEN' && r['status'] == 'unknown'),
  );
  check(
    names['rows'].any(
      (r) => r['name'] == 'TIMEOUT' && r['left'] == '30' && r['right'] == '60',
    ),
  );
  for (final side in [a, b]) {
    await owner.share(side.$1, set, 3, {
      'config.read',
      'secret.name',
      'secret.compare',
      'delivery.read',
      if (side == b) 'history.read',
    }, side.$3);
  }
  final same = await compare();
  check(same['rows'].any((r) => r['name'] == 'TOKEN' && r['status'] == 'same'));
  Future<Json> index(Json g, String env) async =>
      await recipient.api.request(
            'GET',
            '/v1/sets/$set/shared-history/$env/${g["revision"]}/${g["id"]}',
            relationship: recipient.relationship,
          )
          as Json;
  final old = await grant(b.$2);
  await denied(index(await grant(a.$2), stage), 403);
  await denied(index(old, stage), 403);
  check((await index(old, prod))['revisions'].length == 1);
  check(
    (await recipient.activityFor(old, prod, recipient: b.$2))!.events.length ==
        1,
  );
  await denied(
    recipient.delivery(project, set, stage, 3, source: old['id']),
    403,
  );
  await denied(
    recipient.delivery(project, set, prod, 2, source: old['id']),
    409,
  );
  await denied(
    supplier.delivery(project, set, prod, 3, source: old['id']),
    403,
  );
  check(
    (await recipient.comparisonTargets(
          a.$2,
          await grant(a.$2),
        )).single.$1['id'] ==
        b.$2['id'],
  );
  await denied(
    recipient.exportConfiguration(
      selection: old,
      recipient: b.$2,
      environment: prod,
      format: 'json',
      write: (_) async => throw StateError('unexpected write'),
    ),
    409,
  );
  await put(prod, '90', 'replaced-$token');
  await denied(
    recipient.compareShared(a.$2, await grant(a.$2), b.$2, old),
    409,
  );
  await denied(
    recipient.delivery(project, set, prod, 3, source: old['id']),
    403,
  );
  final changed = await compare();
  final view = await recipient.readShared(b.$2, await grant(b.$2));
  check(
    changed['rows'].any(
      (r) => r['name'] == 'TOKEN' && r['status'] == 'changed',
    ),
  );
  check(view['entries'].any((r) => r['changed_since_delivery'] == true));
  final visible = jsonEncode([view, names, same, changed]);
  check(!visible.contains(token) && !visible.contains('equality'));
  await denied(index(old, prod), 403);
  final replaced = await grant(b.$2);
  final masked = await recipient.valueHistory(
    b.$2,
    replaced,
    view['entries'].singleWhere((r) => r['name'] == 'TOKEN'),
  );
  check(
    masked.revisions.length == 2 &&
        masked.revisions.first.event == ValueEvent.changed &&
        masked.revisions.last.event == ValueEvent.baseline,
  );
  await owner.share(b.$1, set, 4, {
    'history.read',
    'delivery.read',
    'config.read',
    'secret.read',
    'export',
    'deployment.confirm',
  }, b.$3);
  final deployGrant = await grant(b.$2);
  final receipts = '/v1/sets/$set/handoffs/$prod/4/${deployGrant["id"]}';
  await denied(
    supplier.api.request('GET', receipts, relationship: supplier.relationship),
    403,
  );
  await denied(
    recipient.api.request(
      'GET',
      receipts.replaceFirst(prod, stage),
      relationship: recipient.relationship,
    ),
    403,
  );
  final temp = Directory.systemTemp.createTempSync();
  try {
    final file = File('${temp.path}/export.json');
    Future<bool> write() async => recipient.exportConfiguration(
      selection: await grant(b.$2),
      recipient: b.$2,
      environment: prod,
      format: 'json',
      write: (s) async => saveNewFile(file.path, s),
    );
    check(await write());
    await denied(index(replaced, prod), 403);
    check((await index(await grant(b.$2), prod))['revisions'].length == 1);
    await denied(
      recipient.delivery(project, set, prod, 4, source: replaced['id']),
      403,
    );
    final production = await recipient.activityFor(
      await grant(b.$2),
      prod,
      recipient: b.$2,
    );
    check(
      production!.events['export']!.format == 'json' &&
          production.events.length == 2,
    );
    final receipt = (await recipient.handoffs(b.$2, deployGrant)).single;
    check(receipt.confirmed == null && receipt.format == 'json');
    await denied(
      recipient.api.request(
        'POST',
        '$receipts/${receipt.receipt}',
        relationship: recipient.relationship,
        data: {'signature': <String, dynamic>{}},
      ),
      403,
    );
    check(
      (await recipient.notifications()).items.any(
        (i) => i.kind == 'confirm' && i.ref == receipt.receipt,
      ),
    );
    await recipient.confirmDeployment(b.$2, deployGrant, receipt);
    check(
      (await owner.notifications()).items.any(
        (i) => i.kind == 'confirmed' && i.ref == receipt.receipt,
      ),
    );
    await denied(recipient.confirmDeployment(b.$2, deployGrant, receipt), 409);
    check(
      (await recipient.handoffs(b.$2, deployGrant)).single.confirmed != null,
    );
    check(
      (await owner.delivery(
            project,
            set,
            prod,
            4,
          )).events['supplier']!.revision ==
          4,
    );
    check(
      (await index(deployGrant, prod))['revisions'].single['confirmed'] != null,
    );
    check(
      !(await owner.delivery(
        project,
        set,
        stage,
        4,
      )).events.containsKey('supplier'),
    );
    check(
      (await owner.delivery(project, set, stage, 4)).events['export'] == null,
    );
    check(
      jsonDecode(file.readAsStringSync())['TOKEN'] == 'replaced-$token' &&
          file.statSync().mode & 63 == 0,
    );
    await denied(write(), 486);
    for (final format in fileFormats.keys) {
      check(
        await owner.exportConfiguration(
          selection: await current(),
          environment: stage,
          format: format,
          write: (s) async => check(s.contains(token)),
        ),
      );
    }
  } finally {
    temp.deleteSync(recursive: true);
  }

  // A separate supplier device has write-only access. The recipient
  // continues to hold a full production share and a pinned staging share.
  await owner.share(a.$1, set, 4, {'config.read'}, a.$3, pinned: true);
  final invitation = await owner.inviteRecipient(
    project,
    prod,
    (await supplier.who())['subject'],
    organizationId: organization,
  );
  Future<Json> find(ConnectedWorkspace actor) async =>
      (await actor.accessList()).singleWhere((r) => r['id'] == invitation);
  await supplier.acceptAccess(await find(supplier));
  final code = supplier.review(await supplier.evidence(await find(supplier)));
  for (final op in ['verify', 'approve', 'provision']) {
    await owner.transition(await find(owner), op, code);
  }
  await supplier.transition(await find(supplier), 'receive', code);
  final writer = await find(supplier), outgoing = await find(owner);
  await owner.share(outgoing, set, 4, {'config.write', 'secret.write'}, code);
  Future<Json> writable() async => (await supplier.received(writer)).single;
  await denied(supplier.readShared(writer, await writable()), 403);
  final entries = owner.view(await current(), prod)['entries'] as List;
  String key(String kind) =>
      entries.singleWhere((r) => r['kind'] == kind)['id'];
  Future<String> send(String kind, String value) async =>
      supplier.proposeReplacement(
        writer,
        await writable(),
        kind: kind,
        entry: key(kind),
        value: value,
      );
  Future<Json> pending(String pid) async =>
      (await owner.pendingProposals(set)).singleWhere((r) => r['id'] == pid);
  Future<Json> progress(String pid) async =>
      (await supplier.sentProposals(writer)).singleWhere((r) => r['id'] == pid);
  Future<String> status(String pid) async => (await progress(pid))['status'];
  Future<ProposalReview> inspect(String pid) async =>
      owner.inspectProposal(await current(), await pending(pid), outgoing);
  final rejected = await send('secret', 'unused');
  await owner.rejectProposal(set, rejected);
  check(
    await status(rejected) == 'rejected' && (await current())['revision'] == 4,
  );
  final stale = await send('config', '12');
  final timeout = await send('config', '120');
  final preview = await inspect(timeout);
  check(
    preview.preview['current'] == '90' &&
        preview.preview['proposed'] == '120' &&
        preview.ready,
  );
  check(await status(timeout) == 'pending');
  final inbox = await owner.notifications();
  final request = inbox.items.singleWhere(
    (i) => i.ref == timeout && i.kind == 'proposal',
  );
  check(
    request.unread(DateTime.now()) && inbox.enabled.isEmpty && inbox.days == 7,
  );
  final partnerInbox = await supplier.notifications();
  check(
    partnerInbox.items.any((i) => i.kind == 'rejected' && i.ref == rejected),
  );
  check(
    !partnerInbox.items.any(
      (i) => i.ref == timeout || i.kind == 'published' && i.set == set,
    ),
  );
  await denied(
    supplier.api.request(
      'POST',
      '/v1/notifications/${request.key}/read',
      relationship: supplier.relationship,
    ),
    409,
  );
  await owner.acknowledge(inbox, request, 'read');
  check(
    (await owner.notifications()).items
        .singleWhere((i) => i.ref == timeout)
        .seen,
  );
  await owner.acknowledge(inbox, request, 'hour');
  check(
    (await owner.notifications()).items
        .singleWhere((i) => i.ref == timeout)
        .snoozed(DateTime.now()),
  );
  await owner.acknowledge(inbox, request, 'unread');
  await owner.notificationPreferences(inbox, {'access'}, 1, {});
  final muted = await owner.notifications();
  check(muted.days == 1 && !muted.items.any((i) => i.ref == timeout));
  await owner.notificationPreferences(muted, inbox.topics, 7, {});
  await denied(
    owner.api.request(
      'PUT',
      '/v1/notifications/preferences',
      relationship: owner.relationship,
      data: {
        'days': 7,
        'topics': ['access'],
        'email': null,
        'webhook': project,
      },
    ),
    409,
  );
  check(
    (await owner.notifications()).items
        .singleWhere((i) => i.ref == timeout)
        .unread(DateTime.now()),
  );
  await denied(
    supplier.api.request(
      'GET',
      '/v1/sets/projects/$project/dashboard',
      relationship: supplier.relationship,
    ),
    403,
  );
  Future<List<OwnerItem>> todo() => owner.ownerDashboard().then(
    (board) => board.items(DateTime.now(), project: project, environment: prod),
  );
  final before = await todo();
  check(
    before.any(
      (item) =>
          item.kind == OwnerKind.proposals &&
          item.ref == timeout &&
          item.scope.title == 'API' &&
          item.ready,
    ),
  );
  check(
    before.any(
      (item) => item.kind == OwnerKind.expiring && item.ref == b.$2['id'],
    ),
  );
  check(
    before.any(
      (item) => item.kind == OwnerKind.reported && item.scope.revision == 4,
    ),
  );
  check(
    before.every(
      (item) => !item.detail.contains(token) && item.scope.environment == prod,
    ),
  );
  await denied(supplier.pendingProposals(set), 403);
  await denied(recipient.sentProposals(writer), 403);
  final applied = await owner.approveProposal(preview, '');
  check((await progress(timeout))['published_revision'] == 5);
  await denied(owner.acknowledge(inbox, request, 'read'), 409);
  check(
    (await owner.notifications()).items.any(
      (i) => i.kind == 'outdated' && i.set == set,
    ),
  );
  check(
    (await supplier.notifications()).items.any(
      (i) => i.kind == 'applied' && i.ref == timeout,
    ),
  );
  final after = await todo();
  check(
    after.any(
      (item) => item.kind == OwnerKind.outdated && item.title.contains('r4'),
    ),
  );
  check(
    after.every((item) => item.ref != timeout && item.kind != OwnerKind.drift),
  );
  await denied(recipient.handoffs(b.$2, deployGrant), 403);
  check((await recipient.handoffs(b.$2, await grant(b.$2))).isEmpty);
  check(
    (await owner.delivery(
          project,
          set,
          prod,
          5,
        )).events['supplier']!.revision ==
        4,
  );
  check(
    applied['revision'] == 5 &&
        applied['distribution']['refreshed'] == 2 &&
        await status(timeout) == 'applied',
  );
  check(
    (await grant(a.$2))['revision'] == 4 &&
        (await grant(b.$2))['revision'] == 5,
  );
  check(
    (await recipient.readShared(
      b.$2,
      await grant(b.$2),
    ))['entries'].any((r) => r['value'] == '120'),
  );
  check(await status(stale) == 'stale');
  await denied(inspect(stale), 409);
  await owner.rejectProposal(set, stale);
  final superseded = await send('config', '999');
  final previous = await inspect(superseded);
  await owner.share(outgoing, set, 5, {'secret.write'}, code);
  await denied(owner.approveProposal(previous, ''), 403);
  check(
    await status(superseded) == 'stale' && (await current())['revision'] == 5,
  );
  await owner.rejectProposal(set, superseded);
  await denied(send('config', '999'), 487);
  await denied(
    supplier.api.request(
      'GET',
      '/v1/sets/$set/grants/$invitation/config.write',
      relationship: supplier.relationship,
    ),
    403,
  );
  await owner.nominate(b.$1, b.$3);
  await owner.nominate(outgoing, code);
  await owner.configureChanges(prod, 'approval', set: set, approvals: 1);
  final secret = 'replacement-$token';
  final pid = await send('secret', secret);
  final review = await inspect(pid);
  check(
    review.ready &&
        review.preview['changed'] == true &&
        !review.preview.containsKey('proposed') &&
        !review.preview.containsKey('current'),
  );
  check(
    !jsonEncode([
      review.preview,
      review.impact,
      await supplier.sentProposals(writer),
    ]).contains(token),
  );
  await denied(owner.approveProposal(review, ''), 428);
  final queued = await owner.approveProposal(review, 'Supplier rotation');
  check(
    queued['status'] == 'pending' &&
        !queued.containsKey('distribution') &&
        await status(pid) == 'review',
  );
  check(
    (await pending(pid))['change_id'] == queued['change'] &&
        (await writable())['revision'] == 5,
  );
  final pendingBoard = await todo();
  check(pendingBoard.every((item) => item.ref != pid));
  check(
    pendingBoard.any(
      (item) =>
          item.kind == OwnerKind.approvals &&
          item.ref == queued['change'] &&
          !item.ready,
    ),
  );
  await denied(owner.approveProposal(review, 'Duplicate'), 409);
  await denied(owner.rejectProposal(set, pid), 409);
  check((await supplier.reviews(await find(supplier))).isEmpty);
  final reviewer = (await recipient.accessList()).singleWhere(
    (r) => r['id'] == b.$2['id'],
  );
  final assigned = await recipient.inspectChange(
    project,
    (await recipient.reviews(reviewer)).single,
    reviewer: reviewer,
    code: b.$3,
  );
  check(
    (await progress(pid))['approved'] == 0 &&
        (await progress(pid))['required'] == 1,
  );
  check(
    (await recipient.notifications()).items.any(
      (i) => i.kind == 'review' && i.ref == queued['change'],
    ),
  );
  check(
    (await owner.notifications()).items.any(
      (i) => i.kind == 'waiting' && i.ref == queued['change'],
    ),
  );
  await recipient.decideChange(assigned, 'approve', reviewer: reviewer);
  check(
    !(await recipient.notifications()).items.any(
      (i) => i.kind == 'review' && i.ref == queued['change'],
    ),
  );
  check(
    (await owner.notifications()).items.any(
      (i) => i.kind == 'publish' && i.ref == queued['change'],
    ),
  );
  final voted = await progress(pid);
  check(
    (await todo()).any(
      (item) =>
          item.ref == queued['change'] && item.kind == OwnerKind.publication,
    ),
  );
  check(
    voted['approved'] == 1 &&
        voted['status'] == 'review' &&
        voted['published_revision'] == null,
  );
  check((await current())['revision'] == 5);
  final detail = await owner.inspectChange(
    project,
    (await owner.changes(set)).singleWhere((r) => r['id'] == queued['change']),
  );
  final published = await owner.decideChange(detail, 'publish');
  check(
    published['distribution']['refreshed'] == 2 &&
        await status(pid) == 'applied' &&
        (await progress(pid))['published_revision'] == 6,
  );
  check(
    (await writable())['revision'] == 6 && (await grant(a.$2))['revision'] == 4,
  );
  check(
    (await recipient.readShared(
          b.$2,
          await grant(b.$2),
          revealEntry: key('secret'),
        ))['value'] ==
        secret,
  );
  await denied(supplier.readShared(writer, await writable()), 403);
  await owner.revokeAccess(outgoing);
  await denied(supplier.sentProposals(writer), 403);
  check(
    !(await supplier.notifications()).items.any(
      (i) => i.invite == writer['id'],
    ),
  );
  check((await grant(b.$2))['revision'] == 6);
  final activeGrant = await grant(b.$2);
  final effective = await recipient.readShared(b.$2, activeGrant);
  Future<ValueHistory> timeline(String name) => recipient.valueHistory(
    b.$2,
    activeGrant,
    effective['entries'].singleWhere((r) => r['name'] == name),
  );
  final time = (await timeline('TIMEOUT')).revisions;
  final credential = (await timeline('TOKEN')).revisions;
  check(
    time.length == 3 &&
        time.first.event == ValueEvent.unchanged &&
        time[1].event == ValueEvent.changed &&
        time[1].revision == 5 &&
        time[1].approvers.isEmpty &&
        time[1].exported == null &&
        time[2].event == ValueEvent.baseline &&
        time[2].format == 'json' &&
        time[2].exported != null,
  );
  check(
    credential.first.event == ValueEvent.changed &&
        credential.first.revision == 6 &&
        credential.first.publisher == owner.membership!['name'] &&
        credential.first.requiredApprovals == 1 &&
        credential.first.approvers.single == reviewer['recipient_name'] &&
        credential[1].event == ValueEvent.unchanged,
  );
  final indexData = await index(activeGrant, prod);
  check(
    !jsonEncode(indexData).contains(token) &&
        !jsonEncode(indexData).contains('TIMEOUT') &&
        !jsonEncode(indexData).contains('TOKEN'),
  );
  await owner.unshare(set, b.$1);
  await denied(index(activeGrant, prod), 403);
}

Future<void> exerciseDistribution(
  ConnectedWorkspace owner,
  ConnectedWorkspace recipient,
  String project,
  String env,
  Json outgoing,
  Json active,
  String code,
) async {
  final set = await owner.createSet(project, 'Portal API');
  Future<Json> current() => owner.head(project, set);
  Future<Json> grant() async => (await owner.grants(set)).single;
  Future<Json> received() async =>
      (await recipient.received(active)).singleWhere((g) => g['set_id'] == set);
  Future<List> read() async =>
      (await recipient.readShared(active, await received()))['entries'];
  Future<void> change(String name, String value, {bool secret = false}) async {
    final head = await current();
    final rows = owner.view(head, env)['entries'] as List;
    final entry = rows.where((r) => r['name'] == name).firstOrNull;
    final result = await owner.edit(head, {
      if (entry == null) ...{
        'action': 'add',
        'kind': secret ? 'secret' : 'config',
        'name': name,
      } else ...{
        'action': 'replace',
        'entry': entry['id'],
      },
      'environment': env,
      'value': value,
    }, '');
    check(
      result['distribution']?['failed'] == null ||
          result['distribution']['failed'] == 0,
    );
  }

  Future<void> approve({bool pinned = false}) async => owner.share(
    outgoing,
    set,
    (await current())['revision'],
    {'config.read', 'delivery.read', 'history.read', 'secret.read', 'export'},
    code,
    pinned: pinned,
  );
  await change('TIMEOUT', '30');
  await approve();
  final prior = await received();
  await denied(recipient.distribution.receipt(set, prior['id']), 403);
  final previous = await grant();
  await change('TIMEOUT', '60');
  check((await read()).single['value'] == '60');
  await denied(recipient.readShared(active, prior), 409);
  await denied(owner.distribution.renew(await current(), previous), 403);
  await change('PORT', '8443');
  check((await read()).length == 2);
  await change('TOKEN', 'new-private-value', secret: true);
  check((await read()).length == 2 && (await grant())['pending'] == true);
  Future<dynamic> rawIndex(Json grant) => recipient.api.request(
    'GET',
    '/v1/sets/$set/shared-history/$env/${grant["revision"]}/${grant["id"]}',
    relationship: recipient.relationship,
  );
  await denied(rawIndex(await received()), 409);
  final held = (await grant())['id'];
  await denied(
    recipient.delivery(
      project,
      set,
      env,
      (await current())['revision'],
      source: held,
    ),
    409,
  );
  final receipt = await owner.distribution.receipt(set, held);
  check(
    !jsonEncode(receipt).contains('TOKEN') &&
        !jsonEncode(receipt).contains('new-private-value'),
  );
  check(
    (await owner.distribution.pending(await current(), held)).single == 'TOKEN',
  );
  await denied(
    recipient.api.request(
      'GET',
      '/v1/sets/$set/grants/${active["id"]}/export',
      relationship: recipient.relationship,
    ),
    409,
  );
  await change('TIMEOUT', '90');
  check((await read()).length == 2 && (await grant())['pending'] == true);
  await approve();
  check((await read()).length == 3);
  final book = await owner.distribution.settings(project, env);
  book['rules']['environment'] = {'secret_updates': false, 'new_secrets': true};
  await owner.distribution.save(project, env, book);
  await denied(owner.distribution.save(project, env, book), 409);
  await change('TOKEN', 'rotation', secret: true);
  check((await read()).length == 2);
  await change('SECOND', 'newest', secret: true);
  check(
    (await read()).any((r) => r['name'] == 'SECOND') &&
        !(await read()).any((r) => r['name'] == 'TOKEN'),
  );
  final newer = await owner.distribution.settings(project, env);
  newer['rules']['sets'][set] = {'new_secrets': false};
  newer['rules']['recipients']['$set/${active["id"]}'] = {
    'variable_updates': false,
  };
  final row = (await read()).singleWhere((r) => r['name'] == 'TIMEOUT');
  newer['rules']['entries']['$set/${row["id"]}'] = {'variable_updates': true};
  await owner.distribution.save(project, env, newer);
  await change('TIMEOUT', '120');
  await change('PORT', '443');
  await change('THIRD', 'withheld', secret: true);
  check(
    (await read()).length == 2 &&
        (await read()).any((r) => r['value'] == '120'),
  );
  await approve(pinned: true);
  final fixed = await received();
  await change('TIMEOUT', '180');
  await denied(rawIndex(fixed), 409);
  await denied(
    recipient.delivery(
      project,
      set,
      env,
      fixed['revision'],
      source: fixed['id'],
    ),
    409,
  );
  check(
    (await received())['revision'] == fixed['revision'] &&
        (await read()).any((r) => r['value'] == '120'),
  );
  await owner.unshare(set, outgoing);
  await denied(recipient.readShared(active, fixed), 403);
}

Future<void> exerciseAgent(
  ConnectedWorkspace owner,
  ConnectedWorkspace recipient,
  String project,
  String env,
  Json outgoing,
  Json active,
  String code,
) async {
  await exerciseDeployments(owner, recipient, project, env);
  stdout.writeln('AGENT');
  final key = jsonDecode(stdin.readLineSync()!);
  final principal = agentPrincipal(
    'lab-agent',
    '00000000-0000-4000-8000-000000000007',
    key['pin'],
    jsonEncode(key['contact']),
  );
  final set = await owner.createSet(project, 'Agent fixture');
  Future<Json> current() => owner.head(project, set);
  await owner.nominate(outgoing, code);
  final reviewer = (await recipient.accessList()).singleWhere(
    (r) => r['id'] == active['id'],
  );
  check(reviewer['reviewer'] == true);
  await owner.configureChanges(env, 'approval', set: set, approvals: 1);
  check(
    (await owner.changePolicy(env))['reviewers'].single['invitation'] ==
        active['id'],
  );
  Future<Json> pending() async =>
      (await owner.changes(set)).singleWhere((c) => c['state'] == 'pending');
  Future<ChangeSummary> review() async => recipient.inspectChange(
    project,
    (await recipient.reviews(reviewer)).single,
    reviewer: reviewer,
    code: code,
  );
  Future<Json> submit() async => owner.edit(await current(), {
    'action': 'add',
    'kind': 'config',
    'name': 'PENDING_ONLY',
    'value': 'withheld',
    'environment': env,
  }, 'Request review');
  await submit();
  final rejected = await review();
  check(rejected.message == 'Request review' && !rejected.canPublish);
  await recipient.decideChange(rejected, 'reject', reviewer: reviewer);
  check((await owner.changes(set)).first['state'] == 'rejected');
  await submit();
  await owner.decideChange(
    await owner.inspectChange(project, await pending()),
    'cancel',
  );
  check((await owner.changes(set)).first['state'] == 'cancelled');
  await submit();
  await owner.configureChanges(env, 'approval', set: set, approvals: 1);
  check((await owner.changes(set)).first['state'] == 'stale');

  // An ordinary governed edit must leave the previous share usable through
  // voting, then follow the existing distribution policy on publication.
  final config = await owner.createSet(project, 'Governed settings');
  await owner.edit(await owner.head(project, config), {
    'action': 'add',
    'kind': 'config',
    'name': 'CHECK_TIMEOUT',
    'environment': env,
    'value': '30',
  }, '');
  await owner.share(outgoing, config, 2, {'config.read'}, code);
  Future<String> timeout() async {
    final grant = (await recipient.received(
      active,
    )).singleWhere((g) => g['set_id'] == config);
    return (await recipient.readShared(
      active,
      grant,
    ))['entries'].single['value'];
  }

  await owner.configureChanges(env, 'approval', approvals: 1);
  final original = await owner.head(project, config);
  final update = <String, dynamic>{
    'action': 'replace',
    'environment': env,
    'value': '45',
    'entry': owner.view(original, env)['entries'].single['id'],
  };
  await denied(owner.edit(original, update, ''), 428);
  await owner.edit(original, update, 'Apply staging change');
  final request = (await owner.changes(config)).single;
  check(request['revision'] == '3' && await timeout() == '30');
  await denied(
    recipient.inspectChange(
      project,
      request,
      reviewer: reviewer,
      code: 'wrong',
    ),
    460,
  );
  await recipient.decideChange(await review(), 'approve', reviewer: reviewer);
  check(await timeout() == '30');
  final ready = await owner.inspectChange(project, request);
  check(ready.canPublish && !ready.delegated);
  final release = await owner.decideChange(ready, 'publish');
  check(release['distribution']['refreshed'] == 1 && await timeout() == '45');
  await denied(owner.decideChange(ready, 'publish'), 409);
  final live = await owner.head(project, config);
  await denied(recipient.history(live), 403);
  final revisions = await owner.history(live);
  check(
    revisions.entries.length == 3 &&
        revisions.at(3)['change_id'] == request['id'],
  );
  final diff = await owner.compareRevisions(
    revisions,
    (revision: 2, environment: env),
    (revision: 3, environment: env),
  );
  check(
    diff['rows'].single['status'] == 'changed' &&
        !jsonEncode(diff).contains('"value"'),
  );
  final across = await owner.compareRevisions(
    revisions,
    (revision: 3, environment: 'base'),
    (revision: 3, environment: env),
  );
  check(across['rows'].single['status'] == 'added');
  await denied(owner.prepareRollback(revisions, 3), 409);
  final rollback = await owner.prepareRollback(revisions, 2);
  check(rollback.impact.single['impact'][env].single['status'] == 'changed');
  await denied(owner.submitRollback(rollback, ''), 428);
  final proposed = await owner.submitRollback(
    rollback,
    'Restore the previous timeout',
  );
  check(proposed['status'] == 'pending' && await timeout() == '45');
  final restore = await review();
  check(restore.scope == 'all' && restore.revisions[config] == '4');
  await recipient.decideChange(restore, 'approve', reviewer: reviewer);
  check(await timeout() == '45');
  final releaseItem = (await owner.changes(config)).first;
  final rolledBack = await owner.decideChange(
    await owner.inspectChange(project, releaseItem),
    'publish',
  );
  check(rolledBack['revision'] == 4 && await timeout() == '30');
  await denied(owner.submitRollback(rollback, 'Stale preview'), 409);
  final afterRollback = await owner.history(await owner.head(project, config));
  final match = await owner.compareRevisions(
    afterRollback,
    (revision: 2, environment: env),
    (revision: 4, environment: env),
  );
  check(
    match['rows'].single['status'] == 'same' &&
        afterRollback.verifiedThrough == 2 &&
        afterRollback.at(3)['digest'] == revisions.at(3)['digest'],
  );
  await owner.configureChanges(env, 'immediate');
  await exerciseReferences(owner, recipient, project, env, reviewer, code);
  await exerciseSchemas(owner, recipient, project, env, reviewer, code);
  await exerciseDirect(owner, recipient, project, env, reviewer, code);
  if (Platform.environment['ENVARIN_TEST_LEASE'] == '1')
    await exerciseLease(owner, recipient, project, env, reviewer, code);
  final first = await current();
  final added = await owner.enrollAgent(
    first,
    env,
    'redistribute',
    principal,
    'Enroll delivery worker',
  );
  final binding = added['binding'];
  check(added['status'] == 'pending' && (await current())['revision'] == 1);
  final before = await owner.inspectChange(project, await pending());
  check(before.delegated && !before.canPublish);
  await denied(owner.decideChange(before, 'publish'), 409);
  final requested = await review();
  check(!requested.voted && requested.message == 'Enroll delivery worker');
  await recipient.decideChange(requested, 'approve', reviewer: reviewer);
  check(
    (await review()).voted &&
        (await recipient.reviews(reviewer)).single['decision'] == 'approve',
  );
  await denied(
    recipient.decideChange(requested, 'reject', reviewer: reviewer),
    409,
  );
  final approved = await owner.inspectChange(project, await pending());
  check(approved.canPublish && approved.requirements.single.internal == 0);
  await owner.decideChange(approved, 'publish');
  check((await recipient.reviews(reviewer)).isEmpty);
  await owner.configureChanges(env, 'immediate', set: set);
  await owner.removeReviewer(active['id']);
  check((await owner.changePolicy(env))['reviewers'].isEmpty);
  await denied(owner.removeAgent(first, binding, ''), 409);
  final published = await current();
  final overview = await owner.agentOverview(published, env);
  final worker = overview['agents'].single;
  check(
    worker['eligible'] == true &&
        worker['id'] == binding &&
        worker['seen'] == null &&
        worker['pin'] == key['pin'],
  );
  await denied(
    recipient.api.request(
      'GET',
      '/v1/agents/sets/$set/environments/$env/health',
      relationship: recipient.relationship,
    ),
    403,
  );
  await owner.share(
    outgoing,
    set,
    published['revision'],
    {'config.read'},
    code,
    binding: binding,
  );
  await owner.edit(published, {
    'action': 'add',
    'kind': 'config',
    'name': 'AGENT_TIMEOUT',
    'value': '60',
    'environment': env,
  }, '');
  stdout.writeln(
    jsonEncode({
      'set': set,
      'environment': env,
      'binding': binding,
      'owner': overview['owner'],
      'revision': published['revision'],
      'anchor': overview['anchor'],
    }),
  );
  check(stdin.readLineSync() == 'DELIVERED');
  final after = await current();
  final agent = (await owner.agentOverview(after, env))['agents'].single;
  check(agent['seen'] is int && agent['shares'].single['stale'] == false);
  final grant = (await recipient.received(
    active,
  )).singleWhere((g) => g['set_id'] == set);
  check(
    (await recipient.readShared(active, grant))['entries'].single['value'] ==
        '60',
  );
  await owner.removeAgent(after, binding, 'End delivery');
  check((await owner.agentOverview(await current(), env))['agents'].isEmpty);
  await denied(recipient.readShared(active, grant), 409);
  stdout.writeln('REVOKED');
  check(stdin.readLineSync() == 'STOPPED');
  await exerciseRotations(owner, recipient, project, env);
  await exerciseAudit(owner, recipient, project);
}

Future<void> exerciseAudit(
  ConnectedWorkspace owner,
  ConnectedWorkspace recipient,
  String project,
) async {
  final base = '/v1/audit/$project';
  await denied(
    recipient.api.request(
      'GET',
      '$base/history/0/0',
      relationship: recipient.relationship,
    ),
    403,
  );
  await denied(
    owner.api.request(
      'GET',
      '$base/events/0/0',
      relationship: owner.relationship,
    ),
    403,
  );
  final grant = await owner.api.request(
    'POST',
    '$base/readers',
    relationship: owner.relationship,
    data: {
      'client': 'lab-witness',
      'subject': '00000000-0000-4000-8000-000000000008',
    },
  );
  final initial = await owner.auditHistory(project);
  check(
    initial.events.length > 32 &&
        initial.witness == null &&
        initial.readers.single['id'] == grant['reader'],
  );
  final snapshot = owner.exportAudit(initial);
  stdout.writeln(jsonEncode({'project': project, 'head': grant['anchor']}));
  final response = jsonDecode(stdin.readLineSync()!);
  final archive = await File(response['path']).readAsString();
  final pin = response['pin'] as String;
  final fresh = await owner.auditHistory(project);
  check(fresh.events.last.action == 'witness-pulse');
  await denied(
    Future.sync(
      () => owner.attachWitness(
        fresh,
        archive,
        base64.encode(List.filled(32, 0)),
      ),
    ),
    471,
  );
  final witnessed = owner.attachWitness(fresh, archive, pin);
  check(witnessed.witness!['height'] == fresh.events.length);
  check(owner.verifyPackage(witnessed, snapshot, null)['witness'] == null);
  final package = owner.exportAudit(witnessed);
  final local = File(response['package']);
  await local.create(exclusive: true);
  await local.writeAsString(package);
  stdout.writeln(witnessed.report['owner']);
  check(
    !package.contains('FLUTTER_PRIVATE_MARKER') &&
        !package.contains('AGENT_TIMEOUT'),
  );
  await denied(
    Future.sync(() => owner.verifyPackage(witnessed, package, null)),
    471,
  );
  await denied(
    Future.sync(
      () => owner.verifyPackage(
        witnessed,
        package.replaceFirst('witness-pulse', 'witness-change'),
        pin,
      ),
    ),
    471,
  );
  await owner.api.request(
    'DELETE',
    '$base/readers/${grant["reader"]}',
    relationship: owner.relationship,
  );
  final finalState = await owner.auditHistory(project);
  check(
    finalState.readers.isEmpty &&
        finalState.witness!['height'] < finalState.events.length,
  );
  check(
    owner.verifyPackage(finalState, package, pin)['witness']['reader'] ==
        grant['reader'],
  );
}

Future<void> exerciseReferences(
  ConnectedWorkspace owner,
  ConnectedWorkspace recipient,
  String project,
  String env,
  Json reviewer,
  String code,
) async {
  final source = await owner.createSet(project, 'Shared connection');
  final api = await owner.createSet(project, 'API');
  final worker = await owner.createSet(project, 'Worker');
  Future<Json> current(String set) => owner.head(project, set);
  Future<ReferenceGraph> graph(String set) async =>
      owner.referenceGraph(await current(set), await owner.peers(set), env);
  Future<List<Json>> rows(String set) async =>
      (owner.view(await current(set), env)['entries'] as List).cast<Json>();
  Future<Json> apply(String set, Json change, {int? version}) async {
    final plan = await owner.prepareReference(
      await graph(set),
      change,
      version: version,
    );
    return owner.submitPrepared(plan, 'Update reference');
  }

  await denied(recipient.peers(api), 403);
  for (final kind in ['config', 'secret']) {
    await owner.edit(await current(source), {
      'action': 'add',
      'kind': kind,
      'environment': env,
      'name': kind == 'config' ? 'PORT' : 'TOKEN',
      'value': kind == 'config' ? '9000' : 'reference-private-marker',
    }, '');
  }
  final shared = await graph(source);
  check(!jsonEncode(shared.nodes).contains('reference-private-marker'));
  final token = shared
      .entries(source)
      .singleWhere((r) => r['kind'] == 'secret')['id'];
  final port = shared
      .entries(source)
      .singleWhere((r) => r['kind'] == 'config')['id'];
  final include = <String, dynamic>{
    'action': 'link',
    'source': source,
    'mode': 'live',
    'selection': {'type': 'set', 'prefix': 'DB_', 'secrets': []},
  };
  await apply(api, include);
  check((await rows(api)).single['name'] == 'DB_PORT');
  await apply(api, {
    'action': 'link',
    'source': source,
    'mode': 'inherit',
    'selection': {
      'type': 'entry',
      'entry': token,
      'kind': 'secret',
      'alias': 'API_TOKEN',
    },
  });
  final apiRows = await rows(api);
  check(
    apiRows.singleWhere((r) => r['name'] == 'API_TOKEN')['redacted'] == true,
  );
  final imported = apiRows.singleWhere((r) => r['name'] == 'DB_PORT')['id'];
  await apply(worker, {
    'action': 'link',
    'source': api,
    'mode': 'live',
    'selection': {
      'type': 'entry',
      'entry': imported,
      'kind': 'config',
      'alias': 'WORKER_PORT',
    },
  });
  final upstream = await graph(source);
  check(upstream.consumers(liveOnly: true).containsAll([api, worker]));
  await denied(
    owner.prepareReference(upstream, {...include, 'source': worker}),
    466,
  );
  final frozen = await owner.createSet(project, 'Pinned consumer');
  final pinned = {
    ...include,
    'mode': 'pinned',
    'selection': {
      'type': 'entry',
      'entry': port,
      'kind': 'config',
      'alias': null,
    },
  };
  final pinnedGraph = await graph(frozen);
  check(
    (await owner.referenceEntries(pinnedGraph, source, 2)).single['name'] ==
        'PORT',
  );
  await apply(frozen, pinned, version: 2);
  final stale = await owner.prepareReference(await graph(frozen), {
    'action': 'default',
    'mode': 'live',
  });
  final update = await owner.prepareEdit(await current(source), {
    'action': 'replace',
    'entry': port,
    'value': '9001',
    'environment': env,
  });
  check(
    update.impact.length == 3 && !jsonEncode(update.impact).contains('"9001"'),
  );
  await owner.submitPrepared(update, '');
  check(
    (await rows(worker)).single['value'] == '9001' &&
        (await rows(frozen)).single['value'] == '9000',
  );
  await denied(owner.submitPrepared(stale, ''), 409);
  final ref = (await graph(frozen)).links(frozen).single['id'];
  await apply(frozen, {'action': 'pin', 'reference': ref}, version: 4);
  check((await rows(frozen)).single['value'] == '9001');
  await apply(frozen, {'action': 'mode', 'reference': ref, 'mode': 'inherit'});
  await apply(frozen, {'action': 'default', 'mode': 'live'});
  check((await graph(frozen)).links(frozen).single['effective'] == 'live');
  final input = (await rows(frozen)).single['id'];
  for (final action in ['replace', 'exclude', 'inherit']) {
    await owner.edit(await current(frozen), {
      'action': action,
      'entry': input,
      'environment': env,
      if (action == 'replace') 'value': 'custom',
    }, '');
    final state = (await graph(
      frozen,
    )).links(frozen).single['inputs'].single['origin'];
    check(
      state ==
          {
            'replace': 'override',
            'exclude': 'excluded',
            'inherit': 'reference',
          }[action],
    );
  }
  check((await rows(frozen)).single['value'] == '9001');
  await owner.configureChanges(env, 'approval', approvals: 1, set: frozen);
  final pending = await apply(frozen, {'action': 'remove', 'reference': ref});
  check(pending['status'] == 'pending' && (await rows(frozen)).isNotEmpty);
  final review = await recipient.inspectChange(
    project,
    (await recipient.reviews(reviewer)).single,
    reviewer: reviewer,
    code: code,
  );
  await recipient.decideChange(review, 'approve', reviewer: reviewer);
  final item = (await owner.changes(frozen)).first;
  await owner.decideChange(await owner.inspectChange(project, item), 'publish');
  check((await rows(frozen)).isEmpty);
}

Future<void> exerciseSchemas(
  ConnectedWorkspace owner,
  ConnectedWorkspace recipient,
  String project,
  String env,
  Json reviewer,
  String code,
) async {
  final set = await owner.createSet(project, 'Typed API');
  final other = await owner.createEnvironment(project, 'Schema test');
  Future<Json> current() => owner.head(project, set);
  Future<Json> status() async => owner.schemaView(await current(), env);
  Future<SchemaPlan> prepare(
    String layer,
    Json? rules, {
    bool strict = false,
  }) async => owner.prepareSchema(
    await current(),
    env,
    layer,
    rules == null
        ? null
        : {
            'schemaVersion': 1,
            'application': 'typed-api',
            'variables': rules,
            if (strict) 'strict': true,
          },
    [env, other],
  );
  await owner.edit(await current(), {
    'action': 'add',
    'kind': 'config',
    'environment': env,
    'name': 'POOL',
    'value': '51',
  }, '');
  check((await status())['status'] == 'unconfigured');
  final repo = await prepare('repository', {
    'POOL': {'type': 'integer', 'required': true, 'minimum': 1, 'maximum': 200},
    'LOG': {'type': 'string', 'default': 'private-fallback'},
  });
  check(
    repo.statuses[other] == 'blocked' &&
        owner.inspectSchemaPlan(repo, other)['issues'].single['code'] ==
            'required' &&
        repo.statuses[env] == 'validated' &&
        !jsonEncode(repo.report).contains('private-fallback') &&
        (await current())['revision'] == 2,
  );
  await owner.submitPrepared(repo.update, 'Install repository rules');
  final projectPlan = await prepare('project', {
    'POOL': {'maximum': 100},
  });
  await owner.submitPrepared(projectPlan.update, 'Limit pool');
  await denied(
    prepare('environment', {
      'POOL': {'minimum': 101},
    }),
    422,
  );
  await denied(
    prepare('environment', {
      'POOL': {'required': false},
    }),
    422,
  );
  final limits = {
    'POOL': {'maximum': 50},
  };
  await denied(prepare('environment', limits, strict: true), 422);
  final soft = await prepare('environment', limits);
  check(
    soft.report['issues'].single['code'] == 'maximum' &&
        soft.report['issues'].single['layer'] == 'environment',
  );
  await owner.submitPrepared(soft.update, 'Stage limit');
  final before = await current();
  final entry = owner.view(before, env)['entries'].single['id'];
  Future<Json> edit(String value) async => owner.edit(await current(), {
    'action': 'replace',
    'environment': env,
    'entry': entry,
    'value': value,
  }, '');
  final removal = await prepare('environment', null);
  await edit('42');
  await denied(owner.submitPrepared(removal.update, ''), 409);
  final historical = await owner.historicalSchema(
    await owner.history(await current()),
    before['revision'],
    env,
  );
  check(historical['status'] == 'blocked' && (await status())['ready']);
  await owner.configureChanges(env, 'approval', approvals: 1, set: set);
  final strict = await prepare('environment', limits, strict: true);
  final pending = await owner.submitPrepared(
    strict.update,
    'Enforce the environment limit',
  );
  check(pending['status'] == 'pending' && (await status())['strict'] == false);
  final review = await recipient.inspectChange(
    project,
    (await recipient.reviews(reviewer)).single,
    reviewer: reviewer,
    code: code,
  );
  await recipient.decideChange(review, 'approve', reviewer: reviewer);
  final item = (await owner.changes(set)).first;
  await owner.decideChange(await owner.inspectChange(project, item), 'publish');
  check((await status())['strict'] == true);
  await denied(edit('80'), 422);
  await owner.configureChanges(env, 'immediate', set: set);
  await owner.submitPrepared(
    (await prepare('environment', null)).update,
    'Retire environment limit',
  );
  check(
    (await status())['rules'].last['maximum'] == '100' &&
        (await status())['strict'] == false,
  );
}

Future<void> exerciseDeployments(
  ConnectedWorkspace owner,
  ConnectedWorkspace recipient,
  String project,
  String env,
) async {
  stdout.writeln('WORKLOAD');
  final key = jsonDecode(stdin.readLineSync()!);
  final principal = agentPrincipal(
    'lab-deployer',
    '00000000-0000-4000-8000-000000000002',
    key['pin'],
    jsonEncode(key['contact']),
  );
  const target = '12345678-1000-4000-8000-000000000003';
  final set = await owner.createSet(project, 'Deployment fixture');
  Future<Json> current() => owner.head(project, set);
  final first = await current();
  final saved = owner.enrollWorkload(
    first,
    env,
    'Private runner',
    target,
    principal,
  );
  check(!saved.file.contains('Private runner'));
  final profile = owner.openWorkload(first, env, saved.file);
  await denied(owner.publishRelease(first, env, profile), 469);
  await owner.edit(first, {
    'action': 'add',
    'kind': 'secret',
    'name': 'PRIVATE_INPUT',
    'value': 'synthetic-workload-marker',
    'environment': env,
  }, '');
  final head = await current();
  final overview = owner.deploymentOverview(head, env);
  check(
    overview['ready'] &&
        !jsonEncode(overview).contains('PRIVATE_INPUT') &&
        owner.workloads(set, env).single.target == target,
  );
  await denied(owner.publishRelease(head, target, profile), 468);
  final issued = await owner.publishRelease(head, env, profile);
  check(owner.savedReceipt(issued.id) == issued.receipt);
  check(
    !issued.bundle.contains('PRIVATE_INPUT') &&
        !issued.bundle.contains('synthetic-workload-marker'),
  );
  final row = (await owner.releases(set, env)).single;
  check(row['current'] == true && row['id'] == issued.id);
  await denied(recipient.releases(set, env), 403);
  await denied(
    owner.inspectRelease(head, env, row, base64.encode(List.filled(32, 0))),
    468,
  );
  final initial = await owner.inspectRelease(head, env, row, issued.receipt);
  Future<List<OwnerItem>> monitor() async => (await owner.ownerDashboard())
      .items(DateTime.now(), project: project, environment: env)
      .where((item) => item.scope.set == set)
      .toList();
  check(
    (await monitor()).any(
      (item) => item.kind == OwnerKind.unknown && item.ref == issued.id,
    ),
  );
  check(initial['observations'].isEmpty && initial['bundle'] != null);
  stdout.writeln(
    jsonEncode({
      'id': issued.id,
      'receipt': issued.receipt,
      'bundle': initial['bundle'],
    }),
  );
  check(stdin.readLineSync() == 'OBSERVED');
  final verified = await owner.inspectRelease(head, env, row, issued.receipt);
  final reports = (verified['observations'] as List).cast<Json>();
  final rawActivity =
      await owner.api.request(
            'GET',
            '/v1/sets/$set/delivery/$env/${head["revision"]}/owner',
            relationship: owner.relationship,
          )
          as Json;
  check(
    rawActivity.keys.every(
      const {
        'project',
        'set',
        'environment',
        'revision',
        'source',
        'events',
      }.contains,
    ),
  );
  for (final event in (rawActivity['events'] as List).cast<Json>()) {
    check(
      event.keys.every(
        const {'kind', 'revision', 'format', 'recorded'}.contains,
      ),
    );
  }
  final activity = await owner.delivery(project, set, env, head['revision']);
  check(
    activity.events['release']?.revision == head['revision'] &&
        activity.events['environment']?.revision == head['revision'] &&
        !activity.events.containsKey('exit'),
  );
  check(
    reports.length == 2 &&
        reports
            .map((r) => observationStatus(r, true, DateTime.now()))
            .toSet()
            .containsAll(['Match', 'Mismatch']),
  );
  check(
    (await monitor()).any(
      (item) => item.kind == OwnerKind.drift && item.ref == issued.id,
    ),
  );
  final next = await owner.publishRelease(head, env, profile);
  check(!(await monitor()).any((item) => item.ref == issued.id));
  stdout.writeln('REPLACED');
  check(stdin.readLineSync() == 'INACTIVE');
  final past = await owner.inspectRelease(head, env, row, issued.receipt);
  check(!past['current'] && past['bundle'] == null);
  final service = (await owner.reviewQueue(env)).policies['service']!;
  await owner.decideAccess(service, (
    action: 'schedule',
    reason: next.id,
    period: (mode: 'mandatory', interval: 86400, grace: 30),
  ));
  final workload = (await owner.reviewQueue(
    env,
  )).targets.singleWhere((r) => r.category == 'service');
  check(
    workload.status == 'current' &&
        workload.bindings.any((b) => b['id'] == next.id),
  );
  await owner.decideAccess(workload, (
    action: 'confirm',
    reason: next.id,
    period: null,
  ));
  await owner.withdrawRelease(set, next.id);
  final history = await owner.releases(set, env);
  check(
    history.length == 2 &&
        history.every((r) => r['withdrawn'] == true && r['current'] == false),
  );
}

Future<void> exerciseRecertification(
  ConnectedWorkspace owner,
  ConnectedWorkspace recipient,
  String env,
  Json active,
  String direct,
) async {
  final reason = id(active['id']);
  Future<ReviewQueue> queue() => owner.reviewQueue(env);
  Future<void> schedule(String category, String mode, int seconds) async {
    final policy = (await queue()).policies[category]!;
    await owner.decideAccess(policy, (
      action: 'schedule',
      reason: reason,
      period: (mode: mode, interval: seconds, grace: 0),
    ));
  }

  Future<String> decide(AccessReview item, String action) =>
      owner.decideAccess(item, (action: action, period: null, reason: reason));
  await schedule('user', 'mandatory', 1);
  await Future<void>.delayed(const Duration(milliseconds: 1200));
  await owner.processReviews(env);
  final person = (await queue()).targets.singleWhere(
    (t) => t.category == 'user' && t.bindings.any((b) => b['id'] == reason),
  );
  check(person.status == 'escalated' && person.grants > 0);
  check((await recipient.received(active)).isNotEmpty);
  await decide(person, 'confirm');
  await denied(decide(person, 'confirm'), 409);
  await schedule('user', 'advisory', 86400);
  await schedule('organization', 'enforced', 86400);
  final supplier = (await queue()).targets.singleWhere(
    (r) => r.category == 'organization',
  );
  check(supplier.grants > 0 && supplier.envelopes > 0);
  final receipt = await decide(supplier, 'suspend');
  await denied(recipient.received(active), 403);
  final blocked = await queue();
  final retired = blocked.targets.singleWhere(
    (r) => r.target == supplier.target,
  );
  check(
    retired.status == 'suspended' &&
        retired.bindings.isEmpty &&
        retired.lastDecision == receipt,
  );
  check(blocked.targets.any((r) => r.bindings.any((b) => b['id'] == direct)));
  await decide(retired, 'reinstate');
  await denied(recipient.received(active), 403);
  await schedule('user', 'enforced', 1);
  await Future<void>.delayed(const Duration(milliseconds: 1200));
  await owner.processReviews(env);
  check(
    (await queue()).targets.any(
      (r) => r.category == 'user' && r.status == 'suspended',
    ),
  );
  final recent = await owner.reviewHistory(env);
  final event = recent.singleWhere((r) => r['id'] == receipt);
  check(
    event['action'] == 'suspend' &&
        event['envelopes'] == supplier.envelopes &&
        event['grants'] == supplier.grants &&
        event['reason'] == reason,
  );
  check(recent.any((r) => r['action'] == 'automatic' && r['actor'] == null));
  check(
    (await owner.reviewHistory(env, before: recent.first['ordinal'])).length ==
        recent.length - 1,
  );
}

Future<void> exerciseRotations(
  ConnectedWorkspace owner,
  ConnectedWorkspace recipient,
  String project,
  String env,
) async {
  final bootstrap = jsonDecode(stdin.readLineSync()!);
  final principal = agentPrincipal(
    'lab-agent',
    '00000000-0000-4000-8000-000000000007',
    bootstrap['pin'],
    jsonEncode(bootstrap['contact']),
  );
  final set = await owner.createSet(project, 'Managed provider');
  Future<Json> current() => owner.head(project, set);
  final provider = bootstrap['binding'];
  await owner.edit(await current(), {
    'action': 'add',
    'kind': 'secret',
    'name': 'PRIVATE_API_CREDENTIAL',
    'value': 'envarin-provider:$provider',
    'environment': env,
  }, '');
  final head = await current();
  final entry = owner.view(head, env)['entries'].single['id'];
  stdout.writeln(
    jsonEncode({
      'project': project,
      'set': set,
      'environment': env,
      'entry': entry,
    }),
  );
  final scope = rotationScope(stdin.readLineSync()!, project, set, env);
  final change = await owner.enrollAgent(
    head,
    env,
    'rotate',
    principal,
    '',
    rotation: scope,
  );
  final active = await current();
  final roster = await owner.agentOverview(active, env);
  final binding = change['binding'];
  stdout.writeln(
    jsonEncode({
      'set': set,
      'environment': env,
      'binding': binding,
      'owner': roster['owner'],
      'revision': active['revision'],
      'anchor': roster['anchor'],
    }),
  );
  Future<Json> read() async =>
      (await owner.agentOverview(active, env))['agents'].single;
  Future<void> cycle(String status) async {
    stdout.writeln('POLL');
    check(stdin.readLineSync() == status);
  }

  await cycle('retry');
  final first = await read();
  check(
    first['rotation_name'] == 'PRIVATE_API_CREDENTIAL' &&
        first['invalid'] != true,
  );
  final failed = first['monitor'] as RotationStatus;
  check(
    failed.failures == 1 &&
        failed.phase == 'retiring' &&
        failed.expiration(failed.issued) == 'Overdue',
  );
  await denied(
    recipient.api.request(
      'POST',
      '/v1/agents/sets/$set/$binding/rotation/request',
      relationship: recipient.relationship,
      data: {},
    ),
    403,
  );
  final repair = await owner.requestRotation(first, 'recover');
  await denied(owner.requestRotation(first, 'recover'), 409);
  check(((await read())['monitor'] as RotationStatus).pendingId == repair);
  await cycle('verified');
  await denied(owner.requestRotation(first, 'recover'), 409);
  final working = await read();
  final verified = working['monitor'] as RotationStatus;
  check(
    verified.ack == repair &&
        verified.phase == 'verified' &&
        verified.failures == 0,
  );
  final at = verified.issued + 3600;
  await owner.requestRotation(working, 'schedule', at: at);
  await cycle('scheduled');
  final early = await read();
  check((early['monitor'] as RotationStatus).early == at);
  await owner.requestRotation(early, 'cancel');
  await cycle('cancelled');
  await owner.requestRotation(await read(), 'emergency');
  await cycle('verified');
  await owner.requestRotation(await read(), 'reconcile');
  await cycle('consistent');
  final checked = (await read())['monitor'] as RotationStatus;
  check(
    checked.status['reconciliation']['status'] == 'consistent' &&
        checked.early == null,
  );
  await owner.removeAgent(active, binding, 'End rotation lab');
  await denied(owner.requestRotation(working, 'emergency'), 403);
  stdout.writeln('ROTATED');
}

Future<void> exerciseDirect(
  ConnectedWorkspace owner,
  ConnectedWorkspace recipient,
  String project,
  String env,
  Json reviewer,
  String code,
) async {
  final set = await owner.createSet(project, 'Credential source');
  final linked = await owner.createSet(project, 'Linked service');
  Future<Json> current() => owner.head(project, set);
  stdout.writeln('DIRECT');
  final initial = jsonDecode(stdin.readLineSync()!);
  await owner.edit(await current(), {
    'action': 'add',
    'kind': 'secret',
    'name': 'DIRECT_FIXTURE',
    'environment': env,
    'value': initial['value'],
  }, '');
  final entry = owner.view(await current(), env)['entries'].single['id'];
  final graph = owner.referenceGraph(
    await owner.head(project, linked),
    await owner.peers(linked),
    env,
  );
  final plan = await owner.prepareReference(graph, {
    'action': 'link',
    'source': set,
    'mode': 'live',
    'selection': {'type': 'entry', 'entry': entry, 'kind': 'secret'},
  });
  await owner.submitPrepared(plan, 'Link consumer');
  await owner.configureChanges(env, 'approval', approvals: 1, set: linked);
  final binding = initial['binding'];
  stdout.writeln(
    jsonEncode({
      'project': project,
      'environment': env,
      'set': set,
      'consumer': linked,
      'entry': entry,
    }),
  );
  Future<void> pair() async {
    await owner.connectRotation(await current(), env, stdin.readLineSync()!);
    check(
      owner.directItems(await current(), env).single.item['binding'] == binding,
    );
  }

  await pair();
  Future<DirectSnapshot> step([DirectSnapshot? shown]) async =>
      owner.runDirect(await current(), env, binding, advance: shown);
  final ready = await step();
  check(ready.status == 'current');
  final pending = await step(ready);
  check(
    pending.status == 'awaiting-approval' &&
        pending.approval!.pending &&
        pending.action == null,
  );
  await denied(step(ready), 409);
  final review = await recipient.inspectChange(
    project,
    (await recipient.reviews(reviewer)).single,
    reviewer: reviewer,
    code: code,
  );
  check(review.change == pending.approval!.change);
  await recipient.decideChange(review, 'approve', reviewer: reviewer);
  final approved = await step();
  check(approved.approval!.canPublish);
  final deploying = await step(approved);
  check(
    deploying.status == 'awaiting-adoption' &&
        deploying.result['releases'].length == 2,
  );
  final value = await owner.reveal(await current(), env, entry);
  check(
    value != initial['value'] && !jsonEncode(deploying.result).contains(value),
  );
  stdout.writeln(jsonEncode(deploying.result['releases']));
  check(stdin.readLineSync() == 'MIXED');
  final mismatch = await step();
  check(
    mismatch.status == 'awaiting-adoption' &&
        mismatch.observations.values.any((r) => r.values.contains('mismatch')),
  );
  stdout.writeln('RECHECK');
  check(stdin.readLineSync() == 'MATCHED');
  final gate = await step(mismatch);
  check(gate.retirement);
  stdout.writeln('INVALIDATE');
  check(stdin.readLineSync() == 'CHANGED');
  final stopped = await step(gate);
  check(stopped.status == 'awaiting-adoption' && !stopped.retirement);
  stdout.writeln('REPAIR');
  check(stdin.readLineSync() == 'RESTORED');
  final again = await step(stopped);
  check(again.retirement);
  final unknown = await step(again);
  check(
    unknown.status == 'revocation-unconfirmed' && unknown.phase == 'retiring',
  );
  owner.disconnectRotation();
  stdout.writeln('RECONNECT');
  await pair();
  final observed = await step();
  check(observed.status == 'revocation-observed');
  final verified = await step(observed);
  check(
    verified.status == 'verified' &&
        verified.result['verification']['previous_status'] == 'revoked' &&
        verified.result['verification']['status'] == 'active',
  );
  final reloaded = await step();
  check(
    reloaded.phase == 'verified' &&
        reloaded.result['releases'].length == 2 &&
        reloaded.result['checkedAtRetirement'] == true &&
        reloaded.result['schedule']['status'] == 'current',
  );
  check(owner.directItems(await current(), env).single.snapshot == reloaded);
  owner.disconnectRotation();
  stdout.writeln('DIRECT_OK');
}

Future<void> exerciseLease(
  ConnectedWorkspace owner,
  ConnectedWorkspace recipient,
  String project,
  String env,
  Json reviewer,
  String code,
) async {
  stdout.writeln('LEASE');
  final input = jsonDecode(stdin.readLineSync()!);
  final profile = LeaseProfile.parse(base64.decode(input['profile']));
  final set = await owner.createSet(project, 'Leased worker');
  Future<Json> current() => owner.head(project, set);
  final doc = await current();
  final setup = owner.identitiesFor(doc, env)..lease = profile;
  check(setup.lease!.binding == input['binding']);
  await owner.configureChanges(env, 'approval', approvals: 1, set: set);
  final proposal = await owner.prepareLease(doc, env, profile);
  final result = await owner.submitPrepared(
    proposal,
    'Bind the approved database lease profile',
  );
  check(
    result['status'] == 'pending' &&
        owner.deploymentOverview(await current(), env)['lease']['present'] ==
            false,
  );
  final review = await recipient.inspectChange(
    project,
    (await recipient.reviews(reviewer)).single,
    reviewer: reviewer,
    code: code,
  );
  await recipient.decideChange(review, 'approve', reviewer: reviewer);
  final signed = await owner.inspectChange(
    project,
    (await owner.changes(set)).first,
  );
  await owner.decideChange(signed, 'publish');
  final active = await current();
  final lease = owner.deploymentOverview(active, env)['lease'];
  check(
    leaseReady(lease) &&
        lease['binding'] == profile.binding &&
        !jsonEncode(active).contains(profile.binding),
  );
  await denied(owner.prepareLease(active, env, profile), 479);
  final machine = owner.enrollWorkload(
    active,
    env,
    'Leased deployment',
    newWorkloadTarget(),
    agentPrincipal(
      'lab-leased',
      '00000000-0000-4000-8000-000000000009',
      input['pin'],
      jsonEncode(input['contact']),
    ),
  );
  final trust = input['trust'] as Json?;
  TrustRecord? initial;
  BootPolicy policy(
    String pin,
    String ak,
    String digest,
    int silence, [
    String? verifier,
  ]) => BootPolicy(
    purpose: 'workload',
    client: machine.client,
    subject: machine.subject,
    pin: pin,
    ak: ak,
    pcrs: '7',
    digest: digest,
    seconds: 45,
    silence: silence,
    verifier: verifier,
  );
  if (trust != null) {
    await denied(recipient.trustInventory(active, env), 403);
    initial = await owner.authorizeDevice(
      active,
      env,
      machine.target,
      policy(machine.pin, trust['keys'][1], trust['old'], 300),
    );
    check(initial.seen == null && !initial.suspended);
    final reserve = trust['reserve'][0];
    await owner.authorizeDevice(
      active,
      env,
      newWorkloadTarget(),
      policy(reserve['pin'], reserve['ak'], trust['old'], 30),
    );
  }
  final issued = await owner.publishRelease(active, env, machine);
  stdout.writeln(jsonEncode({'id': issued.id, 'receipt': issued.receipt}));
  check(stdin.readLineSync() == 'CLEAN');
  final row = (await owner.releases(set, env)).single;
  final data = await owner.inspectRelease(active, env, row, issued.receipt);
  final report = data['observations'].single;
  check(
    report['mode'] == 'exit' &&
        report['success'] == true &&
        report['lease']['renewed'] == true &&
        report['lease']['cleanup'] == true,
  );
  if (trust != null) {
    final list = await owner.trustInventory(active, env);
    check(list.singleWhere((r) => r.target == machine.target).seen != null);
    stdout.writeln('DRIFT');
    final replacement = jsonDecode(stdin.readLineSync()!);
    final inventory = await owner.trustInventory(active, env);
    final old = inventory.singleWhere((r) => r.target == machine.target);
    final silent = inventory.singleWhere((r) => r.target != machine.target);
    check(silent.suspended && silent.reason == 'silence');
    check(
      old.suspended &&
          old.reason == 'measurement' &&
          old.signedId == initial!.stateId,
    );
    final next = policy(
      replacement['pin'],
      trust['keys'][0],
      trust['new'],
      300,
      replacement['verifier'],
    );
    await denied(
      owner.authorizeDevice(
        active,
        env,
        machine.target,
        old.policy,
        previous: old,
      ),
      481,
    );
    await denied(
      owner.authorizeDevice(
        active,
        env,
        machine.target,
        next,
        previous: initial,
      ),
      409,
    );
    final profile = owner.enrollWorkload(
      active,
      env,
      'Replacement',
      machine.target,
      agentPrincipal(
        machine.client,
        machine.subject,
        next.pin,
        jsonEncode(replacement['contact']),
      ),
    );
    final recovered = await owner.authorizeDevice(
      active,
      env,
      machine.target,
      next,
      previous: old,
    );
    check(
      recovered.baseline['fields'][4] == old.stateId && recovered.seen == null,
    );
    await denied(owner.publishRelease(active, env, machine), 403);
    final fresh = await owner.publishRelease(active, env, profile);
    final settings = recovered.profiles({
      'server': replacement['pins']['server'],
      'client': replacement['pins']['client'],
      'owner': recovered.ownerContactPin,
      'id': recovered.signedId,
      'port': '19443',
      'bind': '127.0.0.1',
      'host': '127.0.0.1',
      'chain': 'no',
    }, recovered.checked);
    stdout.writeln(
      jsonEncode({
        'id': fresh.id,
        'receipt': fresh.receipt,
        'config': {
          'packet': jsonDecode(settings['signed.json']!),
          'profiles': {
            'server': jsonDecode(settings['server.json']!),
            'relay': jsonDecode(settings['relay.json']!),
          },
        },
      }),
    );
    check(stdin.readLineSync() == 'RECOVERED');
    final monitored = (await owner.trustInventory(
      active,
      env,
    )).singleWhere((r) => r.target == machine.target);
    final events = monitored.history.map((e) => e.result).toList();
    check(
      monitored.health != null &&
          monitored.health!.fingerprints.length == 3 &&
          monitored.health!.status(monitored.checked) == 'Renew soon' &&
          events.first == 'unconfirmed' &&
          events.contains('monitored') &&
          events.contains('measurement') &&
          events.contains('replaced') &&
          events.contains('local'),
    );
    check(
      (await owner.trustInventory(
            active,
            env,
          )).singleWhere((r) => r.target == machine.target).seen !=
          null,
    );
    check(
      (await owner.releases(
            set,
            env,
          )).singleWhere((r) => r['id'] == issued.id)['withdrawn'] ==
          true,
    );
    await owner.withdrawRelease(set, fresh.id);
  } else {
    await owner.withdrawRelease(set, issued.id);
  }
  await owner.configureChanges(env, 'immediate', set: set);
  await owner.submitPrepared(
    await owner.prepareLease(active, env, null),
    'End lease issuance',
  );
  check(
    owner.deploymentOverview(await current(), env)['lease']['present'] == false,
  );
  await owner.edit(await current(), {
    'action': 'add',
    'kind': 'secret',
    'name': 'DB_PASSWORD',
    'environment': env,
    'value': 'SYNTHETIC_CONFLICT',
  }, '');
  await denied(owner.prepareLease(await current(), env, profile), 479);
  stdout.writeln('LEASE_OK');
}
