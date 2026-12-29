import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart';

void _check(bool valid, String reason) {
  if (!valid) throw StateError(reason);
}

/// Simulated untrusted storage. Only serialized public and encrypted objects
/// are admitted here. Direct enrollment pins and approval receipts bypass it.
final class _Store {
  final Participant peer;
  _Store(this.peer);
  Future<void> put(String key, Json object) async {
    final encoded = jsonEncode(object);
    for (final marker in [
      'DEMO_QUEUE_TOKEN',
      'DEMO_OTHER_TOKEN',
      '"pin":',
      '"receipt":',
      '"private":',
      '"plaintext":',
    ]) {
      _check(!encoded.contains(marker), 'Unexpected data in storage');
    }
    await peer.request('put', {'key': key, 'object': object});
  }

  Future<Json> get(String key) async =>
      await peer.request('get', {'key': key}) as Json;
}

Future<Json> runScenario({void Function(Json)? onStandby}) async {
  const owner = LabRole.owner,
      writer = LabRole.writer,
      approver = LabRole.approver,
      developer = LabRole.developer,
      deployment = LabRole.deployment,
      recovery = LabRole.recovery;
  final devices = <LabRole, Participant>{};
  final store = _Store(await Participant.storage());
  final checks = <String>[];
  Future<void> deny(
    String label,
    Participant peer,
    String op,
    Json args,
  ) async {
    try {
      await peer.request(op, args);
    } on Rejected {
      checks.add(label);
      return;
    }
    throw StateError('Unexpected authorization for $label');
  }

  try {
    final directory = <String, dynamic>{};
    final pins = <String, dynamic>{};
    late Json otherDevice;
    for (final role in [
      owner,
      writer,
      approver,
      developer,
      deployment,
      recovery,
    ]) {
      final device = devices[role] = await Participant.start(role);
      final identity = await Participant.start(role, identity: true);
      try {
        final root = await identity.request('public');
        Future<Json> certify(Participant target) async {
          final proof = await target.request('prove', {'root': root});
          final envelope = await identity.request('challenge', {
            'proof': proof,
          });
          if (target != device) {
            await deny(
              'enrollment challenge to a different device',
              device,
              'answer',
              {'envelope': envelope},
            );
          }
          final answer = await target.request('answer', {'envelope': envelope});
          final certificate =
              await identity.request('certify', {'answer': answer}) as Json;
          if (role == owner) {
            await deny('replayed enrollment answer', identity, 'certify', {
              'answer': answer,
            });
          }
          return certificate;
        }

        final enrollment = await certify(device);
        directory[role.name] = enrollment['certificate'];
        pins[role.name] = enrollment['pin'];
        if (role == deployment) {
          final spare = await Participant.start(role);
          try {
            otherDevice = await certify(spare);
            _check(
              otherDevice['pin'] != pins[role.name],
              'Duplicate enrollment',
            );
          } finally {
            await spare.close();
          }
        }
      } finally {
        await identity.close();
      }
    }
    await store.put('directory', directory);
    final admin = devices[owner]!;
    final supplier = devices[writer]!;
    final reviewer = devices[approver]!;
    final custodian = devices[recovery]!;
    final service = devices[deployment]!;
    final direct = devices[developer]!;
    final replacement = await store.get('directory');
    replacement['deployment'] = otherDevice['certificate'];
    await deny('certified but unapproved second device', admin, 'bind', {
      'directory': replacement,
      'pins': pins,
    });
    final swapped = await store.get('directory');
    swapped['developer'] = swapped['writer'];
    await deny('supplier substituted for direct relationship', admin, 'bind', {
      'directory': swapped,
      'pins': pins,
    });
    for (final device in devices.values) {
      await device.request('bind', {
        'directory': await store.get('directory'),
        'pins': pins,
      });
    }
    await deny('in-session device replacement', admin, 'bind', {
      'directory': replacement,
      'pins': {...pins, 'deployment': otherDevice['pin']},
    });
    await store.put('base', await admin.request('seed'));
    final write = {'base': await store.get('base')};
    await deny('developer writes as supplier', direct, 'write', write);
    await store.put('proposal', await supplier.request('write', write));
    final change = {'change': await store.get('proposal')};
    await deny('self approval', supplier, 'approve', change);
    final altered = await store.get('proposal');
    altered['body']['replacement']['scope'] = 'production/b/1';
    await deny('changed entry', reviewer, 'approve', {'change': altered});
    final corrupted = await store.get('proposal');
    corrupted['body']['replacement']['fields'][1]['encrypted']['ciphertext'] =
        'AAAA';
    await deny('modified ciphertext', reviewer, 'approve', {
      'change': corrupted,
    });
    // Two independently signed proposals. Only the second approval is current.
    final obsolete = await reviewer.request('approve', change);
    final prior = await custodian.request('attest', {
      'approval': obsolete['approval'],
    });
    await store.put('proposal', await supplier.request('write', write));
    final approved = await reviewer.request('approve', {
      'change': await store.get('proposal'),
    });
    await store.put('approved', approved['approval']);
    final approval = {'approval': await store.get('approved')};
    await deny('approver acts as custodian', reviewer, 'attest', approval);
    await store.put('covered', await custodian.request('attest', approval));
    final evidence = {'evidence': await store.get('covered')};
    await deny('missing approval checkpoint', admin, 'grant', evidence);
    for (final device in devices.values) {
      await device.request('checkpoint', {'receipt': approved['receipt']});
    }
    await deny('rollback of trusted checkpoint', admin, 'checkpoint', {
      'receipt': obsolete['receipt'],
    });
    await deny('old valid approval', admin, 'grant', {'evidence': prior});
    await deny('approval without recovery evidence', admin, 'grant', {
      'evidence': await store.get('approved'),
    });
    await deny('approver self-provisioning', reviewer, 'grant', evidence);
    await deny('writer grants access', supplier, 'grant', evidence);
    await store.put('release', await admin.request('grant', evidence));
    final modified = await store.get('release');
    modified['body']['deployment'][0] = modified['body']['comparison'];
    await deny('substituted recipient envelope', service, 'inspect', {
      'release': modified,
    });
    for (final field in ['ed25519', 'ml_dsa_65']) {
      final stripped = await store.get('release');
      stripped['signature'].remove(field);
      await store.put('tampered', stripped);
      await deny('missing $field release signature', service, 'inspect', {
        'release': await store.get('tampered'),
      });
      final mixed = await store.get('release');
      mixed['signature'][field] = mixed['body']['evidence']['signature'][field];
      await store.put('tampered', mixed);
      await deny('substituted $field release signature', service, 'inspect', {
        'release': await store.get('tampered'),
      });
    }
    await deny('storage attempts provisioning', store.peer, 'grant', evidence);
    final reports = <String, dynamic>{};
    for (final entry in devices.entries) {
      final role = entry.key;
      final report =
          await entry.value.request('inspect', {
                'release': await store.get('release'),
              })
              as Json;
      _check(
        report['role'] == role.name &&
            report['deployment_fields'] == (role == deployment ? 2 : 0) &&
            report['comparison'] == (role == developer ? 'different' : null) &&
            report['owner_route'] == (role == owner) &&
            report['recovery_route'] == (role == recovery),
        'Unexpected access for ${role.name}',
      );
      reports[role.name] = report;
    }
    // Test owner custody again after removing the supplier and primary holder.
    await supplier.close();
    await service.close();
    await admin.close();
    final restored = await custodian.request('inspect', {
      'release': await store.get('release'),
    });
    _check(restored['recovery_route'] == true, 'Owner recovery unavailable');
    await reviewer.close();
    await direct.close();
    await custodian.close();
    final standby = await _standby(store, deny, onStandby);
    final quorum = await _recover(store, deny);
    return {
      'standby': standby,
      'quorum': quorum,
      'participants': reports,
      'rejected': checks,
      'recovery_after_disconnect': true,
    };
  } finally {
    await Future.wait([
      store.peer.close(),
      ...devices.values.map((device) => device.close()),
    ]);
  }
}

/// Fresh one-entry archive, separate from the single-custodian deployment.
/// The dealer exits before any destination key is generated.
Future<Json> _recover(
  _Store store,
  Future<void> Function(String, Participant, String, Json) deny,
) async {
  final processes = <Participant>[];
  Future<Participant> start(String slot) async {
    final participant = await Participant.quorum(slot);
    processes.add(participant);
    return participant;
  }

  try {
    final dealer = await start('dealer');
    final issuer = await dealer.request('public');
    final owners = [for (var i = 0; i < 5; i++) await start('$i')];
    final contacts = [
      for (final owner in owners) await owner.request('public'),
    ];
    await deny('duplicate custodian key', dealer, 'create', {
      'owners': [contacts.first, ...contacts.take(4)],
    });
    final issued = await dealer.request('create', {'owners': contacts});
    await store.put('archive', issued['archive']);
    await dealer.close();
    final recipient = await start('destination');
    final other = await start('destination');
    final approved = await recipient.request('public');
    final policy = {
      'dealer': issuer['signing'],
      'archive_id': issued['archive_id'],
      'destination': approved['encryption'],
      'active': [true, true, true, true, false],
    };
    await deny('fewer than three eligible custodians', recipient, 'authorize', {
      'policy': {
        ...policy,
        'active': [true, true, false, false, false],
      },
    });
    for (final participant in [...owners, recipient, other]) {
      await participant.request('authorize', {'policy': policy});
    }
    await deny(
      'replacement target changed after approval',
      owners.first,
      'authorize',
      {
        'policy': {
          ...policy,
          'destination': (await other.request('public'))['encryption'],
        },
      },
    );
    final broken = await store.get('archive');
    broken['backup']['sealed'][0] = broken['backup']['sealed'][1];
    await deny('swapped recovery share', owners.first, 'contribute', {
      'archive': broken,
    });
    final archive = await store.get('archive');
    final request = {'archive': archive};
    await deny('retired custodian', owners.last, 'contribute', request);
    final votes = <Json>[];
    for (final i in [0, 2, 3]) {
      await store.put(
        'vote-$i',
        await owners[i].request('contribute', request),
      );
      votes.add(await store.get('vote-$i'));
    }
    await deny('repeat contribution', owners.first, 'contribute', request);
    for (final owner in owners) {
      await owner.close();
    }
    Json restore(List<Json> contributions) => {
      'archive': archive,
      'contributions': contributions,
    };
    await deny(
      'two of five',
      recipient,
      'restore',
      restore(votes.take(2).toList()),
    );
    await deny(
      'duplicate person',
      recipient,
      'restore',
      restore([votes[0], votes[1], votes[1]]),
    );
    await deny(
      'relabeled contribution',
      recipient,
      'restore',
      restore([
        votes[0],
        votes[1],
        {...votes[2], 'slot': 1},
      ]),
    );
    await deny('unapproved recipient', other, 'restore', restore(votes));
    final result = await recipient.request('restore', restore(votes)) as Json;
    _check(
      result['verified'] == true &&
          result['distinct_owners'] == 3 &&
          result['mode'] == 'ordinary_reconstruction',
      'Recovery failed',
    );
    await deny('replayed restoration', recipient, 'restore', restore(votes));
    return result;
  } finally {
    await Future.wait(processes.map((peer) => peer.close()));
  }
}

/// Three custodians release fragments of a machine-encrypted envelope only.
Future<Json> _standby(
  _Store store,
  Future<void> Function(String, Participant, String, Json) deny,
  void Function(Json)? onStandby,
) async {
  final processes = <Participant>[];
  Future<Participant> start(String slot) async {
    final endpoint = await Participant.standby(slot);
    processes.add(endpoint);
    return endpoint;
  }

  final temp = await Directory.systemTemp.createTemp('envarin-identity-');
  final directory = Directory('${temp.path}/deployment');
  final random = Random.secure();
  String generate() =>
      base64Encode(List.generate(32, (_) => random.nextInt(256)));
  final rootPass = generate();
  final devicePass = generate();
  Future<Participant> vault(
    String operation,
    List<String> secrets, {
    String label = 'spare',
    LabRole role = LabRole.deployment,
  }) async {
    final p = await Participant.vault(
      role,
      operation,
      directory,
      label,
      secrets,
    );
    processes.add(p);
    return p;
  }

  Future<Json> manage(String op, List<String> secrets) async {
    final p = await vault(op, secrets);
    try {
      return await p.request('info') as Json;
    } finally {
      await p.close();
    }
  }

  try {
    final identity = await manage('init', [rootPass]);
    final enrollment = await manage('add', [rootPass, devicePass]);
    final checked = await manage('check', [devicePass]);
    _check(
      identity['identity'] == checked['identity'] &&
          jsonEncode(checked) == jsonEncode(enrollment),
      'Device changed on restart',
    );
    await deny(
      'wrong device unlock secret',
      await vault('check', [generate()]),
      'info',
      {},
    );
    await deny(
      'wrong relationship',
      await vault('check', [devicePass], role: LabRole.writer),
      'info',
      {},
    );
    await deny(
      'temporary browser persistence',
      await vault('check', [devicePass], role: LabRole.developer),
      'info',
      {},
    );
    final dealer = await start('dealer');
    final issuer = await start('issuer');
    var workload = await vault('standby', [devicePass]);
    final owners = [for (var i = 0; i < 5; i++) await start('$i')];
    final contacts = [
      for (final owner in owners) await owner.request('public'),
    ];
    final roster = {
      'dealer': await dealer.request('public'),
      'issuer': await issuer.request('public'),
      'workload': await workload.request('public'),
      'custodians': contacts,
    };
    await deny('custodian also designated as standby', dealer, 'bind', {
      'roster': {...roster, 'workload': contacts.first},
    });
    for (final endpoint in [issuer, dealer, workload, ...owners]) {
      await endpoint.request('bind', {'roster': roster});
    }
    final issued = await dealer.request('create');
    await store.put('standby', issued['archive']);
    await dealer.close();
    await workload.close();
    workload = await vault('standby', [devicePass]);
    await workload.request('bind', {'roster': roster});
    for (final endpoint in [issuer, workload, ...owners]) {
      await endpoint.request('checkpoint', {
        'archive_id': issued['archive_id'],
      });
    }
    final archive = await store.get('standby');
    final args = {'archive': archive};
    await deny(
      'administrator claims workload access',
      owners.first,
      'claim',
      args,
    );
    final claim = await workload.request('claim', args);
    final order = {
      ...args,
      'claim': claim,
      'active': [true, true, true, true, false],
    };
    await deny(
      'custodian authorizes own recovery',
      owners.first,
      'approve',
      order,
    );
    final permit = await issuer.request('approve', order);
    await issuer.close();
    await store.put('permit', permit);
    final altered = await store.get('permit');
    altered['order']['operation'] = 'plaintext';
    await deny('change standby to plaintext', owners.first, 'contribute', {
      ...args,
      'permit': altered,
    });
    final approved = {...args, 'permit': await store.get('permit')};
    await deny(
      'retired standby custodian',
      owners.last,
      'contribute',
      approved,
    );
    final votes = <Json>[];
    for (final i in [0, 1, 3]) {
      await store.put(
        'standby-$i',
        await owners[i].request('contribute', approved),
      );
      votes.add(await store.get('standby-$i'));
    }
    await deny('custodian receives standby result', owners[2], 'restore', {
      ...approved,
      'votes': votes,
    });
    for (final owner in owners) {
      await owner.close();
    }
    await deny('insufficient standby quorum', workload, 'restore', {
      ...approved,
      'votes': votes.take(2).toList(),
    });
    await deny('duplicate standby custodian', workload, 'restore', {
      ...approved,
      'votes': [votes[0], votes[1], votes[0]],
    });
    final complete = {...approved, 'votes': votes};
    onStandby?.call({'roster': roster, ...complete});
    final result = await workload.request('restore', complete) as Json;
    _check(
      result['mode'] == 'pre_enrolled_workload' &&
          result['verified'] == true &&
          result['distinct_owners'] == 3,
      'Standby failed',
    );
    await deny('replayed standby activation', workload, 'restore', complete);
    final open = await vault('standby', [devicePass]);
    await open.request('public');
    await manage('revoke', [rootPass]);
    await deny('revoked running device', open, 'public', {});
    await deny(
      'revoked device after restart',
      await vault('check', [devicePass]),
      'info',
      {},
    );
    return {...result, 'restarted': true, 'revocation_verified': true};
  } finally {
    try {
      await Future.wait(processes.map((p) => p.close()));
    } finally {
      await temp.delete(recursive: true);
    }
  }
}
