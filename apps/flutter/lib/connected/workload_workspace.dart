part of 'workspace.dart';

bool leaseReady(Json? status) =>
    status != null &&
    (status['present'] == false ||
        status['valid'] == true && status['conflict'] == false);

String prettyIdentity(Object value) =>
    '${const JsonEncoder.withIndent("  ").convert(value)}\n';

/// Local drafts use the same scope as encrypted releases. Only a profile's
/// digest goes into revisions. Federation plans are for the offline realm tool.
class IdentitySetup {
  LeaseProfile? lease;
  FederationPlan? plan;
  final devices = <String, DevicePlan>{};
  void remember(DevicePlan plan) {
    for (final existing in devices.values) {
      if (existing.client != plan.client &&
          (existing.directory == plan.directory ||
              existing.path == plan.path ||
              existing.directory.startsWith('${plan.directory}/') ||
              plan.directory.startsWith('${existing.directory}/')))
        throw const Failure(480);
    }
    devices[plan.client] = plan;
  }
}

extension IdentityWorkspace on ConnectedWorkspace {
  IdentitySetup identitiesFor(Json doc, String environment) {
    if (_keys == null) throw const Failure(403);
    return _identityPlans.putIfAbsent((
      id(doc['project']),
      id(doc['set']),
      id(environment),
    ), IdentitySetup.new);
  }

  Future<PreparedUpdate> prepareLease(
    Json doc,
    String env,
    LeaseProfile? profile,
  ) async {
    final lease = deploymentOverview(doc, env)['lease'] as Json;
    final entry = lease['entry'];
    if (lease['local'] != true ||
        (profile == null && lease['present'] != true) ||
        (profile != null &&
            (lease['conflict'] != false ||
                lease['binding'] == profile.binding && lease['valid'] == true)))
      throw const Failure(479);
    return prepareEdit(doc, {
      'action': profile == null
          ? 'exclude'
          : entry == null
          ? 'add'
          : 'replace',
      if (entry != null) 'entry': entry,
      if (entry == null) ...{'kind': 'secret', 'name': LeaseProfile.marker},
      if (profile != null) 'value': profile.binding,
      'environment': id(env),
    });
  }
}

void _valid(bool value) {
  if (!value) throw const Failure(478);
}

bool _https(String text) {
  final uri = Uri.tryParse(text);
  return uri != null &&
      uri.scheme == 'https' &&
      uri.host.isNotEmpty &&
      uri.userInfo.isEmpty &&
      !uri.hasQuery &&
      !uri.hasFragment &&
      uri.toString() == text &&
      !RegExp(r'[\s@\\*]').hasMatch(text) &&
      uri.pathSegments.every((s) => s != '.' && s != '..');
}

class FederatedClient {
  final String kind, alias, client, subject;
  final String? issuer, jwks;
  FederatedClient(
    this.kind,
    this.alias,
    this.client,
    this.subject, {
    this.issuer,
    this.jwks,
  }) {
    for (final text in [alias, client]) {
      _valid(RegExp(r'^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$').hasMatch(text));
    }
    _valid(
      subject.length <= 512 && !RegExp(r'[\x00-\x1f\x7f*]').hasMatch(subject),
    );
    if (kind == 'kubernetes') {
      final parts = subject.split(':');
      bool label(String s) =>
          RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$').hasMatch(s);
      _valid(
        parts.length == 4 &&
            parts[0] == 'system' &&
            parts[1] == 'serviceaccount' &&
            label(parts[2]) &&
            parts[3].length <= 253 &&
            parts[3].split('.').every(label) &&
            issuer != null &&
            jwks != null &&
            _https(issuer!) &&
            _https(jwks!) &&
            Uri.parse(issuer!).host != 'token.actions.githubusercontent.com',
      );
    } else {
      _valid(
        kind == 'github' &&
            issuer == null &&
            jwks == null &&
            RegExp(
              r'^repo:[a-zA-Z0-9_.-]+(?:@[0-9]+)?/[a-zA-Z0-9_.-]+(?:@[0-9]+)?:(?:ref:refs/heads/[a-zA-Z0-9_./-]+|environment:[a-zA-Z0-9_.% -]+)$',
            ).hasMatch(subject) &&
            subject == subject.trim() &&
            !subject.endsWith('/') &&
            !subject.contains('..'),
      );
    }
  }
  String get source => issuer ?? 'https://token.actions.githubusercontent.com';
  Json get provider => {
    'kind': kind,
    'alias': alias,
    if (issuer != null) ...{'issuer': issuer, 'jwks': jwks},
  };

  /// A merge fragment for the pod template, never a bearer token.
  Json projection(
    String audience, {
    bool vault = false,
    DevicePlan? device,
    String? cloudAudience,
  }) {
    _valid(kind == 'kubernetes' && _https(audience));
    const mount = '/run/envarin/identity';
    device?.verifyMapping(this, audience);
    _valid(!vault || device == null || device.purpose == 'workload');
    if (cloudAudience != null) {
      _valid(
        device != null &&
            device.cloud &&
            device.provider['token_file'] == '$mount/provider.jwt' &&
            !{audience, 'vault'}.contains(cloudAudience) &&
            RegExp(r'^[a-zA-Z0-9.:/_-]{1,512}$').hasMatch(cloudAudience),
      );
    }
    return {
      'metadata': {'namespace': subject.split(':')[2]},
      'spec': {
        'serviceAccountName': subject.split(':').last,
        'automountServiceAccountToken': false,
        'volumes': [
          {
            'name': 'envarin-identity',
            'projected': {
              'sources': [
                for (final pair in [
                  (audience, 'keycloak.jwt'),
                  if (vault) ('vault', 'vault.jwt'),
                  if (cloudAudience != null) (cloudAudience, 'provider.jwt'),
                ])
                  {
                    'serviceAccountToken': {
                      'audience': pair.$1,
                      'path': pair.$2,
                      'expirationSeconds': 600,
                    },
                  },
              ],
            },
          },
        ],
        'containers': [
          {
            'name': 'workload',
            'env': [
              {
                'name': 'ENVARIN_KUBERNETES_TOKEN_FILE',
                'value': '$mount/keycloak.jwt',
              },
              if (device != null) ...[
                {'name': 'ENVARIN_DEVICE_PROFILE', 'value': device.path},
                {
                  'name': 'ENVARIN_DEVICE_PROFILE_SHA256',
                  'value': device.digest,
                },
              ],
            ],
            'volumeMounts': [
              {
                'name': 'envarin-identity',
                'mountPath': mount,
                'readOnly': true,
              },
            ],
          },
        ],
      },
    };
  }

  Json runner({
    required String audience,
    required String api,
    required String set,
    required String environment,
    required String owner,
    required String directory,
    required String label,
    String? deviceProfile,
  }) {
    _valid(
      kind == 'github' &&
          _https(audience) &&
          _https(api) &&
          Uri.parse(api).origin == api &&
          validReceipt(owner) &&
          LeaseProfile.absolute(directory) &&
          RegExp(r'^[a-zA-Z0-9_-]{1,64}$').hasMatch(label) &&
          (deviceProfile == null || LeaseProfile.absolute(deviceProfile)),
    );
    return {
      'directory': directory,
      'label': label,
      'issuer': audience,
      'api': api,
      'client': client,
      'set': id(set),
      'environment': id(environment),
      'owner_pin': owner,
      if (deviceProfile != null) 'device_profile': deviceProfile,
    };
  }

  String actionStep(String commit, int revision, {required bool protected}) {
    _valid(
      kind == 'github' &&
          RegExp(r'^[a-f0-9]{40}$').hasMatch(commit) &&
          revision > 0,
    );
    return [
      'permissions:',
      '  contents: read',
      '  id-token: write',
      'steps:',
      '  - uses: Envarin/envarin/integrations/github-actions@$commit',
      if (!protected) ...[
        '    env:',
        r'      ENVARIN_DEVICE_PASSWORD: ${{ secrets.ENVARIN_CI_PASSWORD }}',
      ],
      '    with:',
      '      mode: submit-oidc',
      '      bin: /opt/envarin/bin',
      '      schema: target/envarin-schema.json',
      '      profile: /etc/envarin/ci-profile.json',
      "      revision: '$revision'",
      '',
    ].join('\n');
  }
}

class FederationPlan {
  final String audience;
  final List<FederatedClient> clients;
  FederationPlan(this.audience, Iterable<FederatedClient> rows)
    : clients = List.unmodifiable(rows) {
    _valid(
      _https(audience) &&
          Uri.parse(audience).path.isNotEmpty &&
          !audience.endsWith('/') &&
          clients.isNotEmpty &&
          clients.length <= 64,
    );
    final aliases = <String, String>{}, issuers = <String, String>{};
    final ids = <String>{}, subjects = <(String, String)>{};
    for (final r in clients) {
      final definition = jsonEncode(r.provider);
      _valid(
        ids.add(r.client) &&
            subjects.add((r.source, r.subject)) &&
            aliases.putIfAbsent(r.alias, () => definition) == definition &&
            issuers.putIfAbsent(r.source, () => r.alias) == r.alias,
      );
    }
  }

  Json export() {
    final providers = <String, Json>{};
    for (final row in clients) {
      final group = providers.putIfAbsent(
        row.alias,
        () => {...row.provider, 'clients': <String, String>{}},
      );
      group['clients'][row.client] = row.subject;
    }
    return {'audience': audience, 'providers': providers.values.toList()};
  }

  factory FederationPlan.parse(String text) {
    try {
      _valid(utf8.encode(text).length <= 65536);
      final doc = parseOperatorFile(text);
      _valid(doc.length == 2);
      final rows = <FederatedClient>[];
      final aliases = <String>{};
      for (final p in (doc['providers'] as List).cast<Json>()) {
        _valid(
          aliases.add(p['alias']) &&
              (p['clients'] as Json).isNotEmpty &&
              p.keys.every(
                (k) => {
                  'kind',
                  'alias',
                  'clients',
                  if (p['kind'] == 'kubernetes') ...{'issuer', 'jwks'},
                }.contains(k),
              ),
        );
        for (final entry in (p['clients'] as Json).entries) {
          rows.add(
            FederatedClient(
              p['kind'],
              p['alias'],
              entry.key,
              entry.value,
              issuer: p['issuer'],
              jwks: p['jwks'],
            ),
          );
        }
      }
      return FederationPlan(doc['audience'], rows);
    } catch (_) {
      throw const Failure(478);
    }
  }
}
