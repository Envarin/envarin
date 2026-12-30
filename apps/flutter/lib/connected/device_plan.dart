part of 'workspace.dart';

const protectionProviders = {
  'tpm2': 'TPM 2.0',
  'pkcs11': 'PKCS#11',
  'aws-kms': 'AWS KMS',
  'azure-key-vault': 'Azure Key Vault',
  'google-kms': 'Google Cloud KMS',
};

const devicePurposes = {
  'workload': 'Deployment',
  'ci': 'Schema CI',
  'agent': 'Agent',
  'witness': 'Audit witness',
};

/// A reviewed operator file, not a credential or proof of host state.
/// Preserve exact bytes because the installed helper binds its envelope to them.
class DevicePlan {
  final String file, digest;
  final Json data, provider;
  DevicePlan._(this.file, this.digest, this.data, this.provider);
  String get label => data['label'];
  String get client => data['client'];
  String get purpose => data['purpose'];
  String get directory => data['directory'];
  String get kind => provider['type'];
  String get path => '/etc/envarin/devices/$label.json';
  bool get pinFile => provider['login'] == 'pin_file';
  bool get cloud => provider.containsKey('token_file');

  factory DevicePlan.create(Json fields, Settings settings) => DevicePlan.parse(
    utf8.encode(
      prettyIdentity({
        ...fields,
        'issuer': settings.issuer.toString(),
        'api': settings.api.toString(),
      }),
    ),
    settings,
  );

  factory DevicePlan.parse(List<int> raw, Settings settings) {
    try {
      _valid(raw.isNotEmpty && raw.length <= 16384);
      final file = utf8.decode(raw);
      _valid(utf8.encode(file).length == raw.length);
      final p = parseOperatorFile(file);
      _valid(
        p.length == 9 &&
            p['issuer'] == settings.issuer.toString() &&
            p['api'] == settings.api.toString() &&
            devicePurposes.containsKey(p['purpose']) &&
            RegExp(r'^[A-Za-z0-9_-]{1,48}$').hasMatch(p['label']) &&
            RegExp(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$').hasMatch(p['client']),
      );
      final cfg = p['provider'] as Json;
      final paths = <String>{
        '/run/envarin/identity/keycloak.jwt',
        '/run/envarin/identity/vault.jwt',
      };
      void path(String v) {
        _valid(
          LeaseProfile.absolute(v) &&
              RegExp(r'^/[a-zA-Z0-9._/+-]+$').hasMatch(v) &&
              paths.add(v),
        );
      }

      path(p['directory']);
      path(p['python']);
      path(p['helper']);
      path('/etc/envarin/devices/${p["label"]}.json');
      void match(String key, String regex) =>
          _valid(RegExp(regex).hasMatch(cfg[key]));
      void keys(Set<String> names) => _valid(
        cfg.length == names.length + 1 && names.every(cfg.containsKey),
      );
      switch (cfg['type']) {
        case 'tpm2':
          keys({'parent', 'pcrs'});
          match('parent', r'^0x81[0-9a-f]{6}$');
          final indices = (cfg['pcrs'] as List).cast<int>();
          _valid(indices.isNotEmpty && indices.length <= 24);
          var previous = -1;
          for (final i in indices) {
            _valid(i > previous && i < 24);
            previous = i;
          }
          _valid(
            RegExp(r'"pcrs"\s*:\s*\[\s*\d+(?:\s*,\s*\d+)*\s*\]').hasMatch(file),
          );
          cfg['pcrs'] = List<int>.unmodifiable(indices);
        case 'pkcs11':
          final pin = cfg['login'] == 'pin_file';
          _valid(pin || cfg['login'] == 'protected');
          keys({
            'module',
            'token',
            'key_id',
            'login',
            if (pin) 'pin_file',
            if (pin && cfg.containsKey('softhsm_config')) 'softhsm_config',
          });
          path(cfg['module']);
          match('token', r'^[^\x00-\x1f\x7f]{1,32}$');
          _valid((cfg['token'] as String).trim().isNotEmpty);
          match('key_id', r'^(?:[a-f0-9]{2}){1,64}$');
          if (pin) path(cfg['pin_file']);
          if (cfg.containsKey('softhsm_config')) path(cfg['softhsm_config']);
        case 'aws-kms':
          keys({'key_arn', 'role_arn', 'token_file'});
          match(
            'key_arn',
            r'^arn:aws:kms:[a-z]{2}-[a-z]+-\d:\d{12}:key/(?:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|mrk-[a-f0-9]{32})$',
          );
          match('role_arn', r'^arn:aws:iam::\d{12}:role/[a-zA-Z0-9_+=,.@/-]+$');
          path(cfg['token_file']);
        case 'azure-key-vault':
          keys({'tenant', 'client', 'key_id', 'token_file'});
          for (final k in ['tenant', 'client']) {
            match(k, r'^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$');
          }
          match(
            'key_id',
            r'^https://[a-z][a-z0-9-]{1,22}[a-z0-9]\.vault\.azure\.net/keys/[A-Za-z0-9-]{1,127}/[a-f0-9]{32}$',
          );
          path(cfg['token_file']);
        case 'google-kms':
          keys({'audience', 'key_version', 'token_file'});
          match(
            'audience',
            r'^//iam\.googleapis\.com/projects/[0-9]+/locations/global/workloadIdentityPools/[a-z0-9-]+/providers/[a-z0-9-]+$',
          );
          match(
            'key_version',
            r'^projects/[a-z0-9-]+/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+/cryptoKeyVersions/[1-9][0-9]*$',
          );
          path(cfg['token_file']);
        default:
          throw const Failure(480);
      }
      _valid(!paths.any((v) => v.startsWith('${p["directory"]}/')));
      final provider = Map<String, dynamic>.unmodifiable(cfg);
      return DevicePlan._(
        file,
        sha256.convert(raw).toString(),
        Map.unmodifiable({...p, 'provider': provider}),
        provider,
      );
    } catch (_) {
      throw const Failure(480);
    }
  }

  /// Installed next to both binaries by a trusted operator. Never launched
  /// from Flutter. Only the validated directory, label and hash vary.
  String get bootstrap =>
      '''#!/bin/sh
set -eu
umask 077
case "\$0" in /*) ;; *) exit 64 ;; esac
bin=\${0%/*}
export ENVARIN_POC_DEVICE="\$bin/envarin-device"
export ENVARIN_DEVICE_PROFILE="\${ENVARIN_DEVICE_PROFILE:-$path}"
export ENVARIN_DEVICE_PROFILE_SHA256=$digest
exec "\$bin/envarin-cli" workload provision '$directory' '$label' </dev/null
''';

  Map<String, String> get files => {
    '$label.json': file,
    'provision-$label.sh': bootstrap,
  };

  void verifyMapping(FederatedClient row, String audience) {
    _valid(
      client == row.client &&
          data['issuer'] == audience &&
          (row.kind != 'github' || purpose == 'ci'),
    );
  }
}
