part of 'workspace.dart';

const verificationLabels = {
  'enrolled': 'Policy enrolled',
  'replaced': 'Device replaced',
  'local': 'Service verified TPM proof',
  'independent': 'Independent verdict accepted',
  'monitored': 'Independent verdict and certificate report accepted',
  'unconfirmed': 'Required verdict or report missing or rejected',
  'invalid': 'Evidence rejected',
  'silence': 'Suspended after missed deadline',
  'measurement': 'Suspended after measurement change',
  'update-expired': 'Suspended after update window closed',
  'stage': 'Measurement staged',
  'promote': 'Measurement promoted',
};

class VerificationEvent {
  final int at;
  final String policy, result;
  bool get denied => const {
    'unconfirmed',
    'invalid',
    'silence',
    'measurement',
    'update-expired',
  }.contains(result);
  VerificationEvent(Json row, int checked)
    : at = row['at'],
      policy = id(row['policy']),
      result = row['result'] {
    if (at <= 0 || at > checked + 5 || !verificationLabels.containsKey(result))
      throw const FormatException();
  }

  static List<VerificationEvent> read(Json row) {
    final events = row['history'] as List? ?? const [];
    if (events.length > 24) throw const FormatException();
    return [for (final e in events) VerificationEvent(e, row['checked'])];
  }
}

class CertificateReport {
  final int observed;
  final Map<String, int> deadlines;
  final Map<String, String> fingerprints;
  static const labels = [
    'Verifier TLS',
    'Relay TLS',
    'TPM endorsement',
    'Manufacturer CRLs',
  ];

  // Only reached after Rust has verified both owner signatures and the
  // report with the verifier key embedded in that exact owner baseline.
  CertificateReport._(List<String> f, Json row)
    : observed = int.parse(f[3]),
      deadlines = {
        for (var i = 0; i < 4; i++)
          labels[i]: int.parse(f[const [6, 8, 10, 11][i]]),
      },
      fingerprints = {for (var i = 0; i < 3; i++) labels[i]: f[5 + 2 * i]} {
    if (row['seen'] == null ||
        f[4] != row['digest'] ||
        !_measurement(f[2]) ||
        !fingerprints.values.every(_measurement) ||
        [
          observed,
          ...deadlines.values,
        ].any((n) => n < 1000000000 || n > 99999999999) ||
        observed > row['seen'] + 60)
      throw const FormatException();
  }
  String status(int now) {
    if (deadlines.values.any((end) => end <= now)) return 'Expired';
    if (observed > now + 60) return 'Check clock';
    if (now - observed >= 86400) return 'Stale report';
    if (deadlines.entries.any(
      (e) => e.value - now <= (e.key == labels.last ? 86400 : 14 * 86400),
    ))
      return 'Renew soon';
    return 'Within validity';
  }
}

extension VerifierSetup on TrustRecord {
  String get ownerContactPin {
    final contact = baseline['owner'], signing = contact['signing'];
    return base64Encode(
      sha256
          .convert(
            utf8.encode(
              jsonEncode([
                {
                  'ed25519': signing['ed25519'],
                  'ml_dsa_65': signing['ml_dsa_65'],
                },
                contact['encryption'],
              ]),
            ),
          )
          .bytes,
    );
  }

  Map<String, String> profiles(Map<String, String> v, int now) {
    final port = int.parse(v['port']!, radix: 10),
        host = v['host']!,
        bind = v['bind']!;
    final server = v['server']!, client = v['client']!;
    bool address(String name) =>
        name.length <= 253 &&
        (!RegExp(r'^[0-9.]+$').hasMatch(name) ||
            name.split('.').length == 4 &&
                name.split('.').every((s) {
                  final value = int.tryParse(s);
                  return value != null && value <= 255 && value.toString() == s;
                })) &&
        name
            .split('.')
            .every(
              (s) => RegExp(
                r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$',
              ).hasMatch(s),
            );
    if (!{'yes', 'no'}.contains(v['chain']) ||
        policy.verifier == null ||
        suspended ||
        expired(now) ||
        candidate != null ||
        !address(host) ||
        !address(bind) ||
        port < 1 ||
        port > 65535 ||
        !_measurement(server) ||
        !_measurement(client) ||
        server == client ||
        !validReceipt(v['owner']!) ||
        v['owner'] != ownerContactPin ||
        v['id'] != signedId ||
        policy.pcrs.split(',').any((p) => int.parse(p) > 15))
      throw const FormatException();
    final dir = '/etc/envarin/verifiers/$target';
    final relay = '/etc/envarin/relays/$target';
    return {
      'server.json': prettyIdentity({
        'host': bind,
        'port': port,
        'ca': '$dir/client-ca.pem',
        'cert': '$dir/server.pem',
        'key': '$dir/server.key',
        'peer_sha256': client,
        'roots': '$dir/manufacturer-roots.pem',
        if (v['chain'] == 'yes') 'chain': '$dir/intermediates.pem',
        'crls': '$dir/current-crls.pem',
        'signer': '$dir/signer.pem',
        'record': '$dir/device.json',
        'state': '/var/lib/envarin-verifier-$target',
        'baseline': '$dir/signed.json',
        'baseline_id': signedId,
        'owner_pin': ownerContactPin,
      }),
      'relay.json': prettyIdentity({
        'host': host,
        'port': port,
        'ca': '$relay/server-ca.pem',
        'cert': '$relay/client.pem',
        'key': '$relay/client.key',
        'peer_sha256': server,
        'log': '/sys/kernel/security/tpm0/binary_bios_measurements',
      }),
      'signed.json': prettyIdentity(baseline),
    };
  }
}
