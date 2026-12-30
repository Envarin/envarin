import 'envarin_crypto.dart' show Json;

/// Structural checks shared by the operator CLI and the owner workspace.
/// A policy is never an instruction to execute anything on the owner device.
bool validRotationManifest(Json doc) {
  bool uuid(dynamic v) =>
      v is String &&
      RegExp(r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$').hasMatch(v);
  bool command(dynamic v) =>
      v is List &&
      v.isNotEmpty &&
      v.length <= 16 &&
      v.every((s) => s is String && s.isNotEmpty && !s.contains('\u0000')) &&
      RegExp(r'^(?:/|[A-Za-z]:[\\/]|\\\\)').hasMatch(v.first);
  final instances = doc['instances'];
  final age = doc['max_age_seconds'],
      lead = doc['renew_before_seconds'] ?? 0,
      grace = doc['grace_seconds'] ?? 0;
  return doc.keys.every(
        const {
          'project',
          'set',
          'environment',
          'binding',
          'entry',
          'instances',
          'emergency',
          'provider',
          'rollout',
          'max_age_seconds',
          'renew_before_seconds',
          'grace_seconds',
        }.contains,
      ) &&
      ['project', 'set', 'environment', 'binding'].every((k) => uuid(doc[k])) &&
      doc['entry'] is String &&
      RegExp(r'^[0-9a-f]{32}$').hasMatch(doc['entry']) &&
      doc['emergency'] is bool &&
      instances is List &&
      instances.isNotEmpty &&
      instances.length <= 32 &&
      instances.every(uuid) &&
      instances.toSet().length == instances.length &&
      age is int &&
      age > 0 &&
      age <= 315360000 &&
      lead is int &&
      lead >= 0 &&
      lead < age &&
      grace is int &&
      grace >= 0 &&
      grace <= 315360000 &&
      command(doc['provider']) &&
      command(doc['rollout']);
}
