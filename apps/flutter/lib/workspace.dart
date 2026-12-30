import 'dart:convert';
import 'dart:math';
import 'package:envarin_crypto/local_session.dart';
import 'package:envarin_formats/envarin_formats.dart';

enum Environment {
  production('Production', 'api'),
  staging('Staging', 'stage'),
  development('Development', 'dev'),
  local('Local', 'local');

  const Environment(this.label, this.host);
  final String label, host;
}

enum Actor {
  owner('Maya Chen', 'Project owner', 'MC'),
  developer('Alex Reed', 'Developer', 'AR');

  const Actor(this.name, this.role, this.initials);
  final String name, role, initials;
  bool canEdit(Environment env) =>
      this == owner || env != Environment.production;
}

typedef Entry = ({
  int id,
  String name,
  String? value,
  bool secret,
  DateTime updated,
});
typedef Event = ({
  String action,
  String actor,
  String environment,
  DateTime time,
});

enum Difference { changed, equal, onlyHere, onlyThere }

final class _Set {
  int revision = 24;
  final ids = <int, DateTime>{};
}

final class Workspace {
  final LocalSession _store;
  final _sets = <(String, Environment), _Set>{};
  final _events = <String, List<Event>>{};
  static const projects = ['Core API', 'Web portal'];
  String _project = projects.first;
  String get project => _project;
  Environment _env = Environment.production;
  Environment get env => _env;
  Actor _actor = Actor.owner;
  Actor get actor => _actor;
  bool get owner => actor == Actor.owner;
  bool get canEdit => actor.canEdit(env);
  int _id = 0;
  _Set get _active => _sets[(project, env)]!;
  int get revision => _active.revision;
  List<Event> get events => List.unmodifiable(_events[project]!);

  Workspace._(this._store);

  static Future<Workspace> demo() async {
    final session = await LocalSession.create();
    try {
      final result = Workspace._(session);
      result._seed();
      return result;
    } catch (_) {
      session.close();
      rethrow;
    }
  }

  void _seed() {
    final random = Random.secure();
    String sample() =>
        'demo_${base64Url.encode(List.generate(15, (_) => random.nextInt(256)))}';
    final now = DateTime.now();
    for (final app in projects) {
      _events[app] = [];
      for (final env in Environment.values) {
        final set = _sets[(app, env)] = _Set()..revision = 24 - env.index * 3;
        final local = env == Environment.local;
        final prod = env == Environment.production;
        final data = <String, String?>{
          'API_BASE_URL': local
              ? 'http://localhost:8080'
              : 'https://${env.host}.orbit.example',
          if (app == projects.first) ...{
            'DATABASE_PASSWORD': null,
            'DATABASE_URL': 'postgresql://db.${env.host}:5432/core',
            'JWT_SECRET': null,
          } else ...{
            'AUTH_CLIENT_ID': 'portal-${env.host}',
            'COOKIE_SECRET': null,
          },
          'LOG_LEVEL': prod ? 'info' : 'debug',
          'REDIS_HOST': local ? 'localhost' : 'cache.${env.host}.internal',
          'REDIS_PASSWORD': null,
          'SENTRY_DSN': null,
          'SESSION_TTL': '3600',
          'SMTP_HOST': 'smtp.orbit.example',
          'SMTP_PORT': '587',
          'SMTP_PASSWORD': null,
          if (!prod) 'TRACE_ENABLED': 'true',
        };
        var i = 0;
        for (final row in data.entries) {
          _store.put(
            ++_id,
            row.key,
            row.value ?? sample(),
            secret: row.value == null,
          );
          set.ids[_id] = now.subtract(
            Duration(
              minutes: [
                12,
                36,
                60,
                120,
                180,
                360,
                1440,
                2880,
                2880,
                4320,
                5760,
                7200,
                7200,
              ][i++],
            ),
          );
        }
      }
      _events[app]!.add((
        action: 'Demo workspace initialized',
        actor: 'Envarin',
        environment: 'All environments',
        time: now,
      ));
    }
  }

  void _record(String action) {
    _events[project]!.insert(0, (
      action: action,
      actor: actor.name,
      environment: env.label,
      time: DateTime.now(),
    ));
  }

  void select({String? app, Environment? environment, Actor? identity}) {
    if (app != null) {
      if (!projects.contains(app)) throw ArgumentError();
      _project = app;
    }
    _env = environment ?? env;
    if (identity != null && identity != actor) {
      _actor = identity;
      _record('Selected ${actor.role.toLowerCase()} identity');
    }
  }

  List<Entry> entries([Environment? environment]) {
    final set = _sets[(project, environment ?? env)]!;
    return [for (final item in set.ids.entries) _read(item.key, item.value)];
  }

  Entry _read(int id, DateTime updated) {
    final r = _store.read(id);
    return (
      id: id,
      name: r.name,
      secret: r.secret,
      value: r.value,
      updated: updated,
    );
  }

  Entry _current(int id) {
    final updated = _active.ids[id];
    if (updated == null) throw StateError('Entry outside active environment');
    return _read(id, updated);
  }

  String access(int id, {bool copy = false}) {
    final row = _current(id);
    if (row.secret && !owner) throw StateError('Access denied');
    if (row.secret || copy)
      _record(copy ? 'Copied a value' : 'Revealed a secret');
    return row.value ?? _store.read(id, reveal: true).value!;
  }

  String? validate(String name, String value, {int? id}) {
    if (!RegExp(r'^[A-Za-z_][A-Za-z0-9_]{0,127}$').hasMatch(name))
      return 'Use letters, numbers and underscores. Start with a letter or underscore.';
    if (entries().any((r) => r.id != id && r.name == name))
      return 'This key already exists in ${env.label}.';
    if (value.contains('\x00') || utf8.encode(value).length > 16384)
      return 'Use at most 16 KiB and no null characters.';
    return null;
  }

  void save(String name, String value, {int? id, required bool secret}) {
    final old = id == null ? null : _current(id);
    if (!canEdit || (secret && !owner) || (old != null && old.secret != secret))
      throw StateError('Access denied');
    if (validate(name, value, id: id) != null || secret && value.isEmpty)
      throw const FormatException();
    final index = id ?? ++_id;
    _store.put(index, name, value, secret: secret);
    _active.ids[index] = DateTime.now();
    _active.revision++;
    _record(
      '${id == null ? "Added" : "Updated"} a ${secret ? "secret" : "variable"}',
    );
  }

  void remove(int id) {
    final row = _current(id);
    if (!canEdit || row.secret && !owner) throw StateError('Access denied');
    _store.remove(id);
    _active.ids.remove(id);
    _active.revision++;
    _record(row.secret ? 'Deleted a secret' : 'Deleted a variable');
  }

  Map<String, Difference> compare(Environment other) {
    final left = {for (final row in entries()) row.name: row};
    final right = {for (final row in entries(other)) row.name: row};
    return {
      for (final name in ({...left.keys, ...right.keys}.toList()..sort()))
        name: !left.containsKey(name)
            ? Difference.onlyThere
            : !right.containsKey(name)
            ? Difference.onlyHere
            : left[name]!.secret == right[name]!.secret &&
                  _store.same(left[name]!.id, right[name]!.id)
            ? Difference.equal
            : Difference.changed,
    };
  }

  String export(String format, {required bool includeSecrets}) {
    if (!owner) throw StateError('Access denied');
    final text = renderExport({
      for (final row in entries())
        if (!row.secret || includeSecrets)
          row.name: row.value ?? _store.read(row.id, reveal: true).value!,
    }, format);
    _record(
      'Prepared ${format.toUpperCase()} export ${includeSecrets ? "with secrets" : "without secrets"}',
    );
    return text;
  }

  void close() => _store.close();
}
