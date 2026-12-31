part of 'workspace.dart';

class FirstProjectPlan {
  final String project, title, start;
  final List<String> environments;

  FirstProjectPlan(String name, String set, Iterable<String> labels, this.start)
    : project = name.trim(),
      title = set.trim(),
      environments = List.unmodifiable(labels) {
    if (!validName(project) ||
        !validTitle(title) ||
        environments.isEmpty ||
        environments.length > 12 ||
        !environments.every(validEnvironment) ||
        environments.map((e) => e.toLowerCase()).toSet().length !=
            environments.length ||
        !environments.contains(start))
      throw const FormatException();
  }

  static bool validName(String value) =>
      value == value.trim() &&
      RegExp(r'^[A-Za-z0-9][A-Za-z0-9 _.-]{0,62}$').hasMatch(value);
  static bool validTitle(String value) =>
      value.trim().isNotEmpty &&
      utf8.encode(value).length <= 128 &&
      !RegExp(r'[\x00-\x1f\x7f]').hasMatch(value);
  static bool validEnvironment(String value) =>
      validName(value) &&
      !const {'base', 'base configuration'}.contains(value.toLowerCase());
}

typedef FirstProject = ({
  String project,
  String set,
  Map<String, String> environments,
});

extension OnboardingWorkspace on ConnectedWorkspace {
  Future<FirstProject> firstProject(FirstProjectPlan plan) async {
    final keys = _keys;
    if (keys == null || membership?['owner'] != true) throw const Failure(403);
    final project = _identifier(), set = _identifier();
    final packet = keys.config({
      'type': 'new',
      'project': project,
      'set': set,
      'title': plan.title,
    });
    final result = await _request('POST', 'sets/first-project/$organization', {
      'project': project,
      'name': plan.project,
      'set': set,
      'environments': plan.environments,
      'packet': packet,
    });
    if (keys != _keys ||
        result['project'] != project ||
        result['set'] != set ||
        result['revision'] != 1)
      throw const Failure(409);
    final targets = result['environments'] as Json;
    if (targets.length != plan.environments.length ||
        targets.values.toSet().length != targets.length)
      throw const Failure(409);
    return (
      project: project,
      set: set,
      environments: {
        for (final name in plan.environments) name: id(targets[name]),
      },
    );
  }
}
