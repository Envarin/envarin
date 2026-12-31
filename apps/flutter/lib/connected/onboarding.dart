part of 'screen.dart';

extension _Onboarding on _ConnectedState {
  bool get newCustomer =>
      page == PageId.identities &&
      rows.isEmpty &&
      invites.isEmpty &&
      subject.isNotEmpty;

  Widget welcome() => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      const Heading(
        'Welcome to Envarin',
        'Set up a workspace your organization owns. Use synthetic data in this lab.',
        brand: true,
      ),
      const SizedBox(height: 16),
      panel(
        Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const _GuideStep(
                LucideIcons.building2,
                'Create your organization',
                'You become the owner. If a team invited you, refresh Relationships and accept its invitation instead.',
              ),
              const _GuideStep(
                LucideIcons.keyRound,
                'Protect this device',
                'Choose two different passwords. Save and reopen the encrypted device file before registration. Keep a backup and store the passwords separately.',
              ),
              const _GuideStep(
                LucideIcons.layers,
                'Set up your first project',
                'Choose environments for a service, then create an encrypted configuration set. You decide when to add values or share access.',
              ),
              action(
                LucideIcons.arrowRight,
                'Create organization',
                () => run(register),
                primary: true,
              ),
            ],
          ),
        ),
      ),
      const SizedBox(height: 18),
      const Text(
        'Working independently? Create a personal identity below for direct invitations.',
        style: small,
      ),
    ],
  );

  Future<void> startProject(FirstProjectPlan plan) async {
    final client = ws;
    if (!offerSetup || page != PageId.projects) throw const Failure(409);
    final created = await client.firstProject(plan);
    if (!mounted || client != session) return;
    // Refresh authoritative metadata after the commit. Never fall back to
    // the base scope or a different set if a concurrent change intervenes.
    await load(PageId.projects);
    if (!mounted || client != session) return;
    final row = rows
        .where(
          (r) =>
              r['id'] == created.project &&
              r['organization_id'] == client.organization &&
              r['name'] == plan.project &&
              r['archived'] == false,
        )
        .firstOrNull;
    if (row == null) throw const Failure(409);
    final target = created.environments[plan.start]!;
    project = row;
    clear();
    page = PageId.config;
    try {
      await loadConfig(set: created.set, environment: target);
      if (!mounted || client != session) return;
      if (doc?['set'] != created.set ||
          doc?['revision'] != 1 ||
          view?['title'] != plan.title ||
          env != target ||
          envs.length != created.environments.length ||
          !envs.every((e) => created.environments[e['name']] == e['id']))
        throw const Failure(409);
      notice =
          'Project created. $scope is selected. No access has been shared.';
    } catch (_) {
      if (mounted && client == session) {
        clear();
        page = PageId.projects;
        project = null;
        rows = [row];
        notice = 'Your project was created. Refresh Projects to reopen it.';
      }
      rethrow;
    }
  }

  Widget firstEntries() => panel(
    Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'Add configuration to $scope',
            style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 17),
          ),
          const SizedBox(height: 6),
          Text(
            env == 'base'
                ? 'Base variables are shared across environments. Secrets need explicit inheritance. Choose an environment for a local override.'
                : 'Changes here apply to $scope. Use Base configuration for shared variables. Secrets need explicit inheritance.',
            style: small,
          ),
          const SizedBox(height: 14),
          Wrap(
            spacing: 10,
            runSpacing: 8,
            children: [
              action(
                LucideIcons.plus,
                'Add first entry',
                () => run(edit),
                primary: true,
              ),
              action(
                LucideIcons.upload,
                'Import configuration',
                () => run(importFile),
              ),
            ],
          ),
          const Divider(height: 32),
          const Text('Before sharing', style: label),
          const SizedBox(height: 4),
          const Text(
            'Prepare a recovery kit or configure continuous recovery while this device is available. Invite recipients only after reviewing their environment and permissions.',
            style: small,
          ),
        ],
      ),
    ),
  );
}

class _GuideStep extends StatelessWidget {
  final IconData icon;
  final String title, detail;
  const _GuideStep(this.icon, this.title, this.detail);

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.only(bottom: 22),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        DecoratedBox(
          decoration: BoxDecoration(
            color: sky,
            borderRadius: BorderRadius.circular(9),
          ),
          child: Padding(
            padding: const EdgeInsets.all(11),
            child: Icon(icon, color: blue, size: 20),
          ),
        ),
        const SizedBox(width: 16),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                title,
                style: const TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 5),
              Text(detail, style: small.copyWith(height: 1.55, fontSize: 13)),
            ],
          ),
        ),
      ],
    ),
  );
}

class FirstProjectGuide extends StatefulWidget {
  final String organization;
  final ValueChanged<FirstProjectPlan> onCreate;
  const FirstProjectGuide(
    this.organization, {
    super.key,
    required this.onCreate,
  });
  @override
  State<FirstProjectGuide> createState() => _FirstProjectGuideState();
}

class _FirstProjectGuideState extends State<FirstProjectGuide> {
  final formKey = GlobalKey<FormState>();
  final name = TextEditingController(),
      title = TextEditingController(text: 'Application'),
      custom = TextEditingController();
  final choices = ['Local', 'Test', 'Integration', 'Staging', 'Production'];
  final selected = {'Test', 'Production'};
  Iterable<String> get ordered => choices.where(selected.contains);
  String? start = 'Test', error;
  FirstProjectPlan? review;

  @override
  void dispose() {
    name.dispose();
    title.dispose();
    custom.dispose();
    super.dispose();
  }

  void toggle(String value, bool add) => setState(() {
    error = null;
    if (add) {
      if (selected.length >= 12) {
        error =
            'Choose up to 12 environments for setup. You can add more later.';
        return;
      }
      selected.add(value);
      start ??= value;
    } else {
      selected.remove(value);
      if (start == value) start = null;
    }
  });

  void addCustom() {
    final value = custom.text.trim();
    if (!FirstProjectPlan.validEnvironment(value)) {
      setState(
        () => error = 'Use a name of up to 63 characters. Base is reserved.',
      );
    } else if (choices.any((e) => e.toLowerCase() == value.toLowerCase())) {
      setState(() => error = 'That name is already listed. Select it above.');
    } else if (selected.length >= 12) {
      setState(() => error = 'Choose up to 12 environments during setup.');
    } else {
      choices.add(value);
      custom.clear();
      toggle(value, true);
    }
  }

  void preview() {
    final valid = formKey.currentState!.validate();
    setState(() {
      error = null;
      if (custom.text.trim().isNotEmpty) {
        error = 'Add the custom environment or clear its name before review.';
      } else if (selected.isEmpty) {
        error = 'Select at least one environment.';
      } else if (start == null) {
        error = 'Choose which environment to open first.';
      } else if (valid) {
        review = FirstProjectPlan(name.text, title.text, ordered, start!);
      }
    });
  }

  Widget field(
    TextEditingController controller,
    String label,
    String hint,
    String? Function(String?) validator,
  ) => TextFormField(
    controller: controller,
    autocorrect: false,
    enableSuggestions: false,
    decoration: InputDecoration(
      labelText: label,
      hintText: hint,
      errorMaxLines: 3,
    ),
    validator: validator,
  );

  Widget editor() => Form(
    key: formKey,
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const Text(
          'Project and configuration',
          style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 6),
        const Text(
          'Project and environment names are visible to the server. The set title, entry names and values are encrypted on this device.',
          style: small,
        ),
        const SizedBox(height: 22),
        LayoutBuilder(
          builder: (context, box) {
            final width = box.maxWidth < 580
                ? box.maxWidth
                : (box.maxWidth - 16) / 2;
            return Wrap(
              spacing: 16,
              runSpacing: 18,
              children: [
                SizedBox(
                  width: width,
                  child: field(
                    name,
                    'Project name',
                    'e.g. Payments',
                    (v) => FirstProjectPlan.validName(v!.trim())
                        ? null
                        : 'Start with a letter or digit. Use up to 63 characters.',
                  ),
                ),
                SizedBox(
                  width: width,
                  child: field(
                    title,
                    'Configuration set',
                    'e.g. API',
                    (v) => FirstProjectPlan.validTitle(v!)
                        ? null
                        : 'Enter a title of up to 128 bytes.',
                  ),
                ),
              ],
            );
          },
        ),
        const Divider(height: 38),
        const Text('Environments', style: label),
        const SizedBox(height: 6),
        const Text(
          'Choose where this service runs. A shared base is included automatically.',
          style: small,
        ),
        const SizedBox(height: 12),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            for (final e in choices)
              FilterChip(
                label: Text(e),
                selected: selected.contains(e),
                onSelected: (v) => toggle(e, v),
              ),
          ],
        ),
        const SizedBox(height: 16),
        Row(
          children: [
            Expanded(
              child: TextField(
                controller: custom,
                decoration: const InputDecoration(
                  labelText: 'Custom environment',
                ),
                onSubmitted: (_) => addCustom(),
              ),
            ),
            const SizedBox(width: 10),
            action(LucideIcons.plus, 'Add', addCustom),
          ],
        ),
        if (selected.isNotEmpty) ...[
          const SizedBox(height: 20),
          DropdownButtonFormField<String>(
            key: ValueKey(start),
            initialValue: start,
            icon: const Icon(LucideIcons.chevronDown, size: 16),
            isExpanded: true,
            decoration: const InputDecoration(labelText: 'Open first'),
            items: [
              for (final e in ordered)
                DropdownMenuItem(
                  value: e,
                  child: Text(e, overflow: TextOverflow.ellipsis),
                ),
            ],
            onChanged: (v) => setState(() {
              start = v;
              error = null;
            }),
          ),
        ],
        if (error != null)
          Padding(
            padding: const EdgeInsets.only(top: 10),
            child: Text(
              error!,
              style: small.copyWith(color: Theme.of(context).colorScheme.error),
            ),
          ),
        const SizedBox(height: 22),
        Align(
          alignment: Alignment.centerLeft,
          child: action(
            LucideIcons.arrowRight,
            'Review setup',
            preview,
            primary: true,
          ),
        ),
      ],
    ),
  );

  Widget summary(FirstProjectPlan plan) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      const Text(
        'Review your setup',
        style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
      ),
      const SizedBox(height: 20),
      _GuideStep(
        LucideIcons.box,
        plan.project,
        'Owned by ${widget.organization}',
      ),
      _GuideStep(
        LucideIcons.layers,
        plan.environments.join('  ·  '),
        'Open ${plan.start} first. No deployments will be started.',
      ),
      _GuideStep(
        LucideIcons.lockKeyhole,
        plan.title,
        'One empty encrypted set on this device. No recipients, grants or sample secrets will be added.',
      ),
      Wrap(
        spacing: 10,
        runSpacing: 8,
        children: [
          action(
            LucideIcons.arrowLeft,
            'Back',
            () => setState(() => review = null),
          ),
          action(
            LucideIcons.check,
            'Create project',
            () => widget.onCreate(plan),
            primary: true,
          ),
        ],
      ),
    ],
  );

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      Heading(
        'Set up your first project',
        '${widget.organization}  ·  Device enrolled  ·  ${review == null ? "Choose settings" : "Review and create"}',
      ),
      const SizedBox(height: 16),
      panel(
        Padding(
          padding: const EdgeInsets.all(22),
          child: review == null ? editor() : summary(review!),
        ),
      ),
      const SizedBox(height: 12),
      const Text(
        'Leave setup at any time. Return to Projects to start again. Your organization and device stay registered.',
        style: small,
      ),
    ],
  );
}
