import 'dart:math' show min;
import 'dart:async';
import 'dart:convert';
import 'package:envarin_formats/schema.dart';
import 'package:file_selector/file_selector.dart';
import 'package:envarin_crypto/account.dart';
import 'package:envarin_crypto/lease_profile.dart';
import 'package:envarin_crypto/distribution.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:lucide_icons_flutter/lucide_icons.dart';
import '../style.dart';
import 'auth.dart';
import 'auth_native.dart'
    if (dart.library.js_interop) 'auth_web.dart'
    as platform;
import 'workspace.dart';
import 'forms.dart';
import 'import_preview.dart';
import 'export_native.dart'
    if (dart.library.js_interop) 'export_web.dart'
    as outputFile;

part 'sharing.dart';
part 'investigation.dart';
part 'supplier.dart';
part 'dashboard.dart';
part 'notifications.dart';
part 'onboarding.dart';
part 'value_history.dart';
part 'recovery.dart';
part 'continuous.dart';
part 'proposals.dart';
part 'exchange.dart';
part 'policy.dart';
part 'agents.dart';
part 'rotations.dart';
part 'rotation_forms.dart';
part 'direct_rotations.dart';
part 'recertification.dart';
part 'review_forms.dart';
part 'audit_dashboard.dart';
part 'audit_forms.dart';
part 'agent_forms.dart';
part 'changes.dart';
part 'history.dart';
part 'references.dart';
part 'schemas.dart';
part 'deployments.dart';
part 'workload_identities.dart';
part 'workload_forms.dart';
part 'device_forms.dart';
part 'trust.dart';
part 'verifiers.dart';
part 'trust_forms.dart';
part 'device_protection.dart';
part 'deployment_forms.dart';
part 'schema_editor.dart';
part 'readiness.dart';
part 'reference_forms.dart';
part 'dependency_graph.dart';
part 'comparison.dart';
part 'change_dialogs.dart';

enum PageId {
  identities('Relationships', LucideIcons.contact),
  notifications('Notifications', LucideIcons.bell),
  dashboard('Owner dashboard', LucideIcons.layoutDashboard),
  investigate('Investigate', LucideIcons.search),
  supplier('Supplier', LucideIcons.truck),
  projects('Projects', LucideIcons.box),
  config('Configuration', LucideIcons.slidersHorizontal),
  rotations('Secret rotation', LucideIcons.refreshCw),
  workloads('Workload identities', LucideIcons.fingerprint),
  deployments('Deployments', LucideIcons.rocket),
  schemas('Schemas', LucideIcons.listChecks),
  references('References', LucideIcons.network),
  history('History', LucideIcons.history),
  changes('Changes', LucideIcons.gitPullRequest),
  reviews('Review inbox', LucideIcons.inbox),
  recertification('Access reviews', LucideIcons.userCheck),
  audit('Audit & compliance', LucideIcons.shieldCheck),
  agents('Agents', LucideIcons.server),
  sharing('Recipient access', LucideIcons.share2),
  devices('Devices', LucideIcons.laptop),
  members('Members', LucideIcons.users);

  const PageId(this.title, this.icon);
  bool get needsProject => const {
    config,
    rotations,
    workloads,
    recertification,
    audit,
    schemas,
    deployments,
    references,
    history,
    agents,
    changes,
  }.contains(this);
  final String title;
  final IconData icon;
}

class ConnectedScreen extends StatefulWidget {
  final Settings settings;
  const ConnectedScreen(this.settings, {super.key});
  @override
  State<ConnectedScreen> createState() => _ConnectedState();
}

class _ConnectedState extends State<ConnectedScreen>
    with WidgetsBindingObserver {
  ConnectedWorkspace? session;
  ConnectedWorkspace get ws => session!;
  PageId page = PageId.identities;
  String workloadTab = 'vault';
  List<TrustRecord>? trustRows;
  DateTime? trustChecked;
  String monitorFilter = 'all';
  bool get trustTab =>
      page == PageId.workloads &&
      (workloadTab == 'trust' || workloadTab == 'monitor');
  Json? project, doc, view;
  Json? selectedInvite, receivedGrant;
  NotificationInbox? inbox;
  int inboxVersion = 0;
  bool pollingInbox = false;
  String inboxFilter = 'all';
  int inboxLimit = 25;
  OwnerDashboard? dashboard;
  DeliveryActivity? activity;
  List<Handoff> handoffs = [];
  final List<Json> availableShares = [];
  List<Json> proposals = [], sent = [];
  final search = TextEditingController();
  String env = 'base', query = '', subject = '';
  String? problem, notice;
  List<Json> rows = [], invites = [], envs = [], sets = [];
  bool busy = false, offerSetup = false;
  Timer? expiry, mask, agentTimer, shareExpiry;
  Json? roster, changeRules;
  ReviewQueue? accessQueue;
  List<Json> decisions = [];
  bool hasOlder = false;
  DateTime? reviewedAt;
  AuditSnapshot? auditSnapshot;
  RevisionHistory? revisions;
  ReferenceGraph? graph;
  List<Json> releases = [];
  Json? schema;
  int? schemaVersion;
  RevisionSide? leftSide, rightSide;
  Json? comparison;
  int historyLimit = 12;
  List<Json> submissions = [], reviewers = [];
  DateTime? agentsChecked;
  String? visible, plain;
  int generation = 0, focusVersion = 0;

  bool get agentPage => page == PageId.agents || page == PageId.rotations;

  void updateInbox({String? filter, bool more = false}) => setState(() {
    if (filter != null) {
      inboxFilter = filter;
      inboxLimit = 25;
    }
    if (more) inboxLimit += 25;
  });

  void filterShared(String value) {
    hide();
    setState(() => query = value.trim().toLowerCase());
  }

  void filterMonitor(String value) => setState(() => monitorFilter = value);
  void showOlderRevisions() => setState(() => historyLimit += 12);

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    agentTimer = Timer.periodic(const Duration(seconds: 30), (_) {
      if (mounted &&
          session?.membership != null &&
          !busy &&
          !pollingInbox &&
          WidgetsBinding.instance.lifecycleState == AppLifecycleState.resumed &&
          ModalRoute.of(context)?.isCurrent == true) {
        unawaited(pollInbox());
      }
      if ((page == PageId.audit ||
              (page == PageId.investigate || page == PageId.supplier) &&
                  selectedInvite == null) &&
          mounted &&
          !busy)
        setState(() {});
      if ((agentPage || page == PageId.recertification || trustTab) &&
          env != 'base' &&
          session != null &&
          !busy &&
          mounted &&
          WidgetsBinding.instance.lifecycleState == AppLifecycleState.resumed &&
          ModalRoute.of(context)?.isCurrent == true) {
        run(
          trustTab
              ? pollTrust
              : agentPage
              ? pollAgents
              : pollReviews,
          automatic: true,
        );
      }
    });
    run(() => login(true));
  }

  @override
  void dispose() {
    generation++;
    WidgetsBinding.instance.removeObserver(this);
    expiry?.cancel();
    shareExpiry?.cancel();
    mask?.cancel();
    session?.close();
    agentTimer?.cancel();
    search.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) {
      focusVersion++;
      hide();
    } else if (session != null && !DateTime.now().isBefore(ws.api.expires))
      end(expired: true);
  }

  void hide() {
    mask?.cancel();
    if (visible != null && mounted)
      setState(() {
        visible = null;
        plain = null;
      });
  }

  void trackShare(Json invite) {
    selectedInvite = invite;
    final limit = accessCutoff(invite);
    if (limit == null) return;
    final delay = DateTime.fromMillisecondsSinceEpoch(
      limit * 1000,
    ).difference(DateTime.now());
    // Web timers use signed 32-bit milliseconds. Re-arm for long grants.
    shareExpiry = Timer(
      delay > const Duration(days: 14) ? const Duration(days: 14) : delay,
      () {
        if (!mounted || selectedInvite != invite) return;
        if (!endedAccess(invite)) {
          trackShare(invite);
          return;
        }
        Navigator.of(context).popUntil((route) => route.isFirst);
        setState(() {
          clear();
          notice = 'Access expired. Refresh invitations.';
        });
      },
    );
  }

  void clear() {
    offerSetup = false;
    shareExpiry?.cancel();
    dashboard = null;
    activity = null;
    resetReviews();
    auditSnapshot = null;
    hide();
    graph = null;
    releases = [];
    trustRows = null;
    trustChecked = null;
    monitorFilter = 'all';
    schema = null;
    schemaVersion = null;
    revisions = null;
    leftSide = rightSide = null;
    comparison = null;
    historyLimit = 12;
    submissions = [];
    proposals = [];
    reviewers = [];
    changeRules = null;
    roster = null;
    agentsChecked = null;
    doc = null;
    view = null;
    selectedInvite = null;
    receivedGrant = null;
    availableShares.clear();
    handoffs = [];
    sent = [];
    query = '';
    search.clear();
    rows = [];
    invites = [];
    sets = [];
    envs = [];
    env = 'base';
  }

  void end({bool expired = false}) {
    generation++;
    forgetInbox();
    expiry?.cancel();
    session?.close();
    session = null;
    Navigator.of(context).popUntil((route) => route.isFirst);
    setState(() {
      clear();
      page = PageId.identities;
      project = null;
      subject = '';
      busy = false;
      notice = null;
      problem = expired
          ? 'Your session expired. Sign in again to continue.'
          : null;
    });
  }

  Future<void> run(
    Future<void> Function() task, {
    bool automatic = false,
  }) async {
    if (busy || !mounted) return;
    final version = generation;
    hide();
    setState(() {
      busy = true;
      problem = null;
      if (!automatic) notice = null;
    });
    try {
      await task();
    } catch (e) {
      if (!mounted || generation != version) return;
      final status = e is Failure ? e.status : 0;
      if (status == 401) {
        end(expired: true);
        return;
      }
      final readingShare =
          receivedGrant != null ||
          (page == PageId.investigate || page == PageId.supplier) &&
              selectedInvite != null;
      if (readingShare && status != 485 && status != 486 && status != 487)
        clear();
      if (status == 403 && session != null) {
        forgetInbox();
        ws.lock();
        project = null;
        clear();
        page = PageId.identities;
      }
      problem = switch (status) {
        412 =>
          'Recovery requirements were not met. Check coverage, eligible custodian devices and the active request. After a restore, enable coverage again before writing.',
        413 =>
          'The protected update exceeds the transfer limit. Keep the existing configuration and reduce the update size.',
        484 =>
          'This kit does not cover the current project. Check the owner device and recreate the kit after changes.',
        490 =>
          'This history could not be matched to the verified share. Refresh and check the current grant.',
        489 =>
          'Recovery could not be verified. Check the archive, distinct parts and passwords.',
        487 =>
          'Cannot prepare this replacement. Check the current write grant, entry ID and value size.',
        488 =>
          'Could not verify the replacement. Check its entry ID, type, signature and current revision.',
        485 =>
          'Cannot export this revision. Check the format, permissions, schema and completeness.',
        486 =>
          'File handoff failed. Choose a new filename in a writable private folder.',
        400 =>
          'The server declined this input. Check the names and identifiers.',
        403 =>
          'Access denied. Refresh your relationships and check device enrollment and permissions.',
        404 => 'This resource is unavailable. Refresh to see the current list.',
        466 =>
          'Could not resolve this update. Check for cycles, conflicting names, missing inputs or overrides that depend on the selection.',
        464 =>
          'Revision verification failed. Check the original device and history before continuing.',
        465 =>
          'The current references or rules prevent this rollback. Check the source sets and try again.',
        409 when page == PageId.rotations =>
          'The assignment, journal or pending request has changed. Refresh before deciding again.',
        478 =>
          'Invalid workload profile or federation plan. Check the trusted issuer, audience, paths and exact client subjects.',
        481 =>
          'Use the same target and purpose with a new Envarin device pin and a new TPM attestation key.',
        482 =>
          'Could not verify a baseline, certificate report or activity record. Check the owner device, verifier and audit history.',
        483 =>
          'Enrollment could not be confirmed. Refresh trust status before retrying.',
        409 when trustTab =>
          'The policy or revision changed, or a historical key was reused. Refresh and verify both replacement keys.',
        480 =>
          'Check the device profile, trusted URLs, provider settings and independent device directories.',
        479 =>
          'Cannot bind this lease. Check the local secret declaration, static credentials and current revision.',
        476 =>
          'Cannot reach the paired rotation host. Check the code, origin and policy, then start a fresh session.',
        477 =>
          'The provider or rotation journal could not be verified. Check deployment and credential status before retrying.',
        474 =>
          'A current signed report, active assignment and operator permission are required. Refresh and check the schedule.',
        475 =>
          'Could not match the request receipt. Check the last signed response before retrying.',
        409 when page == PageId.recertification =>
          'The review changed or its deadline passed. Refresh and inspect the latest permissions before deciding again.',
        472 =>
          'Could not verify this review snapshot. Check the environment and refresh before signing.',
        473 =>
          'The decision receipt could not be matched. Check decision history before trying again.',
        409 when page == PageId.projects =>
          'Project setup changed. Refresh Projects to check what was created before trying again.',
        409 when page == PageId.notifications =>
          'This task or delivery route changed. Refresh Notifications to see current options.',
        409 when page == PageId.dashboard =>
          'This dashboard item changed. Refresh to see the current project and permissions.',
        409 when page == PageId.audit =>
          'Audit history changed during review. Refresh to check the latest snapshot.',
        409 when page == PageId.history =>
          'The configuration or its dependencies changed. Refresh History and preview the rollback again.',
        463 =>
          'The change summary does not match the signed evidence. No action was taken.',
        409 when page == PageId.changes || page == PageId.reviews =>
          'The change or approval requirements have moved. Refresh and check the current status before retrying.',
        409 when page == PageId.deployments =>
          'The revision, release or required Agent status changed. Refresh Deployments before retrying.',
        409 when page == PageId.supplier =>
          'The approval, export or access changed. Refresh Supplier and check the current revision before acting.',
        409 when page == PageId.investigate =>
          'The revision or access changed. Refresh Investigate and reopen the environment.',
        409 when readingShare =>
          'This share has changed. Refresh Recipient access and check the latest revision.',
        409 =>
          'The server state changed. Refresh before making another change.',
        462 =>
          'Could not change this binding. Check the key pin, duplicate service accounts, mode and rotation policy.',
        460 =>
          'Device verification failed. Check the original code and the selected relationship. No access was granted.',
        422 when e is Failure && e.policy?['issues'] != null => schemaFailure(
          e,
          environmentNames,
          sets,
        ),
        468 =>
          'The workload profile or signed release could not be verified. Check the owner device, scope, key and receipt.',
        469 =>
          'Publication blocked. Check the workload key, schema readiness and required Agent reports.',
        471 =>
          'Audit verification failed. Check the project, owner device, witness pin and history for missing or altered evidence.',
        470 =>
          'Release verification failed. Refresh history and check the original receipt before retrying.',
        467 =>
          'Could not prepare this schema. Check its format and the encrypted set size.',
        422 =>
          'Validation blocked this revision. Check the configuration rules.',
        428 =>
          'A commit message is required. Repeat the change and include one.',
        _ =>
          session == null
              ? 'Sign-in failed. Check the service URLs and try again.'
              : 'Could not complete the request. Check the device file, passwords, input and connection. Refresh before retrying.',
      };
    } finally {
      if (mounted && generation == version) setState(() => busy = false);
    }
  }

  Future<void> login(bool returning) async {
    final api = await (returning
        ? platform.resume(widget.settings)
        : platform.signIn(widget.settings));
    if (api == null) return;
    if (!mounted) {
      api.close();
      return;
    }
    session = ConnectedWorkspace(api);
    expiry = Timer(api.expires.difference(DateTime.now()), () {
      if (mounted) end(expired: true);
    });
    await load(PageId.identities);
  }

  Future<void> load(PageId next) async {
    final preserve = page.needsProject && next.needsProject;
    final selected = preserve ? (doc?['set'] as String?) : null;
    final environment = preserve ? env : null;
    clear();
    page = next;
    switch (page) {
      case PageId.identities:
        forgetInbox();
        ws.lock();
        project = null;
        rows = await ws.memberships();
        subject = (await ws.who())['subject'];
        invites = await ws.invitations();
      case PageId.notifications:
        inboxFilter = 'all';
        inboxLimit = 25;
        await fetchInbox();
      case PageId.dashboard:
        await refreshDashboard();
      case PageId.projects:
        project = null;
        rows = await ws.projects();
        offerSetup = rows.isEmpty && ws.membership?['owner'] == true;
      case PageId.supplier:
      case PageId.investigate:
      case PageId.sharing:
        rows = await ws.accessList();
      case PageId.devices:
        rows = await ws.devices();
      case PageId.members:
        rows = await ws.members();
      case PageId.reviews:
        await loadInbox();
      case PageId.recertification:
        await loadReviews(environment);
      case PageId.audit:
        await loadAudit();
      case PageId.workloads:
      case PageId.deployments:
      case PageId.schemas:
      case PageId.references:
      case PageId.history:
      case PageId.changes:
      case PageId.rotations:
      case PageId.agents:
      case PageId.config:
        await loadConfig(set: selected, environment: environment);
    }
  }

  Future<void> loadConfig({String? set, String? environment}) async {
    final pid = project!['id'] as String;
    final previous = set ?? doc?['set'];
    final target = environment ?? env;
    activity = null;
    graph = null;
    releases = [];
    trustRows = null;
    trustChecked = null;
    monitorFilter = 'all';
    schema = null;
    schemaVersion = null;
    revisions = null;
    leftSide = rightSide = null;
    comparison = null;
    historyLimit = 12;
    submissions = [];
    proposals = [];
    reviewers = [];
    changeRules = null;
    roster = null;
    agentsChecked = null;
    doc = null;
    view = null;
    query = '';
    search.clear();
    envs = await ws.environments(pid);
    env = envs.any((e) => e['id'] == target) ? target : 'base';
    sets = await ws.sets(pid);
    if (sets.isEmpty) return;
    final selected =
        sets.where((s) => s['id'] == previous).firstOrNull ?? sets.first;
    final head = await ws.head(pid, selected['id'], revision: selected['head']);
    if ((page == PageId.config || page == PageId.deployments) &&
        env != 'base') {
      final result = await ws.activityFor(head, env);
      if (!mounted || session == null) return;
      activity = result;
    }
    if (page == PageId.references && env != 'base') {
      final linked = ws.referenceGraph(
        head,
        await ws.peers(selected['id']),
        env,
      );
      if (!mounted || session == null) return;
      if (linked.nodes.length != sets.length) throw const Failure(409);
      for (final s in sets) {
        final node = linked.nodes[s['id']];
        if (node == null || node['revision'] != s['head'])
          throw const Failure(409);
        s['title'] = node['title'];
      }
      doc = head;
      graph = linked;
      return;
    }
    final checking =
        page == PageId.schemas ||
        page == PageId.deployments ||
        page == PageId.workloads;
    if (checking && env == 'base') {
      // No deployment scope yet. Keep the selection without opening any values.
      doc = head;
      return;
    }
    if (checking) {
      final projectView = page != PageId.schemas
          ? ws.deploymentOverview
          : ws.schemaView;
      final result = projectView(head, env);
      final peers = {
        for (final h in await ws.peers(selected['id'])) h['set']: h,
      };
      for (final s in sets) {
        final h = s == selected ? head : peers[s['id']];
        if (h == null || h['project'] != pid || h['revision'] != s['head'])
          throw const Failure(409);
        s['title'] = s == selected
            ? result['title']
            : projectView(h, env)['title'];
      }
      if (page == PageId.workloads) {
        roster = await ws.agentOverview(head, env);
      }
      if (page == PageId.deployments || page == PageId.workloads && !trustTab) {
        releases = await ws.releases(head['set'], env);
        await ws.head(pid, head['set'], revision: head['revision']);
      }
      if (!mounted || session == null) return;
      doc = head;
      schema = result;
      schemaVersion = head['revision'];
      if (trustTab) await pollTrust();
      return;
    }
    final data = ws.view(head, env);
    selected['title'] = data['title'];
    if (sets.length > 1) {
      final peers = {
        for (final d in await ws.peers(selected['id'])) d['set']: d,
      };
      for (final s in sets) {
        if (s == selected) continue;
        final d = peers[s['id']];
        if (d == null || d['project'] != pid || d['revision'] != s['head'])
          throw const Failure(409);
        s['title'] = ws.view(d, env)['title'];
      }
    }
    doc = head;
    view = data;
    if (page == PageId.history) await loadHistory(head);
    if (page == PageId.changes) await loadChanges(head);
    if (agentPage && env != 'base') {
      final current = await ws.agentOverview(head, env);
      if (!mounted || session == null || doc != head) return;
      roster = current;
      agentsChecked = DateTime.now();
    }
  }

  Future<void> refresh() => page == PageId.notifications
      ? fetchInbox()
      : page == PageId.dashboard
      ? refreshDashboard()
      : page == PageId.supplier && selectedInvite != null
      ? refreshSupplier()
      : page == PageId.investigate && selectedInvite != null
      ? refreshInvestigation()
      : page == PageId.recertification
      ? loadReviews(env)
      : page == PageId.audit
      ? loadAudit()
      : page.needsProject
      ? loadConfig()
      : load(page);
  String get scope => env == 'base'
      ? 'Base configuration'
      : envs.firstWhere((e) => e['id'] == env)['name'];
  Future<void> register([Json? invite, bool personal = false]) async {
    final client = ws;
    final data = await form(
      context,
      personal
          ? 'New personal identity'
          : invite == null
          ? 'New organization'
          : 'Join ${invite["display_name"]}',
      personal
          ? Task.personal
          : invite == null
          ? Task.create
          : Task.join,
    );
    if (data == null || !mounted || session != client) return;
    final keys = await Account.open();
    late Json file;
    try {
      file = keys.create(data['device'], data['root']);
    } finally {
      keys.close();
    }
    if (!mounted || session != client || !await saveVault(file['bundle']))
      return;
    if (!mounted || session != client) return;
    if (!await confirm(
      context,
      'Verify your saved file',
      'Choose the encrypted file you just saved to confirm you have a copy before registering this relationship.',
      'Choose file',
    ))
      return;
    final verified = await readVault();
    if (verified == null) return;
    if (!mounted || session != client) return;
    if (verified != file['bundle']) {
      problem =
          'The file does not match the one just saved. No relationship was registered. Start again and reopen the new file.';
      return;
    }
    final registered = await client.register(
      data['name'],
      file['pin'],
      invitation: invite?['id'],
      personal: personal,
    );
    if (!mounted || session != client) return;
    await load(PageId.identities);
    if (!mounted || session != client) return;
    final member = rows.singleWhere(
      (r) => r['id'] == registered['membership'] && r['rootPin'] == file['pin'],
    );
    await client.select(
      member,
      verified,
      data['device'],
      rootPassword: data['root'],
    );
    if (!mounted || session != client) return;
    await load(invite == null && !personal ? PageId.projects : PageId.sharing);
    if (!mounted || session != client) return;
    unawaited(pollInbox());
    notice = 'Device enrolled. Keep your encrypted file for future sign-ins.';
  }

  Future<void> startRelationship() async {
    final client = ws;
    final incoming = await client.accessList();
    if (!mounted || session != client) return;
    if (incoming.any(activeIncoming)) {
      clear();
      page = PageId.investigate;
      rows = incoming;
    } else if (ws.membership!['owner'] == true) {
      await load(PageId.dashboard);
      if (mounted && session == client && dashboard?.projects.isEmpty == true)
        await load(PageId.projects);
    } else {
      clear();
      page = PageId.sharing;
      rows = incoming;
    }
  }

  Future<void> select(Json member) async {
    final data = await form(context, 'Unlock ${member["name"]}', Task.unlock);
    if (data == null || !mounted || session == null) return;
    final file = await readVault();
    if (file == null) return;
    await ws.select(member, file, data['device'], rootPassword: data['root']);
    await startRelationship();
    if (mounted && session?.membership != null) unawaited(pollInbox());
  }

  Future<void> create(String type) async {
    final data = await form(context, 'New $type', Task.name);
    if (data == null) return;
    final name = data['name'] as String;
    if (type == 'project') {
      final pid = await ws.createProject(name);
      project = (await ws.projects()).singleWhere((r) => r['id'] == pid);
      await load(PageId.config);
    } else if (type == 'environment') {
      final eid = await ws.createEnvironment(project!['id'], name);
      await loadConfig(environment: eid);
    } else {
      final sid = await ws.createSet(project!['id'], name);
      await loadConfig(set: sid);
    }
  }

  Future<void> edit([Json? row, bool delete = false]) async {
    final data = await form(
      context,
      delete
          ? 'Delete entry'
          : row == null
          ? 'Add entry'
          : 'Update value',
      delete ? Task.delete : Task.entry,
      row: row,
      scope: scope,
    );
    if (data == null) return;
    final plan = await ws.prepareEdit(doc!, {
      'action': delete
          ? 'delete'
          : row == null
          ? 'add'
          : 'replace',
      if (row != null) 'entry': row['id'],
      if (row == null) ...{
        'kind': data['secret'] ? 'secret' : 'config',
        'name': data['key'],
      },
      if (!delete) ...{'environment': env, 'value': data['value']},
    });
    if (!mounted || session == null) return;
    if (plan.impact.length > 1 || row?['reference'] != null) {
      await confirmImpact(
        plan,
        row?['reference'] != null
            ? 'Override imported entry'
            : 'Update configuration',
        message: data['message'],
      );
      return;
    }
    final result = await ws.submitPrepared(plan, data['message']);
    await afterConfigUpdate(result);
  }

  Future<void> afterConfigUpdate(Json result) async {
    if (!mounted || session == null) return;
    notice = result['status'] == 'pending'
        ? 'Submitted for approval. Open Changes to track and publish it.'
        : 'Saved revision ${result["revision"]}.';
    final summary = result['distribution'];
    if (summary != null) {
      notice =
          '$notice  ${summary["refreshed"]} shares refreshed. ${summary["review"]} need review.';
      if (summary['failed'] > 0) {
        problem =
            '$notice  ${summary["failed"]} refreshes failed. Check Recipient access before deploying.';
      }
    }
    await loadConfig();
  }

  Future<void> reveal(Json row) async {
    final focus = focusVersion;
    final String value;
    if (receivedGrant != null) {
      final revealed = await ws.readShared(
        selectedInvite!,
        receivedGrant!,
        revealEntry: row['id'],
      );
      value = revealed['value'];
    } else {
      value = await ws.reveal(doc!, env, row['id']);
    }
    if (!mounted || session == null || focus != focusVersion) return;
    visible = row['id'];
    plain = value;
    mask = Timer(const Duration(seconds: 15), hide);
  }

  @override
  Widget build(BuildContext context) {
    if (session == null)
      return Scaffold(
        body: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(22),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 480),
              child: panel(
                Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    const Heading(
                      'Envarin',
                      'Connected workspace',
                      brand: true,
                    ),
                    Padding(
                      padding: const EdgeInsets.all(26),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          const Text(
                            'Sign in to your workspace',
                            style: TextStyle(
                              fontSize: 22,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          const SizedBox(height: 12),
                          const Text(
                            'Sign in with Keycloak, then unlock a device for the relationship you want to use.',
                            style: TextStyle(color: muted, height: 1.55),
                          ),
                          const SizedBox(height: 22),
                          const Text('Identity provider', style: small),
                          Text(widget.settings.issuer.toString(), style: mono),
                          const SizedBox(height: 14),
                          const Text('Configuration API', style: small),
                          Text(widget.settings.api.toString(), style: mono),
                          const SizedBox(height: 24),
                          if (problem != null) message(),
                          if (busy)
                            const LinearProgressIndicator()
                          else
                            action(
                              LucideIcons.arrowRight,
                              'Continue with Keycloak',
                              () => run(() => login(false)),
                              primary: true,
                            ),
                          const SizedBox(height: 16),
                          const Text(
                            'Test environment  ·  Use synthetic data only',
                            textAlign: TextAlign.center,
                            style: small,
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      );
    final wide = MediaQuery.sizeOf(context).width >= 960;
    return CallbackShortcuts(
      bindings: {const SingleActivator(LogicalKeyboardKey.escape): hide},
      child: Focus(
        autofocus: true,
        child: Scaffold(
          drawer: wide ? null : Drawer(width: 245, child: navigation(true)),
          onDrawerChanged: (_) => hide(),
          body: SafeArea(
            child: Row(
              children: [
                if (wide) SizedBox(width: 238, child: navigation(false)),
                Expanded(
                  child: Column(
                    children: [
                      Material(
                        color: Colors.white,
                        child: Padding(
                          padding: EdgeInsets.symmetric(
                            horizontal: wide ? 32 : 12,
                            vertical: 12,
                          ),
                          child: Row(
                            children: [
                              if (!wide)
                                Builder(
                                  builder: (ctx) => tool(
                                    LucideIcons.menu,
                                    'Navigation',
                                    () => Scaffold.of(ctx).openDrawer,
                                  ),
                                ),
                              Expanded(
                                child: Text(
                                  ws.membership?['organizationId'] == ''
                                      ? 'Direct relationship'
                                      : ws.membership?['organization'] ??
                                            'Account',
                                  overflow: TextOverflow.ellipsis,
                                  style: label,
                                ),
                              ),
                              if (MediaQuery.sizeOf(context).width > 630) ...[
                                const Icon(
                                  LucideIcons.shieldCheck,
                                  size: 16,
                                  color: green,
                                ),
                                const SizedBox(width: 7),
                                Text(ws.api.origin.host, style: small),
                                const SizedBox(width: 18),
                              ],
                              if (ws.membership != null) notificationBell(),
                              tool(
                                LucideIcons.refreshCw,
                                'Refresh',
                                () => run(refresh),
                              ),
                              tool(
                                LucideIcons.logOut,
                                'End local session',
                                () => end(),
                              ),
                            ],
                          ),
                        ),
                      ),
                      if (busy)
                        const LinearProgressIndicator(minHeight: 2)
                      else
                        const Divider(height: 2),
                      Expanded(
                        child: IgnorePointer(
                          ignoring: busy,
                          child: ListView(
                            padding: EdgeInsets.all(wide ? 34 : 16),
                            children: [
                              if (problem != null || notice != null) message(),
                              Wrap(
                                spacing: 16,
                                runSpacing: 12,
                                alignment: WrapAlignment.spaceBetween,
                                crossAxisAlignment: WrapCrossAlignment.center,
                                children: [
                                  Text(
                                    page.title,
                                    style: const TextStyle(
                                      fontWeight: FontWeight.w700,
                                      fontSize: 27,
                                      letterSpacing: -.8,
                                    ),
                                  ),
                                  if (page == PageId.investigate &&
                                      selectedInvite != null)
                                    backToEnvironments(),
                                  if (page == PageId.identities && !newCustomer)
                                    action(
                                      LucideIcons.plus,
                                      'New organization',
                                      () => run(register),
                                      primary: true,
                                    ),
                                  if (page == PageId.projects &&
                                      ws.membership?['owner'] == true)
                                    action(
                                      LucideIcons.plus,
                                      offerSetup
                                          ? 'Create manually'
                                          : 'New project',
                                      () => run(() => create('project')),
                                      primary: !offerSetup,
                                    ),
                                  if (page == PageId.members)
                                    action(
                                      LucideIcons.plus,
                                      'Invite member',
                                      () => run(invite),
                                      primary: true,
                                    ),
                                  if (page == PageId.references &&
                                      graph != null)
                                    action(
                                      LucideIcons.plus,
                                      'Add reference',
                                      graph!.sources.isEmpty
                                          ? null
                                          : () => run(addReference),
                                      primary: true,
                                    ),
                                  if (agentPage && roster != null)
                                    action(
                                      LucideIcons.plus,
                                      'Enroll Agent',
                                      () => run(enrollAgent),
                                      primary: true,
                                    ),
                                  if (page == PageId.config &&
                                      view != null &&
                                      !emptyFirstSet)
                                    action(
                                      LucideIcons.plus,
                                      'Add entry',
                                      () => run(edit),
                                      primary: true,
                                    ),
                                ],
                              ),
                              const SizedBox(height: 20),
                              if (page == PageId.notifications)
                                ...notificationPage()
                              else if (page == PageId.dashboard)
                                ...ownerPage()
                              else if (page == PageId.supplier)
                                ...supplierPage()
                              else if (page == PageId.investigate)
                                ...investigations()
                              else if (page == PageId.sharing)
                                ...sharing()
                              else if (page == PageId.reviews)
                                ...reviewInbox()
                              else if (page == PageId.recertification)
                                ...recertificationPage()
                              else if (page == PageId.audit)
                                ...auditPage()
                              else if (page == PageId.workloads)
                                ...workloadPage()
                              else if (page == PageId.deployments)
                                ...deploymentsPage()
                              else if (page == PageId.schemas)
                                ...schemasPage()
                              else if (page == PageId.references)
                                ...referencesPage()
                              else if (page == PageId.history)
                                ...historyPage()
                              else if (page == PageId.changes)
                                ...changesPage()
                              else if (agentPage)
                                ...agentsPage()
                              else if (page == PageId.config)
                                ...configuration()
                              else
                                ...directory(),
                            ],
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget navigation(bool drawer) => Material(
    color: navy,
    child: SafeArea(
      child: Builder(
        builder: (ctx) => ListView(
          padding: const EdgeInsets.all(16),
          children: [
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 15, horizontal: 8),
              child: Row(
                children: [
                  CustomPaint(size: Size.square(31), painter: Brand()),
                  SizedBox(width: 10),
                  Text(
                    'Envarin',
                    style: TextStyle(
                      color: Colors.white,
                      fontSize: 23,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
            Padding(
              padding: const EdgeInsets.all(10),
              child: Text(
                ws.membership?['name'] ?? 'Choose a relationship',
                style: const TextStyle(color: steel),
              ),
            ),
            for (final item in PageId.values)
              if (item == PageId.identities ||
                  ws.membership != null &&
                      (!item.needsProject ||
                          project != null && ws.membership!['owner'] == true) &&
                      (![
                            PageId.members,
                            PageId.projects,
                            PageId.dashboard,
                          ].contains(item) ||
                          ws.membership!['owner'] == true))
                ListTile(
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(9),
                  ),
                  selected: item == page,
                  selectedTileColor: const Color(0xff213a66),
                  selectedColor: Colors.white,
                  textColor: steel,
                  iconColor: steel,
                  leading: Icon(item.icon, size: 18),
                  title: Text(item.title, style: label),
                  onTap: () {
                    if (drawer) Navigator.pop(ctx);
                    if (item != page) run(() => load(item));
                  },
                ),
            const Divider(height: 48, color: Color(0xff304361)),
            const Padding(
              padding: EdgeInsets.symmetric(horizontal: 12),
              child: Text(
                'Connected lab  ·  Test data only',
                style: TextStyle(color: steel, fontSize: 12),
              ),
            ),
          ],
        ),
      ),
    ),
  );

  Widget message() => Padding(
    padding: const EdgeInsets.only(bottom: 16),
    child: Text(
      problem ?? notice ?? '',
      style: TextStyle(
        color: problem == null ? green : Colors.red.shade800,
        fontWeight: FontWeight.w600,
      ),
    ),
  );
  Future<void> invite() async {
    final data = await form(context, 'Invite member', Task.invite);
    if (data == null) return;
    await ws.invite(data['subject']);
    notice = 'Invitation created.';
  }

  Widget tile(
    String title,
    String detail,
    IconData icon, {
    VoidCallback? open,
    Widget? trailing,
  }) => ListTile(
    contentPadding: const EdgeInsets.symmetric(horizontal: 18, vertical: 8),
    leading: Icon(icon, color: blue),
    title: Text(title, style: label),
    subtitle: Text(detail, style: small),
    onTap: open,
    trailing:
        trailing ??
        (open == null ? null : const Icon(LucideIcons.chevronRight, size: 16)),
  );
  List<Widget> directory() => [
    if (page == PageId.identities) ...[
      if (newCustomer)
        welcome()
      else
        const Heading(
          'Select a relationship',
          'Each relationship uses its own keys and permissions. Use the shield beside an owner relationship to recover a project.',
        ),
      const SizedBox(height: 16),
      SelectableText('Your subject ID  ·  $subject', style: small),
      const SizedBox(height: 10),
      if (!rows.any((m) => m['organizationId'] == ''))
        Align(
          alignment: Alignment.centerLeft,
          child: action(
            LucideIcons.userPlus,
            'New personal identity',
            () => run(() => register(null, true)),
          ),
        ),
      const SizedBox(height: 14),
      for (final invitation in invites)
        panel(
          tile(
            'Join ${invitation["display_name"]}',
            'Organization invitation',
            LucideIcons.mail,
            open: () => run(() => register(invitation)),
          ),
        ),
    ],
    if (page == PageId.devices) ...[
      ...identityDetails(),
      if (ws.membership?['organizationId'] != '')
        Align(
          alignment: Alignment.centerLeft,
          child: action(
            LucideIcons.shieldCheck,
            'Custodian requests',
            () => run(custodianInbox),
          ),
        ),
      Align(
        alignment: Alignment.centerLeft,
        child: action(
          LucideIcons.pencil,
          'Name this device',
          () => run(labelDevice),
        ),
      ),
      const SizedBox(height: 12),
      const Text(
        'Revoking a device blocks future server access. Existing local copies are unaffected.',
        style: small,
      ),
      const SizedBox(height: 12),
    ],
    if (offerSetup && page == PageId.projects)
      FirstProjectGuide(
        ws.membership!['organization'],
        key: ValueKey((ws.relationship, ws.device)),
        onCreate: (plan) => run(() => startProject(plan)),
      ),
    if (!offerSetup &&
        !newCustomer &&
        rows.isEmpty &&
        invites.isEmpty &&
        !busy &&
        problem == null)
      panel(
        Padding(
          padding: const EdgeInsets.all(26),
          child: Text(switch (page) {
            PageId.identities =>
              'No relationships yet. Create an organization or accept an invitation.',
            PageId.projects => 'No owned projects for this relationship.',
            _ => 'Nothing to display.',
          }, style: const TextStyle(color: muted)),
        ),
      ),
    if (rows.isNotEmpty)
      panel(
        Column(
          children: [
            for (final r in rows) ...[
              if (r != rows.first) const Divider(height: 1),
              switch (page) {
                PageId.identities => tile(
                  r['name'],
                  '${r["organization"] == "" ? "Direct" : r["organization"]}  ·  ${r["id"]}',
                  LucideIcons.keyRound,
                  open: () => run(() => select(r)),
                  trailing: r['owner'] == true
                      ? tool(
                          LucideIcons.shieldCheck,
                          'Recover project',
                          () => run(() => recoverProject(r)),
                        )
                      : null,
                ),
                PageId.projects => tile(
                  r['name'],
                  r['archived'] ? 'Archived' : r['id'],
                  LucideIcons.box,
                  open: r['archived']
                      ? null
                      : () => run(() async {
                          project = r;
                          await load(PageId.config);
                        }),
                ),
                PageId.devices => tile(
                  '${r["name"] == "" ? "Device" : r["name"]}  ·  ${r["current"]
                      ? "Current"
                      : r["revoked"]
                      ? "Revoked"
                      : "Enrolled"}',
                  '${r["id"]}  ·  ${r["fingerprint"]}',
                  LucideIcons.laptop,
                  trailing: r['revoked']
                      ? null
                      : tool(
                          LucideIcons.ban,
                          'Revoke device',
                          () => run(() async {
                            if (await confirm(
                              context,
                              'Revoke device?',
                              r['current']
                                  ? 'This is your current device. You may lose access to encrypted sets held only by this device.'
                                  : 'Block this device from future access?',
                              'Revoke',
                              danger: true,
                            )) {
                              await ws.revoke(r['id']);
                              await load(
                                r['current']
                                    ? PageId.identities
                                    : PageId.devices,
                              );
                            }
                          }),
                        ),
                ),
                PageId.members => tile(
                  r['display_name'],
                  r['suspended'] ? 'Suspended' : r['subject'],
                  LucideIcons.user,
                  trailing: r['id'] == ws.relationship || r['suspended']
                      ? null
                      : tool(
                          LucideIcons.ban,
                          'Suspend member',
                          () => run(() async {
                            if (await confirm(
                              context,
                              'Suspend member?',
                              'Suspend ${r["display_name"]} in this organization?',
                              'Suspend',
                              danger: true,
                            )) {
                              await ws.suspend(r['id']);
                              await refresh();
                            }
                          }),
                        ),
                ),
                _ => const SizedBox.shrink(),
              },
            ],
          ],
        ),
      ),
  ];

  bool get emptyFirstSet =>
      view != null &&
      doc?['revision'] == 1 &&
      (view!['entries'] as List).isEmpty;

  List<Widget> configuration() {
    final initial = emptyFirstSet;
    final entries = (view?['entries'] as List? ?? [])
        .cast<Json>()
        .where((r) => r['name'].toString().toLowerCase().contains(query))
        .toList();
    return [
      Heading(
        project!['name'],
        view == null
            ? 'Create an encrypted set to get started.'
            : '${view!["title"]}  ·  Revision ${doc!["revision"]}  ·  $scope',
      ),
      const SizedBox(height: 18),
      if (initial) ...[firstEntries(), const SizedBox(height: 18)],
      Wrap(
        spacing: 10,
        runSpacing: 10,
        children: [
          if (env != 'base')
            action(
              LucideIcons.userPlus,
              'Invite recipient',
              () => run(inviteRecipient),
            ),
          if (env != 'base')
            action(
              LucideIcons.slidersHorizontal,
              'Sharing policy',
              () => run(() => policy()),
            ),
          if (view != null && ws.membership?['owner'] == true)
            action(
              LucideIcons.shieldCheck,
              'Continuous recovery',
              () => run(coveragePanel),
            ),
          if (sets.isNotEmpty)
            chooser('Set', doc?['set'], [
              for (final s in sets)
                (
                  s['id'] as String,
                  '${s["title"]}  ·  ${s["id"].substring(0, 8)}',
                ),
            ], (v) => run(() => loadConfig(set: v))),
          if (view != null && !initial)
            action(LucideIcons.upload, 'Import file', () => run(importFile)),
          if (view != null && env != 'base')
            action(LucideIcons.download, 'Export file', () => run(exportFile)),
          if (view != null && ws.membership?['owner'] == true)
            action(
              LucideIcons.shieldCheck,
              'Recovery kit',
              () => run(recoveryKit),
            ),
          action(LucideIcons.plus, 'New set', () => run(() => create('set'))),
          chooser('Environment', env, [
            ('base', 'Base configuration'),
            for (final e in envs) (e['id'] as String, e['name'] as String),
          ], (v) => run(() => loadConfig(environment: v))),
          action(
            LucideIcons.plus,
            'New environment',
            () => run(() => create('environment')),
          ),
        ],
      ),
      const SizedBox(height: 18),
      if (view != null && env != 'base') ...[
        deliveryPanel(),
        const SizedBox(height: 16),
      ],
      if (view != null && !initial)
        panel(
          Column(
            children: [
              Padding(
                padding: const EdgeInsets.all(16),
                child: TextField(
                  controller: search,
                  key: ValueKey((doc?['set'], env, doc?['revision'])),
                  onChanged: (v) {
                    hide();
                    setState(() => query = v.trim().toLowerCase());
                  },
                  decoration: const InputDecoration(
                    prefixIcon: Icon(LucideIcons.search, size: 16),
                    hintText: 'Search by key',
                  ),
                ),
              ),
              if (entries.isEmpty)
                Padding(
                  padding: const EdgeInsets.all(30),
                  child: Text(
                    query.isEmpty
                        ? 'No entries in this set.'
                        : 'No matching keys.',
                    style: small,
                  ),
                ),
              for (final row in entries) ...[
                const Divider(height: 1),
                entry(row),
              ],
            ],
          ),
        ),
    ];
  }

  Widget chooser(
    String title,
    String? current,
    List<(String, String)> options,
    ValueChanged<String> choose,
  ) => PopupMenuButton<String>(
    tooltip: title,
    initialValue: current,
    onSelected: choose,
    onOpened: hide,
    itemBuilder: (_) => [
      for (final o in options)
        CheckedPopupMenuItem(
          value: o.$1,
          checked: current == o.$1,
          child: Text(o.$2),
        ),
    ],
    child: Container(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        border: Border.all(color: line),
        color: Colors.white,
        borderRadius: BorderRadius.circular(9),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Flexible(
            child: Text(
              options.where((o) => o.$1 == current).firstOrNull?.$2 ?? title,
              style: label,
              overflow: TextOverflow.ellipsis,
            ),
          ),
          const SizedBox(width: 9),
          const Icon(LucideIcons.chevronDown, size: 15),
        ],
      ),
    ),
  );
  Widget entry(Json row) {
    final secret = row['kind'] == 'secret';
    final shown = row['id'] == visible;
    final text = shown
        ? plain!
        : row['redacted'] == true
        ? '••••••••••••'
        : row['changed_since_delivery'] != null
        ? row['changed_since_delivery'] == true
              ? 'Changed since last delivery'
              : 'Unchanged since last delivery'
        : row['value'] == ''
        ? 'Empty'
        : row['value'] ??
              (receivedGrant != null && secret
                  ? ((receivedGrant!['rights'] as String).contains(
                          'secret.compare',
                        )
                        ? 'Comparison only'
                        : 'Name only')
                  : '—');
    final name = Text(row['name'], style: mono);
    final value = Row(
      children: [
        Expanded(
          child: Text(
            text,
            style: mono.copyWith(color: muted),
            maxLines: 3,
            overflow: TextOverflow.ellipsis,
          ),
        ),
        if (row['redacted'] == true)
          tool(
            shown ? LucideIcons.eyeOff : LucideIcons.eye,
            shown ? 'Hide secret' : 'Reveal for 15 seconds',
            shown ? hide : () => run(() => reveal(row)),
          ),
      ],
    );
    final buttons = receivedGrant != null
        ? Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              if (canInspectHistory(receivedGrant!, row))
                tool(
                  LucideIcons.history,
                  'Value history',
                  () => run(() => inspectValue(row)),
                  color: blue,
                ),
              if (currentGrant(receivedGrant!) &&
                  localEntryId(row['id']) &&
                  writableKinds(receivedGrant!).contains(row['kind']))
                tool(
                  LucideIcons.pencil,
                  'Propose replacement',
                  () => run(
                    () => propose(
                      selectedInvite!,
                      receivedGrant!,
                      row['kind'],
                      entry: row,
                    ),
                  ),
                ),
            ],
          )
        : Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              if (localEntryId(row['id']) && row['reference'] == null)
                tool(
                  LucideIcons.copy,
                  'Entry ID for a supplier',
                  () => run(() => shareEntryId(row)),
                ),
              tool(
                LucideIcons.pencil,
                'Edit value',
                () => run(() => edit(row)),
              ),
              if (RegExp('^[a-f0-9]{32}\$').hasMatch(row['id']))
                tool(
                  LucideIcons.trash2,
                  'Delete everywhere',
                  () => run(() => edit(row, true)),
                ),
            ],
          );
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 10, horizontal: 18),
      child: LayoutBuilder(
        builder: (_, c) => c.maxWidth < 660
            ? Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  name,
                  value,
                  Wrap(
                    spacing: 10,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      kind(secret),
                      Text(row['origin'], style: small),
                      buttons,
                    ],
                  ),
                ],
              )
            : Row(
                children: [
                  Expanded(flex: 3, child: name),
                  Expanded(flex: 4, child: value),
                  SizedBox(
                    width: 110,
                    child: Align(
                      alignment: Alignment.centerLeft,
                      child: kind(secret),
                    ),
                  ),
                  SizedBox(width: 86, child: Text(row['origin'], style: small)),
                  buttons,
                ],
              ),
      ),
    );
  }
}
