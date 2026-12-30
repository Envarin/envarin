import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:lucide_icons_flutter/lucide_icons.dart';

import 'lab.dart' show GrantDemo;
import 'style.dart';
import 'workspace.dart';

part 'configuration.dart';
part 'dialogs.dart';
part 'sections.dart';

enum Section {
  config('Configuration', LucideIcons.slidersHorizontal),
  environments('Environments', LucideIcons.layers),
  compare('Compare', LucideIcons.arrowRightLeft),
  access('Access', LucideIcons.users),
  activity('Activity', LucideIcons.history);

  const Section(this.label, this.icon);
  final String label;
  final IconData icon;
}

class Dashboard extends StatefulWidget {
  const Dashboard(this.workspace, {required this.end, super.key});
  final Workspace workspace;
  final VoidCallback end;
  @override
  State<Dashboard> createState() => _DashboardState();
}

class _DashboardState extends State<Dashboard> with WidgetsBindingObserver {
  Workspace get ws => widget.workspace;
  final _scaffold = GlobalKey<ScaffoldState>();
  final _search = TextEditingController();
  final _focus = FocusNode();
  final _scroll = ScrollController();
  Section section = Section.config;
  Environment other = Environment.staging;
  bool differencesOnly = false, collapsed = false;
  String filter = 'All types', query = '', sort = 'Key';
  int page = 0;
  bool descending = false;
  Timer? _timer;
  ({int id, String value})? shown;
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _timer?.cancel();
    _focus.dispose();
    _scroll.dispose();
    _search.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) hide();
  }

  void hide() {
    _timer?.cancel();
    if (shown != null && mounted) setState(() => shown = null);
  }

  void change(VoidCallback update) {
    hide();
    setState(update);
  }

  void navigate(
    Section next, {
    String? project,
    Environment? env,
    Actor? actor,
  }) {
    if (_scaffold.currentState!.isDrawerOpen)
      _scaffold.currentState!.closeDrawer();
    _focus.unfocus();
    _search.clear();
    change(() {
      ws.select(app: project, environment: env, identity: actor);
      if (ws.env == other)
        other = Environment.values.firstWhere((e) => e != ws.env);
      query = '';
      filter = 'All types';
      page = 0;
      section = next;
    });
    if (_scroll.hasClients) _scroll.jumpTo(0);
  }

  void message(String text) {
    if (mounted)
      ScaffoldMessenger.of(context)
        ..clearSnackBars()
        ..showSnackBar(
          SnackBar(
            content: Text(text),
            width: MediaQuery.sizeOf(context).width < 440 ? null : 360,
            duration: const Duration(seconds: 2),
          ),
        );
  }

  void openLab() {
    hide();
    if (_scaffold.currentState!.isDrawerOpen)
      _scaffold.currentState!.closeDrawer();
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => Scaffold(
          appBar: AppBar(title: const Text('Encryption lab')),
          body: const GrantDemo(),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final width = MediaQuery.sizeOf(context).width;
    final mobile = width < 990;
    return CallbackShortcuts(
      bindings: {
        for (final shortcut in [
          const SingleActivator(LogicalKeyboardKey.keyK, meta: true),
          const SingleActivator(LogicalKeyboardKey.keyK, control: true),
        ])
          shortcut: () {
            if (section != Section.config) navigate(Section.config);
            WidgetsBinding.instance.addPostFrameCallback((_) {
              if (mounted) _focus.requestFocus();
            });
            setState(() {});
          },
        const SingleActivator(LogicalKeyboardKey.escape): hide,
      },
      child: Focus(
        autofocus: true,
        child: Scaffold(
          key: _scaffold,
          drawer: mobile ? Drawer(width: 255, child: sidebar()) : null,
          onDrawerChanged: (open) {
            if (open) hide();
          },
          body: SafeArea(
            child: Row(
              children: [
                if (!mobile && !collapsed)
                  SizedBox(width: width < 1150 ? 214 : 238, child: sidebar()),
                Expanded(
                  child: Column(
                    children: [
                      topbar(mobile),
                      Expanded(
                        child: LayoutBuilder(
                          builder: (context, area) => body(area.maxWidth),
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

  Widget body(double width) {
    final gap = width < 580
        ? 16.0
        : width < 960
        ? 24.0
        : 36.0;
    final w = (width - gap * 2).clamp(0.0, 1360.0).toDouble();
    return SingleChildScrollView(
      controller: _scroll,
      padding: EdgeInsets.fromLTRB(gap, gap < 20 ? 22 : 30, gap, 36),
      child: Center(
        child: SizedBox(
          width: w,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      section.label,
                      style: TextStyle(
                        fontSize: w < 480 ? 24 : 29,
                        fontWeight: FontWeight.w700,
                        letterSpacing: -.95,
                      ),
                    ),
                  ),
                  if (section == Section.config) ...[
                    if (ws.owner) ...[
                      if (w >= 535)
                        action(LucideIcons.download, 'Export', export)
                      else
                        tool(LucideIcons.download, 'Export', export),
                      const SizedBox(width: 10),
                    ],
                    if (ws.canEdit)
                      if (w < 440)
                        FilledButton(
                          onPressed: () => editor(),
                          style: FilledButton.styleFrom(
                            padding: EdgeInsets.zero,
                            minimumSize: const Size(40, 40),
                          ),
                          child: const Icon(
                            LucideIcons.plus,
                            size: 19,
                            semanticLabel: 'Add entry',
                          ),
                        )
                      else
                        action(
                          LucideIcons.plus,
                          'Add entry',
                          () => editor(),
                          primary: true,
                        )
                    else
                      pill(
                        'Read only',
                        muted,
                        Colors.white,
                        icon: LucideIcons.lock,
                      ),
                  ],
                ],
              ),
              const SizedBox(height: 23),
              switch (section) {
                Section.config => configuration(w),
                Section.environments => environments(w),
                Section.access => access(w),
                Section.activity => activity(w),
                Section.compare => compare(w),
              },
            ],
          ),
        ),
      ),
    );
  }

  Widget topbar(bool mobile) {
    final w = MediaQuery.sizeOf(context).width;
    return Container(
      height: 68,
      decoration: const BoxDecoration(
        color: Colors.white,
        border: Border(bottom: BorderSide(color: line)),
      ),
      padding: EdgeInsets.symmetric(horizontal: w < 600 ? 10 : 24),
      child: Row(
        children: [
          tool(
            mobile ? LucideIcons.menu : LucideIcons.panelLeft,
            mobile ? 'Open navigation' : 'Toggle sidebar',
            () {
              hide();
              if (mobile) {
                _scaffold.currentState!.openDrawer();
              } else {
                setState(() => collapsed = !collapsed);
              }
            },
            size: 19,
          ),
          Container(
            height: 21,
            width: 1,
            color: line,
            margin: EdgeInsets.symmetric(horizontal: w < 600 ? 8 : 16),
          ),
          if (w > 650) ...[
            const Text(
              'Projects',
              style: TextStyle(color: muted, fontSize: 13),
            ),
            const SizedBox(width: 10),
            const Icon(LucideIcons.chevronRight, size: 14, color: muted),
            const SizedBox(width: 10),
          ],
          PopupMenuButton<String>(
            tooltip: 'Switch project',
            onOpened: hide,
            position: PopupMenuPosition.under,
            onSelected: (name) => navigate(Section.config, project: name),
            itemBuilder: (_) => [
              for (final name in Workspace.projects)
                CheckedPopupMenuItem(
                  value: name,
                  checked: name == ws.project,
                  child: Text(name),
                ),
            ],
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 10, horizontal: 4),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(LucideIcons.box, size: 17, color: ink),
                  const SizedBox(width: 8),
                  Text(ws.project, style: label),
                  const SizedBox(width: 7),
                  const Icon(LucideIcons.chevronDown, size: 14, color: muted),
                ],
              ),
            ),
          ),
          const Spacer(),
          if ((mobile || collapsed) && w >= 350) pill('Demo', blue, sky),
          if (w > 620)
            TextButton.icon(
              onPressed: security,
              icon: const Icon(LucideIcons.shieldCheck, size: 17, color: green),
              label: const Text(
                'Session encrypted',
                style: TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w500,
                  color: green,
                ),
              ),
            )
          else
            tool(
              LucideIcons.shieldCheck,
              'Session security',
              security,
              color: green,
              size: 19,
            ),
          if (w > 535)
            Container(
              height: 21,
              width: 1,
              color: line,
              margin: const EdgeInsets.symmetric(horizontal: 10),
            ),
          if (w > 390)
            tool(
              LucideIcons.circleQuestionMark,
              'Workspace help',
              help,
              size: 18,
            ),
          const SizedBox(width: 4),
          tool(LucideIcons.logOut, 'End session', endSession, size: 18),
        ],
      ),
    );
  }

  Widget sidebar() {
    Widget heading(String text) => Padding(
      padding: const EdgeInsets.fromLTRB(13, 25, 10, 9),
      child: Text(
        text,
        style: const TextStyle(
          color: Color(0xff8295b6),
          fontWeight: FontWeight.w600,
          fontSize: 10.5,
          letterSpacing: 1.55,
        ),
      ),
    );
    Widget nav(
      String title,
      IconData icon,
      VoidCallback tap, [
      bool active = false,
    ]) => Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Material(
        color: active ? const Color(0xff213a66) : Colors.transparent,
        borderRadius: BorderRadius.circular(8),
        child: InkWell(
          onTap: tap,
          borderRadius: BorderRadius.circular(8),
          child: Container(
            height: 43,
            padding: const EdgeInsets.symmetric(horizontal: 13),
            child: Row(
              children: [
                Icon(
                  icon,
                  color: active ? const Color(0xff8ebfff) : steel,
                  size: 18,
                ),
                const SizedBox(width: 13),
                Text(
                  title,
                  style: TextStyle(
                    fontSize: 14,
                    color: active ? Colors.white : const Color(0xffc2cde1),
                    fontWeight: active ? FontWeight.w600 : FontWeight.w500,
                  ),
                ),
                if (active) ...[
                  const Spacer(),
                  Container(
                    width: 6,
                    height: 6,
                    decoration: const BoxDecoration(
                      shape: BoxShape.circle,
                      color: Color(0xff6ba5ff),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
    return Material(
      color: navy,
      child: SafeArea(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const SizedBox(
              height: 78,
              child: Padding(
                padding: EdgeInsets.only(left: 25),
                child: Row(
                  children: [
                    CustomPaint(size: Size.square(32), painter: Brand()),
                    SizedBox(width: 10),
                    Text(
                      'Envarin',
                      style: TextStyle(
                        color: Colors.white,
                        fontSize: 23,
                        letterSpacing: -.9,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ],
                ),
              ),
            ),
            Expanded(
              child: ListView(
                padding: const EdgeInsets.symmetric(horizontal: 15),
                children: [
                  Container(
                    margin: const EdgeInsets.only(top: 6, bottom: 9),
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      border: Border.all(color: const Color(0xff2e405d)),
                      borderRadius: BorderRadius.circular(10),
                      color: const Color(0xff172641),
                    ),
                    child: Row(
                      children: [
                        Container(
                          width: 32,
                          height: 32,
                          decoration: BoxDecoration(
                            color: const Color(0xff294578),
                            borderRadius: BorderRadius.circular(8),
                          ),
                          child: const Icon(
                            LucideIcons.orbit,
                            color: Color(0xffa0caff),
                            size: 20,
                          ),
                        ),
                        const SizedBox(width: 11),
                        const Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'Orbit Labs',
                              style: TextStyle(
                                color: Colors.white,
                                fontWeight: FontWeight.w600,
                                fontSize: 14,
                              ),
                            ),
                            Text(
                              'Demo workspace',
                              style: TextStyle(color: steel, fontSize: 11.5),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                  heading('WORKSPACE'),
                  for (final item in Section.values.take(3))
                    nav(
                      item.label,
                      item.icon,
                      () => navigate(item),
                      section == item,
                    ),
                  heading('SECURITY'),
                  for (final item in Section.values.skip(3))
                    nav(
                      item.label,
                      item.icon,
                      () => navigate(item),
                      section == item,
                    ),
                  nav('Encryption lab', LucideIcons.flaskConical, openLab),
                ],
              ),
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(15, 0, 15, 12),
              child: nav(
                'Help & shortcuts',
                LucideIcons.circleQuestionMark,
                help,
              ),
            ),
            const Divider(color: Color(0xff283a56), height: 1),
            PopupMenuButton<Actor>(
              tooltip: 'Switch demo identity',
              onOpened: hide,
              onSelected: (a) => navigate(Section.config, actor: a),
              itemBuilder: (_) => [
                for (final a in Actor.values)
                  CheckedPopupMenuItem<Actor>(
                    checked: a == ws.actor,
                    value: a,
                    child: Text('${a.name} · ${a.role}'),
                  ),
              ],
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 21,
                  vertical: 20,
                ),
                child: Row(
                  children: [
                    CircleAvatar(
                      radius: 17,
                      backgroundColor: const Color(0xffd0e3ff),
                      child: Text(
                        ws.actor.initials,
                        style: const TextStyle(
                          color: Color(0xff274b88),
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    const SizedBox(width: 11),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            ws.actor.name,
                            style: label.copyWith(color: Colors.white),
                          ),
                          Text(
                            ws.actor.role,
                            style: small.copyWith(color: steel),
                          ),
                        ],
                      ),
                    ),
                    const Icon(
                      LucideIcons.chevronsUpDown,
                      size: 16,
                      color: steel,
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
