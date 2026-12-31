import 'dart:convert';
import 'dart:typed_data';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:lucide_icons_flutter/lucide_icons.dart';
import '../style.dart';
import 'auth.dart';

Future<String?> readVault() async {
  final files = await openFiles(confirmButtonText: 'Open device file');
  return loadFiles(files);
}

// The CLI already stores these encrypted records separately. Keep the original
// JSON so the shared Rust parser can reject duplicate keys and check signatures.
Future<String?> loadFiles(List<XFile> files) async {
  if (files.isEmpty) return null;
  if (files.length > 3) throw const FormatException();
  var remaining = 480 * 1024;
  for (final f in files) {
    remaining -= await f.length();
    if (remaining < 0) throw const FormatException();
  }
  if (files.length == 1) return files.single.readAsString();
  final parts = <String, String>{};
  for (final file in files) {
    final raw = await file.readAsString();
    if (parts.containsKey(file.name) || jsonDecode(raw) is! Json)
      throw const FormatException();
    parts[file.name] = raw;
  }
  final directory = parts.remove('devices.json');
  final root = parts.remove('root.vault');
  if (directory == null || parts.length != 1) throw const FormatException();
  final device = parts.entries.single;
  final label = RegExp(
    r'^device-([a-zA-Z0-9_-]{1,48})[.]vault$',
  ).firstMatch(device.key)?.group(1);
  if (label == null) throw const FormatException();
  return '{"directory":$directory,"root":$root,"label":"$label","device":${device.value}}';
}

Future<bool> saveVault(String bundle) async {
  final name = 'envarin-${DateTime.now().millisecondsSinceEpoch}.vault';
  return saveLocalFile(name, bundle);
}

Future<bool> saveLocalFile(String name, String bundle) async {
  final place = await getSaveLocation(suggestedName: name);
  if (place == null) return false;
  await XFile.fromData(
    Uint8List.fromList(utf8.encode(bundle)),
    name: name,
    mimeType: 'application/octet-stream',
  ).saveTo(place.path);
  return true;
}

Future<bool> confirm(
  BuildContext context,
  String title,
  String description,
  String button, {
  bool danger = false,
}) async =>
    await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        scrollable: true,
        content: SizedBox(width: 390, child: Text(description)),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          FilledButton(
            style: danger
                ? FilledButton.styleFrom(backgroundColor: Colors.red.shade800)
                : null,
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(button),
          ),
        ],
      ),
    ) ??
    false;

// A contact card is a routing hint. It carries no keys, bearer token or
// permission, and it does not replace the independent device-code exchange.
String contactCard(Json member, String subject) => jsonEncode({
  'envarin': 1,
  'subject': subject,
  'recipient_name': member['name'],
  'organization_id': member['organizationId'] == ''
      ? null
      : member['organizationId'],
  'organization_name': member['organization'] == ''
      ? null
      : member['organization'],
});
Json parseContact(String text) {
  if (text.length > 1024) throw const FormatException();
  final data = jsonDecode(text);
  final uuid = RegExp(r'^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$');
  final name = RegExp(r'^[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,62}$');
  if (data is! Json ||
      data['envarin'] != 1 ||
      data.length != 5 ||
      !data.containsKey('organization_id') ||
      !data.containsKey('organization_name') ||
      data['recipient_name'] is! String ||
      !name.hasMatch(data['recipient_name']) ||
      data['subject'] is! String ||
      !uuid.hasMatch(data['subject']) ||
      (data['organization_id'] == null) !=
          (data['organization_name'] == null) ||
      data['organization_id'] != null &&
          (data['organization_id'] is! String ||
              !uuid.hasMatch(data['organization_id']) ||
              data['organization_name'] is! String ||
              !name.hasMatch(data['organization_name'])))
    throw const FormatException();
  return data;
}

enum Task {
  name,
  create,
  join,
  personal,
  unlock,
  prepareKit,
  exercise,
  recover,
  entry,
  delete,
  invite,
  recipient,
  alias,
}

Future<Json?> form(
  BuildContext context,
  String title,
  Task task, {
  Json? row,
  String? scope,
}) => showDialog<Json>(
  context: context,
  builder: (ctx) => _Fields(title, task, row, scope),
);

class _Fields extends StatefulWidget {
  final String title;
  final Task task;
  final Json? row;
  final String? scope;
  const _Fields(this.title, this.task, this.row, this.scope);
  @override
  State<_Fields> createState() => _FieldsState();
}

class _FieldsState extends State<_Fields> {
  final key = GlobalKey<FormState>();
  final data = <String, dynamic>{};
  bool enroll = false, direct = false, card = false;
  late bool secret = widget.row?['kind'] == 'secret';
  Widget input(
    String field,
    String label, {
    bool hidden = false,
    bool optional = false,
    String? initial,
    String? hint,
  }) {
    return Padding(
      padding: const EdgeInsets.only(top: 18),
      child: TextFormField(
        initialValue: initial,
        decoration: InputDecoration(
          labelText: label,
          helperText: hint,
          helperMaxLines: 3,
        ),
        obscureText: hidden,
        autocorrect: false,
        enableSuggestions: false,
        enableIMEPersonalizedLearning: false,
        keyboardType: hidden
            ? TextInputType.visiblePassword
            : TextInputType.text,
        validator: (value) {
          final v = value ?? '';
          if (!optional && v.trim().isEmpty) return 'Required';
          if (['device', 'root'].contains(field) &&
              (v.length < 16 || utf8.encode(v).length > 1024))
            return 'Use at least 16 characters, up to 1024 bytes.';
          if (field == 'confirmDevice' && v != data['device'] ||
              field == 'confirmRoot' && v != data['root'])
            return 'Passwords do not match.';
          if (field == 'root' && v == data['device'])
            return 'Choose a different password for each key.';
          if (field == 'key' &&
              !RegExp(r'^[A-Za-z_][A-Za-z0-9_]{0,127}$').hasMatch(v))
            return 'Enter a valid environment key.';
          if ((field == 'name' || (field == 'alias' && v.isNotEmpty)) &&
              !RegExp(r'^[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,62}$').hasMatch(v))
            return 'Start with a letter or digit. Use up to 63 characters.';
          if (field == 'message' && utf8.encode(v).length > 1024)
            return 'Use at most 1024 bytes.';
          if ((field == 'subject' || field == 'organization') &&
              !RegExp(
                r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$',
              ).hasMatch(v))
            return 'Enter a lowercase UUID.';
          data[field] = v;
          return null;
        },
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final task = widget.task;
    final create =
        task == Task.create || task == Task.join || task == Task.personal;
    final delete = task == Task.delete;
    return AlertDialog(
      title: Text(widget.title),
      scrollable: true,
      content: SizedBox(
        width: 420,
        child: Form(
          key: key,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (create) ...[
                const Text(
                  'Your device password unlocks this file for daily use. The relationship password authorizes enrollment. Save both separately from the encrypted file. Use test data only.',
                  style: TextStyle(color: muted),
                ),
                input(
                  'name',
                  task == Task.create
                      ? 'Organization name'
                      : 'Your display name',
                ),
              ],
              if (task == Task.prepareKit ||
                  task == Task.recover ||
                  task == Task.exercise) ...[
                Text(
                  task == Task.exercise
                      ? 'Verify the latest recovery material locally. Only a signed receipt leaves this device. No device will be enrolled.'
                      : task == Task.prepareKit
                      ? 'Choose a new password for the replacement device. Store it separately from the kit. Select your current vault with its relationship key next.'
                      : 'Enter the replacement password from kit creation and your existing relationship password. The new device will be enrolled for verification before you confirm the project transfer.',
                ),
                input('device', 'Replacement device password', hidden: true),
                if (task == Task.prepareKit)
                  input(
                    'confirmDevice',
                    'Confirm replacement password',
                    hidden: true,
                  ),
                input('root', 'Relationship password', hidden: true),
              ],
              if (task == Task.unlock) ...[
                const Text(
                  'Choose your encrypted file or select the CLI directory record and device file together. Include the CLI root file only for enrollment.',
                ),
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  value: enroll,
                  onChanged: (v) => setState(() => enroll = v!),
                  title: const Text('Enroll this device for the first time'),
                ),
              ],
              if (task == Task.unlock || create) ...[
                input(
                  'device',
                  'Device password',
                  hidden: true,
                  hint: 'At least 16 characters',
                ),
                if (create)
                  input(
                    'confirmDevice',
                    'Confirm device password',
                    hidden: true,
                  ),
                if (create || enroll)
                  input('root', 'Relationship password', hidden: true),
                if (create)
                  input(
                    'confirmRoot',
                    'Confirm relationship password',
                    hidden: true,
                  ),
              ],
              if (task == Task.alias) ...[
                Text(
                  widget.row!['organization_name'] ?? 'External organization',
                  style: label,
                ),
                input(
                  'alias',
                  'Private alias',
                  initial: widget.row?['organization_alias'],
                  optional: true,
                  hint:
                      'Visible only to this owner relationship. Leave blank to remove the alias.',
                ),
              ],
              if (task == Task.name) input('name', 'Name'),
              if (task == Task.recipient) ...[
                Text(widget.scope!, style: label),
                const SizedBox(height: 8),
                const Text(
                  'This registers an invitation inside Envarin. Sharing a set requires a separate decision after device verification.',
                  style: small,
                ),
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('Paste contact details from Envarin'),
                  value: card,
                  onChanged: (v) => setState(() => card = v!),
                ),
                if (card)
                  TextFormField(
                    autocorrect: false,
                    enableSuggestions: false,
                    maxLines: 3,
                    decoration: const InputDecoration(
                      labelText: 'Contact details',
                    ),
                    validator: (v) {
                      try {
                        final c = parseContact(v ?? '');
                        data['contact'] = c;
                        data['subject'] = c['subject'];
                        data['organization'] = c['organization_id'];
                        return null;
                      } on FormatException {
                        return 'Paste the complete Envarin contact details.';
                      }
                    },
                  ),
                if (!card)
                  CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Use a direct personal relationship'),
                    value: direct,
                    onChanged: (v) => setState(() => direct = v!),
                  ),
              ],
              if (task == Task.recipient && !card || task == Task.invite)
                input('subject', 'Keycloak subject UUID'),
              if (task == Task.recipient && !card && !direct)
                input('organization', 'Recipient organization UUID'),
              if (delete)
                Text(
                  'Delete ${widget.row!["name"]} from the base and every environment? This creates a new revision.',
                ),
              if (task == Task.entry) ...[
                Text('Target  ·  ${widget.scope}', style: label),
                const SizedBox(height: 12),
                if (widget.row == null) ...[
                  SegmentedButton<bool>(
                    segments: const [
                      ButtonSegment(value: false, label: Text('Variable')),
                      ButtonSegment(value: true, label: Text('Secret')),
                    ],
                    selected: {secret},
                    onSelectionChanged: (v) =>
                        setState(() => secret = v.single),
                  ),
                  input('key', 'Key'),
                ] else
                  Text(widget.row!['name'], style: mono),
                input(
                  'value',
                  secret ? 'New secret' : 'Value',
                  hidden: secret,
                  initial: secret ? null : widget.row?['value'],
                  optional: !secret,
                ),
              ],
              if (task == Task.entry || delete)
                input(
                  'message',
                  'Commit message',
                  optional: true,
                  hint:
                      'If required by policy. Reviewers can read this. Omit keys and values.',
                ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          style: delete
              ? FilledButton.styleFrom(backgroundColor: Colors.red.shade800)
              : null,
          onPressed: () {
            data.clear();
            if (key.currentState!.validate())
              Navigator.pop(context, {...data, 'secret': secret});
          },
          child: Text(
            create
                ? 'Save device file'
                : task == Task.exercise
                ? 'Run exercise'
                : task == Task.recover
                ? 'Verify replacement'
                : task == Task.unlock || task == Task.prepareKit
                ? 'Choose file'
                : delete
                ? 'Delete everywhere'
                : task == Task.invite || task == Task.recipient
                ? 'Invite'
                : 'Save',
          ),
        ),
      ],
    );
  }
}

class Heading extends StatelessWidget {
  final String title, detail;
  final bool brand;
  const Heading(this.title, this.detail, {super.key, this.brand = false});
  @override
  Widget build(BuildContext context) => Container(
    decoration: BoxDecoration(
      borderRadius: BorderRadius.circular(13),
      gradient: const LinearGradient(
        colors: [Color(0xff142746), Color(0xff154481)],
      ),
    ),
    clipBehavior: Clip.antiAlias,
    child: CustomPaint(
      painter: const Terrain(),
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                if (brand)
                  const CustomPaint(size: Size.square(30), painter: Brand())
                else
                  const Icon(
                    LucideIcons.layers,
                    size: 20,
                    color: Color(0xff83ddff),
                  ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    title,
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 21,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Text(
              detail,
              style: const TextStyle(
                color: Color(0xffddecff),
                fontSize: 13,
                fontWeight: FontWeight.w500,
              ),
            ),
          ],
        ),
      ),
    ),
  );
}
