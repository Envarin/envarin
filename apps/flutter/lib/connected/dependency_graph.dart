part of 'screen.dart';

const _frozen = Color(0xff92601a);
typedef _Edge = ({String source, String consumer, bool live});

/// Group parallel links of the same kind. Keep live and pinned paths distinct,
/// including when a single pair of sets has both kinds of link.
class _Layout {
  final Map<String, Rect> boxes = {};
  final edges = <_Edge>{};
  late final Size size;
  _Layout(Map<String, Json> sets, String focus, bool all) {
    for (final n in sets.entries) {
      for (final r in n.value['references']) {
        edges.add((
          source: r['source'] as String,
          consumer: n.key,
          live: r['effective'] == 'live',
        ));
      }
    }
    final visible = {focus};
    if (all) {
      visible.addAll(sets.keys);
    } else {
      int count;
      do {
        count = visible.length;
        for (final e in edges) {
          if (visible.contains(e.source) || visible.contains(e.consumer))
            visible.addAll([e.source, e.consumer]);
        }
      } while (count != visible.length);
      edges.removeWhere((e) => !visible.contains(e.source));
    }
    final levels = dependencyLevels(sets, visible);
    final height =
        levels.map((l) => l.length).reduce((a, b) => a > b ? a : b) * 114.0 +
        42;
    size = Size(levels.length * 254.0 - 20, height);
    for (final (x, level) in levels.indexed) {
      for (final (y, id) in level.indexed) {
        boxes[id] = Rect.fromLTWH(
          24 + 254.0 * x,
          (height - level.length * 114) / 2 + 18 + y * 114,
          186,
          78,
        );
      }
    }
  }
}

class DependencyGraph extends StatefulWidget {
  final Map<String, Json> nodes;
  final String selected;
  final ValueChanged<String> onSelect;
  const DependencyGraph({
    super.key,
    required this.nodes,
    required this.selected,
    required this.onSelect,
  });
  @override
  State<DependencyGraph> createState() => _DependencyGraphState();
}

class _DependencyGraphState extends State<DependencyGraph> {
  bool all = false;
  int reset = 0;
  @override
  Widget build(BuildContext context) {
    final g = _Layout(widget.nodes, widget.selected, all);
    final reachable = downstream(widget.nodes, widget.selected, liveOnly: true);
    final consumers = downstream(widget.nodes, widget.selected);
    return panel(
      Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(18, 12, 12, 10),
            child: Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 10,
              runSpacing: 6,
              children: [
                const Text(
                  'Dependency graph',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
                ),
                Wrap(
                  spacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    FilterChip(
                      selected: all,
                      label: const Text('All sets', style: label),
                      onSelected: (v) => setState(() {
                        all = v;
                      }),
                    ),
                    tool(
                      LucideIcons.focus,
                      'Center selection',
                      () => setState(() => reset++),
                    ),
                  ],
                ),
              ],
            ),
          ),
          const Divider(height: 1),
          LayoutBuilder(
            builder: (context, c) {
              final h = g.size.height.clamp(194.0, 440.0);
              final shift = Offset(
                (c.maxWidth - g.size.width) / 2,
                (h - g.size.height) / 2,
              );
              final center = g.boxes[widget.selected]!.center;
              final offset = Offset(
                shift.dx >= 0
                    ? shift.dx
                    : (c.maxWidth / 2 - center.dx).clamp(2 * shift.dx, 0.0),
                shift.dy >= 0
                    ? shift.dy
                    : (h / 2 - center.dy).clamp(2 * shift.dy, 0.0),
              );
              return SizedBox(
                height: h,
                child: ColoredBox(
                  color: sky,
                  child: _GraphViewport(
                    key: ValueKey((widget.selected, all, reset, offset)),
                    origin: offset,
                    child: SizedBox(
                      width: g.size.width,
                      height: g.size.height,
                      child: Stack(
                        children: [
                          Positioned.fill(
                            child: CustomPaint(painter: _Lines(g)),
                          ),
                          for (final node in g.boxes.entries)
                            Positioned.fromRect(
                              rect: node.value,
                              child: nodeCard(
                                node.key,
                                reachable.contains(node.key),
                                consumers.contains(node.key),
                              ),
                            ),
                        ],
                      ),
                    ),
                  ),
                ),
              );
            },
          ),
          const Divider(height: 1),
          Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 16,
                  runSpacing: 8,
                  children: [
                    pill(
                      'Live',
                      blue,
                      const Color(0xffedf3ff),
                      icon: LucideIcons.arrowRight,
                    ),
                    pill(
                      'Pinned',
                      _frozen,
                      const Color(0xfffff4df),
                      icon: LucideIcons.pin,
                    ),
                    Text(
                      'Downstream sets   ·   ${reachable.length} live   ·   ${consumers.length - reachable.length} pinned only',
                      style: label,
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                const Text(
                  'Arrows point from source to consumer. Select a set to inspect it, drag to pan or scroll to zoom. The change preview shows which sets actually advance after selections and overrides.',
                  style: small,
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget nodeCard(String id, bool live, bool downstreamNode) {
    final n = widget.nodes[id]!;
    final selected = widget.selected == id;
    final color = selected
        ? Colors.white
        : live
        ? blue
        : downstreamNode
        ? _frozen
        : muted;
    return Tooltip(
      message: '${n["title"]}  ·  $id',
      child: Material(
        color: selected ? const Color(0xff183c74) : Colors.white,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: BorderSide(
            color: selected
                ? navy
                : live
                ? const Color(0xff9cb9ff)
                : line,
          ),
        ),
        child: InkWell(
          borderRadius: BorderRadius.circular(12),
          onTap: selected ? null : () => widget.onSelect(id),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 13, vertical: 10),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(
                      selected
                          ? LucideIcons.layers
                          : downstreamNode && !live
                          ? LucideIcons.pin
                          : LucideIcons.box,
                      size: 16,
                      color: color,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        n['title'],
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: label.copyWith(
                          color: selected ? Colors.white : ink,
                          fontSize: 14,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 7),
                Text(
                  'Rev ${n["revision"]}  ·  ${id.substring(0, 8)}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: mono.copyWith(
                    color: selected ? const Color(0xffcfdeff) : muted,
                    fontSize: 11,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _Lines extends CustomPainter {
  final _Layout layout;
  _Lines(this.layout);
  @override
  bool shouldRepaint(_Lines old) => old.layout != layout;
  @override
  void paint(Canvas canvas, Size size) {
    for (final edge in layout.edges) {
      final start = layout.boxes[edge.source]!.centerRight;
      final end = layout.boxes[edge.consumer]!.centerLeft;
      final bend = ((end.dy - start.dy) * .25).clamp(-20.0, 20.0);
      final dy = edge.live ? -5.0 : 5.0;
      final a = start.translate(0, bend + dy);
      final b = end.translate(-3, dy - bend);
      final path = Path()..moveTo(a.dx, a.dy);
      if (b.dx - a.dx > 100) {
        final y = edge.live ? 10.0 : 21.0;
        path
          ..cubicTo(a.dx + 40, a.dy, a.dx + 12, y, a.dx + 47, y)
          ..lineTo(b.dx - 47, y)
          ..cubicTo(b.dx - 12, y, b.dx - 40, b.dy, b.dx, b.dy);
      } else {
        path.cubicTo(a.dx + 33, a.dy, b.dx - 33, b.dy, b.dx, b.dy);
      }
      final pen = Paint()
        ..color = edge.live ? blue : _frozen
        ..strokeWidth = 1.8
        ..style = PaintingStyle.stroke;
      if (edge.live) {
        canvas.drawPath(path, pen);
      } else {
        final metric = path.computeMetrics().first;
        for (double i = 0; i < metric.length; i += 9) {
          canvas.drawPath(metric.extractPath(i, i + 5), pen);
        }
      }
      canvas.drawPath(
        Path()
          ..moveTo(b.dx - 7, b.dy - 5)
          ..lineTo(b.dx, b.dy)
          ..lineTo(b.dx - 7, b.dy + 5),
        pen,
      );
    }
  }
}

class _GraphViewport extends StatefulWidget {
  final Offset origin;
  final Widget child;
  const _GraphViewport({
    required super.key,
    required this.origin,
    required this.child,
  });
  @override
  State<_GraphViewport> createState() => _ViewportState();
}

class _ViewportState extends State<_GraphViewport> {
  late final controller = TransformationController(
    Matrix4.translationValues(widget.origin.dx, widget.origin.dy, 0),
  );
  @override
  void dispose() {
    controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => InteractiveViewer(
    transformationController: controller,
    constrained: false,
    minScale: .15,
    maxScale: 2,
    boundaryMargin: const EdgeInsets.all(double.infinity),
    child: widget.child,
  );
}
