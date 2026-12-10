import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/event.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:prism_ui/banner.dart';

import 'diagnostic_capture.dart';

final _recorder = _DiagnosticRecorder();

class _DiagnosticRecorder extends ChangeNotifier with CoreEventListener {
  DiagnosticCapture? _capture;
  Timer? _autoStop;
  Timer? _expiration;
  bool get recording => _autoStop != null;
  bool get awaitingExport => _capture != null && !recording;

  void start(Mode configuredMode, DiagnosticScope scope) {
    if (_capture != null) return;
    _capture = DiagnosticCapture(
      startedAt: DateTime.now(),
      configuredMode: configuredMode,
      scope: scope,
    );
    coreEventManager.addListener(this);
    _autoStop = Timer(DiagnosticCapture.duration, () => stop(timedOut: true));
    notifyListeners();
  }

  void stop({bool timedOut = false}) {
    if (!recording) return;
    _autoStop?.cancel();
    _autoStop = null;
    coreEventManager.removeListener(this);
    _capture?.stop(DateTime.now(), timedOut: timedOut);
    _expiration = Timer(const Duration(minutes: 5), discard);
    notifyListeners();
  }

  void discard() {
    if (recording) stop();
    _expiration?.cancel();
    _expiration = null;
    _capture = null;
    notifyListeners();
  }

  Future<bool> save() async {
    final capture = _capture;
    if (capture == null || recording) return false;
    final saved = await picker.saveFile(
      'flclash-diagnostics.json',
      capture.encode(),
    );
    if (saved != null && identical(capture, _capture)) discard();
    return saved != null;
  }

  @override
  void onRequest(TrackerInfo connection) =>
      _capture?.recordConnection(connection);

  @override
  void onRequestTraffic(Map<String, RequestTraffic> traffic) =>
      _capture?.recordTraffic(traffic, DateTime.now());

  @override
  void onRequestsClosed(Set<String> ids) =>
      _capture?.closeConnections(ids, DateTime.now());

  @override
  void onDns(DnsQuery query) => _capture?.recordDns(query);
}

class DiagnosticAction extends ConsumerStatefulWidget {
  const DiagnosticAction({super.key});

  @override
  ConsumerState<DiagnosticAction> createState() => _DiagnosticActionState();
}

class _DiagnosticActionState extends ConsumerState<DiagnosticAction> {
  bool _busy = false;

  Future<void> _run() async {
    if (_busy) return;
    setState(() => _busy = true);
    final strings = context.appLocalizations;
    try {
      if (_recorder.recording) {
        _recorder.stop();
      }
      if (_recorder.awaitingExport) {
        if (await _recorder.save() && mounted) {
          dialogs.showBanner(strings.diagnosticsSaved);
        }
        return;
      }
      if (ref.read(coreStatusProvider) != CoreStatus.connected) {
        dialogs.showBanner(
          strings.diagnosticsNeedsVpn,
          level: BannerLevel.error,
        );
        return;
      }
      final scope = await dialogs.showCommonDialog<DiagnosticScope>(
        context: context,
        child: Builder(
          builder: (context) {
            return AlertDialog(
              title: strings.diagnosticsTitle,
              actions: [
                TextButton(
                  onPressed: () => Navigator.of(context).pop(),
                  child: Text(strings.cancel),
                ),
                TextButton(
                  onPressed: () =>
                      Navigator.of(context).pop(DiagnosticScope.all),
                  child: Text(strings.diagnosticsCaptureAll),
                ),
                TextButton(
                  onPressed: () =>
                      Navigator.of(context).pop(DiagnosticScope.playAndTikTok),
                  child: Text(strings.diagnosticsCapturePlayTikTok),
                ),
              ],
              child: Text(strings.diagnosticsConsent),
            );
          },
        ),
      );
      if (scope == null || !mounted) return;
      _recorder.start(ref.read(patchClashConfigProvider).mode, scope);
      dialogs.showBanner(strings.diagnosticsStarted);
    } catch (_) {
      if (mounted) {
        dialogs.showBanner(
          strings.diagnosticsExportError,
          level: BannerLevel.error,
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final strings = context.appLocalizations;
    return ListenableBuilder(
      listenable: _recorder,
      builder: (context, _) {
        return AppBarActionButton(
          data: IconButtonData(
            glyph: _recorder.recording || _recorder.awaitingExport
                ? AppGlyphs.export
                : AppGlyphs.info,
            tooltip: _recorder.recording
                ? strings.diagnosticsStopAndExport
                : _recorder.awaitingExport
                ? strings.diagnosticsExport
                : strings.diagnosticsTitle,
            isSelected: _recorder.recording ? true : null,
            onPressed: _busy ? null : _run,
          ),
        );
      },
    );
  }
}
