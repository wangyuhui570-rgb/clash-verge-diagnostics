import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

enum DeltaUpdateStatus {
  busy,
  noDelta,
  noMatchingDelta,
  permission,
  openApp,
  installFailed,
  verificationFailed,
  confirmInstall,
  installed,
}

class AndroidDeltaUpdater {
  const AndroidDeltaUpdater();

  static const _channel = MethodChannel('flclash_diagnostics/delta');

  Future<DeltaUpdateStatus> install() async {
    final status = await _channel.invokeMethod<String>('installDelta');
    return DeltaUpdateStatus.values.asNameMap()[status] ??
        DeltaUpdateStatus.verificationFailed;
  }

  Future<bool> openPermission() async =>
      await _channel.invokeMethod<bool>('openInstallPermission') ?? false;
}

class DiagnosticDeltaButton extends StatefulWidget {
  const DiagnosticDeltaButton({super.key});

  @override
  State<DiagnosticDeltaButton> createState() => _DiagnosticDeltaButtonState();
}

class _DiagnosticDeltaButtonState extends State<DiagnosticDeltaButton> {
  bool _running = false;
  final _service = const AndroidDeltaUpdater();

  Future<void> _update() async {
    if (_running) return;
    setState(() => _running = true);
    final l = context.appLocalizations;
    try {
      final status = await _service.install();
      if (!mounted) return;
      if (status == DeltaUpdateStatus.permission) {
        final confirmed = await dialogs.showMessage(
          context: context,
          title: l.deltaUpdatePermissionTitle,
          message: TextSpan(text: l.deltaUpdatePermissionBody),
        );
        if (confirmed == true && mounted && !await _service.openPermission()) {
          if (!mounted) return;
          dialogs.showBanner(l.deltaUpdatePermissionFailed);
        }
        return;
      }
      final message = switch (status) {
        DeltaUpdateStatus.busy => l.deltaUpdateChecking,
        DeltaUpdateStatus.noDelta => l.deltaUpdateNone,
        DeltaUpdateStatus.noMatchingDelta => l.deltaUpdateNoBase,
        DeltaUpdateStatus.openApp => l.deltaUpdateForeground,
        DeltaUpdateStatus.installFailed => l.deltaUpdateInstallFailed,
        DeltaUpdateStatus.verificationFailed => l.deltaUpdateVerificationFailed,
        DeltaUpdateStatus.confirmInstall => l.deltaUpdateConfirm,
        DeltaUpdateStatus.installed => l.deltaUpdateInstalled,
        DeltaUpdateStatus.permission => '',
      };
      dialogs.showBanner(message);
    } on PlatformException {
      if (!mounted) return;
      dialogs.showBanner(l.deltaUpdateVerificationFailed);
    } on MissingPluginException {
      if (!mounted) return;
      dialogs.showBanner(l.deltaUpdateUnsupported);
    } finally {
      if (mounted) setState(() => _running = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    return TonalButton(
      size: TonalButtonSize.bar,
      glyph: AppGlyphs.sync,
      label: _running ? l.deltaUpdateChecking : l.deltaUpdateLabel,
      onPressed: _running ? null : _update,
    );
  }
}
