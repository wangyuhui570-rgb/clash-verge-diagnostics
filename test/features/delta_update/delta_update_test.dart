import 'package:fl_clash/features/delta_update/delta_update.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const channel = MethodChannel('flclash_diagnostics/delta');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('native confirmation is distinct from a finished installation', () async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'installDelta');
      expect(call.arguments, isNull);
      return 'confirmInstall';
    });
    final status = await const AndroidDeltaUpdater().install();
    expect(status, DeltaUpdateStatus.confirmInstall);
    expect(status, isNot(DeltaUpdateStatus.installed));
  });

  test('unrecognized status is not treated as success', () async {
    messenger.setMockMethodCallHandler(channel, (call) async => 'unknown');
    expect(
      await const AndroidDeltaUpdater().install(),
      DeltaUpdateStatus.verificationFailed,
    );
  });
}
