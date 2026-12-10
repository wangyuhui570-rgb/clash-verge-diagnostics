import 'dart:convert';

import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/features/diagnostics/diagnostic_capture.dart';
import 'package:fl_clash/models/models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final start = DateTime.utc(2026, 1, 1, 8);
  final after = start.add(const Duration(seconds: 10));

  TrackerInfo connection({
    String id = 'original-id',
    String host = 'libra32-normal-alisg.tiktokv.com',
    DateTime? at,
    ConnectionFailure? failure,
    List<String> chains = const [
      'secret-node-user:password@192.0.2.70',
      'GLOBAL',
    ],
  }) => TrackerInfo(
    id: id,
    start: at ?? start,
    metadata: Metadata(
      network: 'TCP',
      process: 'com.zhiliaoapp.musically',
      processPath: '/data/user/0/PRIVATE/',
      host: host,
      sourceIP: '198.51.100.4',
      destinationIP: '203.0.113.9',
      destinationPort: '443',
      specialRules: 'URL=https://example.com/config?token=secret',
    ),
    chains: chains,
    rule: 'GeoSite',
    rulePayload: 'tiktok',
    ruleIndex: 81,
    dnsQueries: [927],
    failure: failure,
    timing: ConnectionTiming(accepted: start, dialStart: 20, connected: 200),
  );

  Map<String, dynamic> report(DiagnosticCapture capture) =>
      jsonDecode(utf8.decode(capture.encode())) as Map<String, dynamic>;

  test(
    'exports actionable records, never credentials, IPs or private names',
    () {
      final capture = DiagnosticCapture(
        startedAt: start,
        configuredMode: Mode.rule,
      );
      capture.recordDns(
        DnsQuery(
          id: 927,
          domain: 'libra32-normal-alisg.tiktokv.com',
          type: 'A',
          rcode: 'SERVFAIL',
          error: 'private-error contains token=abcd',
          answers: ['203.0.113.9'],
          upstream: 'https://private.resolver/dns-query?token=abcd',
          delay: 102,
          time: start,
        ),
      );
      capture.recordConnection(
        connection(
          failure: const ConnectionFailure(
            kind: ConnectionFailureKind.timeout,
            message: 'connection error SOCKS5 user:pass at 192.0.2.2',
          ),
        ),
      );
      capture.stop(after);
      final raw = utf8.decode(capture.encode());
      final data = report(capture);
      final tcp = (data['connections'] as List).single as Map;
      final dns = (data['dns'] as List).single as Map;
      expect(data['configured_mode_at_start'], 'rule');
      expect(tcp['known_host'], 'libra32-normal-alisg.tiktokv.com');
      expect(tcp['transport'], 'tcp');
      expect(tcp['outbound'], 'outbound-1');
      expect(tcp['route_outer_to_inner'], ['GLOBAL', 'outbound-1']);
      expect(tcp['rule_category'], 'tiktok');
      expect(tcp['rule_index'], 81);
      expect(tcp['failure_kind'], 'timeout');
      expect(tcp['status'], 'failed');
      expect(tcp['download_bytes_observed'], 0);
      expect(tcp['timing_us_after_accept'], {
        'dial_start': 20,
        'connected': 200,
      });
      expect(dns['response_code'], 'SERVFAIL');
      expect(dns['status'], 'failed');
      expect(dns['duration_ms'], 102);
      expect(dns['answer_aliases'], ['address-1']);
      expect(tcp['related_dns'], [dns['ref']]);
      expect(tcp['host_alias'], dns['host_alias']);
      for (final secret in [
        'PRIVATE',
        '198.51.100.4',
        '203.0.113.9',
        '192.0.2.',
        'secret-node',
        'password',
        'user:pass',
        'token=',
        'private.resolver',
        'private-error',
        'original-id',
      ]) {
        expect(raw, isNot(contains(secret)));
      }
    },
  );

  test(
    'aliases dynamic hosts and custom destinations and preserves DIRECT',
    () {
      final capture = DiagnosticCapture(
        startedAt: start,
        scope: DiagnosticScope.all,
      );
      capture.recordConnection(connection(host: 'secret-client.dl.google.com'));
      capture.recordConnection(
        connection(
          id: '2',
          host: 'internal.company.example',
          chains: ['DIRECT'],
        ),
      );
      capture.recordConnection(
        connection(id: '3', host: 'http://u:p@internal.example/?token=x'),
      );
      capture.recordConnection(connection(id: '4', host: '192.0.2.22'));
      capture.recordTraffic({
        '2': (download: 89, upload: 26),
      }, start.add(const Duration(seconds: 8)));
      capture.recordTraffic({'2': (download: 289, upload: 86)}, after);
      capture.closeConnections({'2'}, after);
      capture.stop(after);
      final data = report(capture);
      final items = (data['connections'] as List).cast<Map>();
      final raw = utf8.decode(capture.encode());
      expect(items.first['domain_family'], 'google.com');
      expect(items.first['known_host'], isNull);
      expect(items[1]['outbound'], 'DIRECT');
      expect(items[1]['domain_family'], isNull);
      expect(items[1]['status'], 'closed');
      expect(items[1]['download_bytes_observed'], 289);
      expect(items[1]['duration_ms'], 10000);
      expect(items[1]['traffic_sample'], {
        'window_ms': 2000,
        'download_bytes_per_second': 100,
        'upload_bytes_per_second': 30,
      });
      expect(items[2]['host_alias'], isNull);
      expect(items[3]['host_alias'], isNull);
      expect(raw, isNot(contains('secret-client')));
      expect(raw, isNot(contains('internal.')));
      expect(raw, isNot(contains('192.0.2.22')));
    },
  );

  test('bounds new entries and discards earlier and late events', () {
    final capture = DiagnosticCapture(startedAt: start, capacity: 2);
    capture.recordConnection(
      connection(id: 'old', at: start.subtract(const Duration(seconds: 1))),
    );
    capture.recordConnection(connection(id: 'first'));
    capture.recordConnection(connection(id: 'second'));
    capture.recordConnection(connection(id: 'third'));
    capture.recordConnection(
      connection(id: 'late', at: start.add(const Duration(minutes: 3))),
    );
    expect(capture.encode, throwsStateError);
    capture.stop(after, timedOut: true);
    capture.recordConnection(connection(id: 'after'));
    final data = report(capture);
    expect(data['limit_reached'], isTrue);
    expect(data['evictions'], {'connections': 1, 'dns': 0});
    expect((data['connections'] as List).map((item) => item['ref']), [
      'connection-2',
      'connection-3',
    ]);
  });

  test('focused mode skips background DNS noise', () {
    final capture = DiagnosticCapture(startedAt: start);
    for (final domain in [
      'ime-igw.doubao.com',
      'mtalk.google.com',
      'gemini.google.com',
      'play.googleapis.com',
    ]) {
      capture.recordDns(DnsQuery(domain: domain, type: 'A', time: start));
    }
    capture.stop(after);
    final dns = (report(capture)['dns'] as List).single as Map;
    expect(dns['known_host'], 'play.googleapis.com');
  });
}
