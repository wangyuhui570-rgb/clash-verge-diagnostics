import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';

enum DiagnosticScope { playAndTikTok, all }

class DiagnosticCapture {
  DiagnosticCapture({
    required this.startedAt,
    this.capacity = 160,
    this.scope = DiagnosticScope.playAndTikTok,
    this.configuredMode,
  }) : assert(capacity > 0);

  static const duration = Duration(minutes: 2);
  static const _knownSites = [
    'google.com',
    'googleapis.com',
    'googleapis.cn',
    'googleusercontent.com',
    'gstatic.com',
    'ggpht.com',
    'gvt1.com',
    'gvt2.com',
    'gvt3.com',
    'xn--ngstr-lra8j.com',
    'tiktok.com',
    'tiktokv.com',
    'tiktokcdn.com',
    'tiktokcdn-us.com',
    'tiktokcdn-eu.com',
    'ibyteimg.com',
    'ibytedtos.com',
    'byteoversea.com',
    'youtube.com',
    'googlevideo.com',
    'doubao.com',
    'android.com',
    'openai.com',
    'chatgpt.com',
    'claude.ai',
    'anthropic.com',
    'steamcontent.com',
    'steamusercontent.com',
  ];
  static const _focusedFamilies = {
    'ggpht.com',
    'gvt1.com',
    'gvt2.com',
    'gvt3.com',
    'xn--ngstr-lra8j.com',
    'tiktok.com',
    'tiktokv.com',
    'tiktokcdn.com',
    'tiktokcdn-us.com',
    'tiktokcdn-eu.com',
    'ibyteimg.com',
    'ibytedtos.com',
    'byteoversea.com',
  };
  static const _knownHosts = {
    'play.google.com',
    'play.googleapis.com',
    'play-fe.googleapis.com',
    'services.googleapis.cn',
    'dl.google.com',
    'dl-ssl.google.com',
    'android.apis.google.com',
    'android.googleapis.com',
    'android.clients.google.com',
    'clients2.google.com',
    'clients3.google.com',
    'clients4.google.com',
    'clients5.google.com',
    'clients6.google.com',
    'connectivitycheck.gstatic.com',
    'redirector.gvt1.com',
    'libra32-normal-alisg.tiktokv.com',
    'mtalk.google.com',
  };
  static const _namedApps = {
    'com.android.vending': 'Google Play',
    'com.google.android.gms': 'Google Play services',
    'com.google.android.gm': 'Gmail',
    'com.zhiliaoapp.musically': 'TikTok',
    'com.ss.android.ugc.trill': 'TikTok',
  };
  static const _dnsTypes = {
    'A',
    'AAAA',
    'CNAME',
    'HTTPS',
    'MX',
    'NS',
    'PTR',
    'SVCB',
    'TXT',
  };
  static const _dnsCodes = {
    'NOERROR',
    'NXDOMAIN',
    'SERVFAIL',
    'FORMERR',
    'REFUSED',
    'NOTIMP',
  };
  static const _ruleKinds = {
    'DOMAIN',
    'DOMAINSUFFIX',
    'DOMAINKEYWORD',
    'DOMAINREGEX',
    'DOMAINWILDCARD',
    'GEOSITE',
    'GEOIP',
    'RULESET',
    'IPASN',
    'IPSUFFIX',
    'IPCIDR',
    'IPCIDR6',
    'SRCIPCIDR',
    'SRCPORT',
    'DSTPORT',
    'PROCESSNAME',
    'PROCESSPATH',
    'PROCESSNAMEREGEX',
    'PROCESSPATHREGEX',
    'INNAME',
    'INTYPE',
    'UID',
    'NETWORK',
    'MATCH',
    'AND',
    'OR',
    'NOT',
    'SUBRULE',
  };
  static const _geoLists = {
    'cn',
    'private',
    'google',
    'googlefcm',
    'youtube',
    'tiktok',
    'category-social-media-!cn',
    'geolocation-!cn',
    'openai',
    'anthropic',
    'steam',
    'steam@cn',
  };
  static final _hostname = RegExp(
    r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$',
  );
  static final _ipv4Like = RegExp(r'^[0-9.]+$');

  final DateTime startedAt;
  final int capacity;
  final DiagnosticScope scope;
  final Mode? configuredMode;
  final _connections = <String, Map<String, Object?>>{};
  final _dns = <int, Map<String, Object?>>{};
  final _nodeAliases = <String, int>{};
  final _hostAliases = <String, int>{};
  final _addressAliases = <String, int>{};
  final _connectionDns = <String, List<int>>{};
  final _trafficAt = <String, int>{};
  var _connectionsEvicted = 0;
  var _dnsEvicted = 0;
  var _sequence = 0;
  DateTime? _endedAt;
  bool _timedOut = false;

  bool _containsTime(DateTime time) =>
      _endedAt == null &&
      !time.isBefore(startedAt) &&
      time.difference(startedAt) <= duration;

  int _offset(DateTime time) => time
      .difference(startedAt)
      .inMilliseconds
      .clamp(0, duration.inMilliseconds)
      .toInt();

  String? _knownSite(String normalized) {
    for (final site in _knownSites) {
      if (normalized == site || normalized.endsWith('.$site')) {
        return site;
      }
    }
    return null;
  }

  bool _inScope(String raw) {
    if (scope == DiagnosticScope.all) return true;
    final normalized = _normalizeHost(raw);
    if (normalized == null || normalized == 'mtalk.google.com') return false;
    return _knownHosts.contains(normalized) ||
        _focusedFamilies.contains(_knownSite(normalized));
  }

  String? _normalizeHost(String raw) {
    if (raw.length > 254) return null;
    final value = raw.toLowerCase();
    final stripped = value.endsWith('.')
        ? value.substring(0, value.length - 1)
        : value;
    if (stripped.length > 253 ||
        _ipv4Like.hasMatch(stripped) ||
        !_hostname.hasMatch(stripped)) {
      return null;
    }
    return stripped;
  }

  String _alias(Map<String, int> store, String value, String kind) {
    final existing = store[value];
    if (existing != null) return '$kind-$existing';
    if (value.length > 253 || store.length >= capacity * 2)
      return '$kind-other';
    final id = store.length + 1;
    store[value] = id;
    return '$kind-$id';
  }

  Map<String, Object?> _target(String raw) {
    if (_normalizeHost(raw) case final host?) {
      return {
        'host_alias': _alias(_hostAliases, host, 'host'),
        if (_knownSite(host) case final site?) 'domain_family': site,
        if (_knownHosts.contains(host)) 'known_host': host,
      };
    }
    return const {};
  }

  String _node(String name) => switch (name) {
    'GLOBAL' || 'DIRECT' || 'REJECT' || 'REJECT-DROP' || 'PASS' => name,
    _ => _alias(_nodeAliases, name, 'outbound'),
  };

  void recordConnection(TrackerInfo event) {
    if (!_containsTime(event.start)) return;

    final app = _namedApps[event.metadata.process];
    if (!_inScope(event.metadata.host) &&
        app != 'TikTok' &&
        app != 'Google Play')
      return;

    final id = event.id;
    if (id.isEmpty || id.length > 96) return;
    final entry = _connections.remove(id);
    final ref = entry?['ref'] ?? 'connection-${++_sequence}';
    final kind = event.rule
        .toUpperCase()
        .replaceAll('-', '')
        .replaceAll('_', '');
    final payload = event.rulePayload.toLowerCase();
    final transport = event.metadata.network.toLowerCase();
    final links = event.chains
        .where((part) => part.isNotEmpty)
        .take(8)
        .toList();
    final port = int.tryParse(event.metadata.destinationPort);
    final ended = event.endedAt;
    final timing = event.timing;
    final elapsed = ended?.difference(event.start).inMilliseconds;
    final failure = event.failure;
    _connections[id] = {
      'ref': ref,
      'start_ms': _offset(event.start),
      ..._target(event.metadata.host),
      if (app != null) 'app': app,
      if (transport == 'tcp' || transport == 'udp') 'transport': transport,
      if (port != null && port > 0 && port <= 65535) 'port': port,
      if (kind.isNotEmpty)
        'rule_kind': _ruleKinds.contains(kind) ? kind : 'OTHER',
      if (event.isGlobalRouted) 'route_mode': 'global',
      if (event.ruleIndex case final index? when index >= 0)
        'rule_index': index,
      if ((kind == 'GEOSITE' || kind == 'GEOIP') && _geoLists.contains(payload))
        'rule_category': payload,
      if ((kind == 'DOMAIN' || kind == 'DOMAINSUFFIX') &&
          (_knownHosts.contains(payload) || _knownSites.contains(payload)))
        'rule_domain': payload,
      if (links.isNotEmpty) ...{
        'outbound': _node(links.first),
        'route_outer_to_inner': [
          for (final part in links.reversed) _node(part),
        ],
        if (event.chains.length > links.length) 'route_truncated': true,
      },
      'status': failure != null
          ? 'failed'
          : ended != null
          ? 'closed'
          : 'active',
      if (failure != null) 'failure_kind': failure.kind.name,
      if (event.end case final end?) 'end_reason': end.reason.name,
      if (elapsed != null && elapsed >= 0) 'duration_ms': elapsed,
      'upload_bytes_observed': event.upload,
      'download_bytes_observed': event.download,
      if (event.uploadSpeed case final rate? when rate >= 0)
        'upload_rate_bytes_per_second_sample': rate,
      if (event.downloadSpeed case final rate? when rate >= 0)
        'download_rate_bytes_per_second_sample': rate,
      if (timing != null)
        'timing_us_after_accept': {
          if (timing.dnsStart case final time? when time >= 0)
            'dns_start': time,
          if (timing.dnsEnd case final time? when time >= 0) 'dns_end': time,
          if (timing.routed case final time? when time >= 0) 'routed': time,
          if (timing.dialStart case final time? when time >= 0)
            'dial_start': time,
          if (timing.connected case final time? when time >= 0)
            'connected': time,
          if (timing.tls case final time? when time >= 0) 'tls': time,
          if (timing.dialEnd case final time? when time >= 0) 'dial_end': time,
        },
    };
    if (event.dnsQueries.isNotEmpty) {
      _connectionDns[id] = event.dnsQueries.take(12).toList(growable: false);
    }
    if (_connections.length > capacity) {
      final first = _connections.keys.first;
      _connections.remove(first);
      _connectionDns.remove(first);
      _trafficAt.remove(first);
      _connectionsEvicted++;
    }
  }

  void recordTraffic(Map<String, RequestTraffic> traffic, DateTime at) {
    if (!_containsTime(at)) return;
    final now = _offset(at);
    for (final entry in _connections.entries) {
      if (traffic[entry.key] case final sample?) {
        final row = entry.value;
        final previousAt = _trafficAt[entry.key];
        _trafficAt[entry.key] = now;
        if (previousAt != null) {
          final interval = now - previousAt;
          final download =
              sample.download - (row['download_bytes_observed']! as int);
          final upload = sample.upload - (row['upload_bytes_observed']! as int);
          if (interval >= 500 &&
              interval <= 5000 &&
              download >= 0 &&
              upload >= 0 &&
              (download > 0 || upload > 0)) {
            row['traffic_sample'] = {
              'window_ms': interval,
              'download_bytes_per_second': download * 1000 ~/ interval,
              'upload_bytes_per_second': upload * 1000 ~/ interval,
            };
          }
        }
        row['upload_bytes_observed'] = sample.upload;
        row['download_bytes_observed'] = sample.download;
      }
    }
  }

  void closeConnections(Set<String> ids, DateTime time) {
    if (!_containsTime(time)) return;
    for (final id in ids) {
      final item = _connections[id];
      if (item == null || item['status'] != 'active') continue;
      item['status'] = 'closed';
      item['duration_ms'] = _offset(time) - (item['start_ms']! as int);
    }
  }

  void recordDns(DnsQuery query) {
    if (!_containsTime(query.time) || !_inScope(query.domain)) return;
    final id = query.id ?? -(++_sequence);
    final code = query.rcode.toUpperCase();
    final type = query.type.toUpperCase();
    final ref = _dns.remove(id)?['ref'] ?? 'dns-${++_sequence}';
    final addressAliases = <String>{
      if (type == 'A' || type == 'AAAA')
        for (final answer in query.answers.take(12))
          if (InternetAddress.tryParse(answer) case final address?)
            _alias(_addressAliases, address.address, 'address'),
    };
    _dns[id] = {
      'ref': ref,
      'start_ms': _offset(query.time),
      ..._target(query.domain),
      'record_type': _dnsTypes.contains(type) ? type : 'OTHER',
      'status': query.isFailed
          ? 'failed'
          : query.answers.isEmpty
          ? 'no_answers_observed'
          : 'answered',
      if (_dnsCodes.contains(code)) 'response_code': code,
      if (query.initiator case final initiator?) 'initiator': initiator.name,
      'cached': query.cached,
      'answer_count': query.answers.length,
      if (addressAliases.isNotEmpty) 'answer_aliases': addressAliases.toList(),
      if (query.delay >= 0) 'duration_ms': query.delay,
    };
    if (_dns.length > capacity) {
      _dns.remove(_dns.keys.first);
      _dnsEvicted++;
    }
  }

  void stop(DateTime endedAt, {bool timedOut = false}) {
    if (_endedAt != null) return;
    _endedAt = endedAt;
    _timedOut = timedOut;
    _nodeAliases.clear();
    _hostAliases.clear();
    _addressAliases.clear();
  }

  Uint8List encode() {
    final end = _endedAt;
    if (end == null) throw StateError('Stop capture before export.');
    final report = {
      'schema': 'flclash-diagnostics-v1',
      'duration_ms': _offset(end),
      'scope': scope.name,
      if (configuredMode case final mode?)
        'configured_mode_at_start': mode.name,
      'limit_reached': _timedOut,
      'limitations': [
        'Routes, timings, and counters describe only events observed by the local core.',
        'Connection time is not HTTP latency; missing fields are unknown, not zero.',
        'An observed closed connection does not prove application success.',
        'Traffic samples approximate bytes between locally received events.',
        'Host, outbound, and DNS address aliases are scoped to this report; raw values are omitted.',
      ],
      'evictions': {'connections': _connectionsEvicted, 'dns': _dnsEvicted},
      'connections': [
        for (final connection in _connections.entries)
          {
            ...connection.value,
            if (_connectionDns[connection.key] case final queries?)
              'related_dns': [
                for (final query in queries)
                  if (_dns[query] case final record?) record['ref'],
              ],
          },
      ],
      'dns': _dns.values.toList(growable: false),
    };
    return Uint8List.fromList(
      utf8.encode(const JsonEncoder.withIndent('  ').convert(report)),
    );
  }
}
