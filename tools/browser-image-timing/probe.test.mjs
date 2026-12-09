import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import vm from 'node:vm'

const code = readFileSync(new URL('./probe.js', import.meta.url), 'utf8')
const manifest = JSON.parse(readFileSync(new URL('./manifest.json', import.meta.url), 'utf8'))
const base = { initiatorType: 'img', startTime: 100, duration: 321.48 }

function probe(...entries) {
  const result = vm.runInNewContext(code, {
    URL,
    performance: {
      timeOrigin: 1_700_000_000_000,
      getEntriesByType: (type) => type === 'resource' ? entries : [],
    },
  })
  return JSON.parse(JSON.stringify(result))
}

test('returns a bounded sanitized image timing schema, not request identifiers', () => {
  const [row, other, spoof] = probe(
    { ...base, name: 'https://private-id.images.steamusercontent.com/ugc/token?a=secret#fragment',
      requestStart: 120, responseStart: 200, responseStatus: 200, transferSize: 1000,
      encodedBodySize: 800, nextHopProtocol: 'h2' },
    { ...base, name: 'https://192.168.1.3/secret?token=private' },
    { ...base, name: 'https://steamusercontent.com.example.org/private' },
    { ...base, name: 'data:image/png;base64,example' },
    { ...base, name: 'https://github.com/ignored', initiatorType: 'script' },
  )
  assert.deepEqual(row, {
    schema: 1, kind: 'browser-image-timing', started_at: '2023-11-14T22:13:20.100Z',
    service: 'Steam', fetch_duration_ms: 321, request_to_first_byte_ms: 80,
    transfer_bytes: 1000, encoded_body_bytes: 800, http_status: 200, protocol: 'h2',
    cache_evidence: null,
  })
  assert.equal(other.service, '[redacted]')
  assert.equal(spoof.service, '[redacted]')
  assert.equal(probe(...Array(250).fill({ ...base, name: 'https://github.com/image' })).length, 200)
})

test('opaque size/timing/status stay unknown; cache evidence must be positive', () => {
  const [limited, cached] = probe(
    { ...base, name: 'https://githubusercontent.com/a', requestStart: 0, responseStart: 0,
      responseStatus: 0, transferSize: 0, encodedBodySize: 0, nextHopProtocol: '' },
    { ...base, name: 'https://githubusercontent.com/b', transferSize: 0, encodedBodySize: 70 },
  )
  assert.equal(limited.fetch_duration_ms, 321)
  for (const field of ['request_to_first_byte_ms', 'http_status', 'transfer_bytes', 'encoded_body_bytes', 'cache_evidence', 'protocol']) {
    assert.equal(limited[field], null)
  }
  assert.equal(cached.cache_evidence, 'local-or-cache')
  assert.equal(cached.encoded_body_bytes, 70)
})

test('extension does not request host, background, or upload access', () => {
  assert.deepEqual(manifest.permissions, ['activeTab', 'scripting'])
  for (const field of ['host_permissions', 'content_scripts', 'background', 'optional_host_permissions']) {
    assert.equal(manifest[field], undefined)
  }
})
