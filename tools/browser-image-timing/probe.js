(() => {
  const MAX_ROWS = 200
  const categories = [
    ['Steam', ['steampowered.com', 'steamcommunity.com', 'steamstatic.com', 'steamusercontent.com', 'steamuserimages-a.akamaihd.net']],
    ['Google / YouTube', ['google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'youtube.com', 'ytimg.com']],
    ['OpenAI', ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com']],
    ['Anthropic', ['anthropic.com', 'claude.ai']],
    ['Discord', ['discord.com', 'discordapp.com', 'discordapp.net']],
    ['X', ['x.com', 'twimg.com']],
    ['GitHub', ['github.com', 'githubusercontent.com']],
    ['Microsoft', ['microsoft.com', 'microsoftonline.com', 'live.com']],
    ['Apple', ['apple.com', 'icloud.com', 'mzstatic.com']],
  ]
  const protocols = new Set(['http/1.0', 'http/1.1', 'h2', 'h3'])
  const nonnegative = (value) => Number.isFinite(value) && value >= 0
  const byteCount = (value) => Number.isSafeInteger(value) && value > 0 ? value : null

  function toRow(entry) {
    let url
    try { url = new URL(entry.name) } catch { return null }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
    const hostname = url.hostname.toLowerCase().replace(/\.$/, '')
    const label = categories.find(([, domains]) => domains.some(
      (domain) => hostname === domain || hostname.endsWith('.' + domain),
    ))?.[0] ?? '[redacted]'
    const started = performance.timeOrigin + entry.startTime
    const request = entry.requestStart
    const response = entry.responseStart
    const hasFirstByte = Number.isFinite(request) && request > 0 &&
      Number.isFinite(response) && response >= request
    const status = entry.responseStatus
    const encoded = byteCount(entry.encodedBodySize)
    const transfer = byteCount(entry.transferSize)
    const cacheEvidence = entry.deliveryType === 'cache'
      ? 'browser-reported-cache'
      : entry.transferSize === 0 && encoded !== null ? 'local-or-cache' : null

    return {
      schema: 1,
      kind: 'browser-image-timing',
      started_at: nonnegative(entry.startTime) && nonnegative(started) && started < 8.64e15
        ? new Date(started).toISOString() : null,
      service: label,
      fetch_duration_ms: nonnegative(entry.duration) ? Math.round(entry.duration) : null,
      request_to_first_byte_ms: hasFirstByte ? Math.round(response - request) : null,
      transfer_bytes: transfer,
      encoded_body_bytes: encoded,
      http_status: Number.isInteger(status) && status >= 100 && status <= 599 ? status : null,
      protocol: protocols.has(entry.nextHopProtocol) ? entry.nextHopProtocol : null,
      cache_evidence: cacheEvidence,
    }
  }

  return performance.getEntriesByType('resource')
    .filter((entry) => entry.initiatorType === 'img')
    .slice(-MAX_ROWS)
    .map(toRow)
    .filter((entry) => entry !== null)
})()
