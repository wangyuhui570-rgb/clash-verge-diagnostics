const collect = document.querySelector('#collect')
const save = document.querySelector('#save')
const status = document.querySelector('#status')
const preview = document.querySelector('#preview')
let downloadUrl = null

collect.addEventListener('click', async () => {
  collect.disabled = true
  save.hidden = true
  save.removeAttribute('href')
  preview.replaceChildren()
  if (downloadUrl !== null) URL.revokeObjectURL(downloadUrl)
  downloadUrl = null
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
    if (!Number.isInteger(tab?.id)) throw new Error('No active tab')
    const [injection] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['probe.js'],
    })
    const rows = injection?.result
    if (!Array.isArray(rows) || !rows.length) {
      status.textContent = '当前主页面没有可读取的图片记录。刷新页面后等图片开始加载，再点一次。'
      return
    }
    downloadUrl = URL.createObjectURL(new Blob(
      [rows.map((row) => JSON.stringify(row)).join('\n') + '\n'],
      { type: 'application/x-ndjson' },
    ))
    save.href = downloadUrl
    save.download = 'clash-browser-image-timing-' + new Date().toISOString().replace(/[:.]/g, '-') + '.jsonl'
    save.hidden = false
    status.textContent = `找到 ${rows.length} 条。下列是最慢的图片请求，不是图片上屏时间。`
    const slowest = rows.filter((row) => row.fetch_duration_ms !== null)
      .sort((a, b) => b.fetch_duration_ms - a.fetch_duration_ms).slice(0, 5)
    for (const row of slowest) {
      const line = document.createElement('li')
      line.textContent = `${row.service}：${row.fetch_duration_ms} ms`
      preview.append(line)
    }
  } catch {
    status.textContent = '这个标签页无法读取。请打开普通网页，再从工具栏打开此扩展重试。'
  } finally {
    collect.disabled = false
  }
})
