# Browser image fetch diagnostics

A separate, opt-in Chrome/Edge helper for troubleshooting slow or missing images on ordinary browser tabs. It does not modify Clash, its subscriptions, or how traffic is routed.

1. From this repository checkout, use **Load unpacked** on `chrome://extensions` or `edge://extensions` in Developer Mode, selecting this directory. It is source for local use, not a store-published or desktop-integrated extension.
2. Open the affected page in Chrome or Edge and reproduce the issue. Open **图片网络耗时** from the browser toolbar, then click **读取当前页**.
3. Click **保存 JSONL** and move the download into your private diagnostics sync directory if you want to correlate it with Clash logs. The helper does not upload files or keep a history.

On click, it reads the main frame's existing Resource Timing entries. It exports at most 200 HTTP(S) records with an `img` initiator. Each record has a timestamp and an allowlisted service label or `[redacted]`, never a hostname, URL, path, IP, page title, cookie, or image pixels. Only temporary active-tab access and script injection are requested; there is no site-wide/background permission or server.

- **Fetch duration** is the browser-observed resource request interval, including time spent waiting and any cached retrieval. It is not image decoding or paint, and an entry is not proof the image was displayed.
- **Request to first byte** and detailed size/status fields are nullable. For cross-origin resources, the browser may withhold fields unless the server grants [Timing-Allow-Origin](https://www.w3.org/TR/resource-timing/#sec-timing-allow-origin). Missing metrics are not zero and do not by themselves indicate failure. The helper reports cache evidence only when the browser reports it or returns zero transfer bytes alongside a nonzero encoded size.
- Timestamps can be compared with private Clash logs, but this is not an exact mapping: HTTP/2 and HTTP/3 can reuse one connection for many resources. Failed, buffered-out, frame, or some CSS/JavaScript-initiated loads may be absent. Steam's embedded Windows client is not instrumented; open the same community page in Chrome/Edge for a browser-side comparison.

Run the dependency-free tests with `node --test tools/browser-image-timing/probe.test.mjs` from the repository root.
