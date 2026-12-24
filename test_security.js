const fs = require('fs');
const http = require('http');
const path = require('path');
const { chromium } = require('playwright');

const MIME = {
  '.html': 'text/html',
  '.js': 'text/javascript',
  '.json': 'application/json',
  '.png': 'image/png',
  '.css': 'text/css',
};

// Serves the repo root on an ephemeral port so the test never depends on
// a manually started server or a fixed port.
function startServer() {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      let pathname;
      try {
        pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
      } catch {
        res.writeHead(400).end();
        return;
      }
      if (pathname === '/') pathname = '/test.html';
      const file = path.join(__dirname, pathname);
      if (!file.startsWith(__dirname) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
        res.writeHead(404).end('not found');
        return;
      }
      res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
      fs.createReadStream(file).pipe(res);
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

(async () => {
  const { server, port } = await startServer();
  const base = `http://127.0.0.1:${port}`;
  const browser = await chromium.launch({ headless: true });
  let failures = 0;
  const check = (name, ok, extra = '') => {
    console.log(`${ok ? 'PASS' : 'FAIL'}: ${name}${extra ? ` — ${extra}` : ''}`);
    if (!ok) failures += 1;
  };

  try {
    const context = await browser.newContext();
    const page = await context.newPage();
    const receivedMessages = [];

    await page.exposeFunction('logChromeMessage', (msg) => {
      receivedMessages.push(msg);
    });

    // content.js uses runtime.getURL, storage.local.get, storage.onChanged,
    // and runtime.sendMessage. All must be mocked or the script throws.
    await page.addInitScript((baseUrl) => {
      window.chrome = {
        runtime: {
          getURL: (p) => `${baseUrl}/unpacked/${p}`,
          sendMessage: (msg) => {
            window.dispatchEvent(new CustomEvent('chromeMsg', { detail: msg }));
          },
        },
        storage: {
          local: {
            get: (_defaults, callback) => {
              callback({ jsKillswitchEnabled: true, shieldEnabled: false, spoofEnabled: false });
            },
            set: () => {},
          },
          onChanged: { addListener: () => {} },
        },
      };
      window.addEventListener('chromeMsg', (e) => {
        window.logChromeMessage(e.detail);
      });
    }, base);

    await page.goto(`${base}/test.html`);
    await page.addScriptTag({ url: `${base}/unpacked/content.js` });
    // Give inject.js time to load and install its hooks.
    await page.waitForTimeout(500);

    // Test 1: getUserMedia must be intercepted and reported.
    console.log('Testing valid case...');
    await page.evaluate(async () => {
      try {
        await navigator.mediaDevices.getUserMedia({ audio: true });
      } catch {
        // Headless has no camera; the report is sent before the call.
      }
    });
    await page.waitForTimeout(500);
    check(
      'getUserMedia reported as media-access',
      receivedMessages.some((m) => m.type === 'LOG_EVENT' && m.details?.kind === 'media-access'),
      `received ${receivedMessages.length} message(s)`,
    );

    // Test 2: a cross-origin iframe must not be able to spoof a media report.
    console.log('Testing invalid (cross-origin) case...');
    receivedMessages.length = 0;
    await page.evaluate(() => new Promise((resolve) => {
      const iframe = document.createElement('iframe');
      iframe.src = 'data:text/html,<html><body><script>parent.postMessage({ type: "GUARDRAIL_MEDIA_INTERNAL" }, "*");</script></body></html>';
      document.body.appendChild(iframe);
      setTimeout(resolve, 300);
    }));
    await page.waitForTimeout(500);
    check('cross-origin message ignored', receivedMessages.length === 0,
      `received ${receivedMessages.length} message(s)`);

    await context.close();
  } finally {
    await browser.close();
    server.close();
  }
  process.exit(failures ? 1 : 0);
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
