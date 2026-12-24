const fs = require('fs');
const http = require('http');
const path = require('path');
const { chromium } = require('playwright');

const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.png': 'image/png' };

function startServer() {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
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
  const browser = await chromium.launch({ headless: true });
  let failures = 0;
  try {
    const context = await browser.newContext();
    const page = await context.newPage();

    await page.addInitScript(() => {
      window.chrome = {
        storage: {
          local: {
            get: (_defaults, callback) => {
              callback({
                shieldEnabled: false,
                spoofEnabled: false,
                jsKillswitchEnabled: true,
                blocklist: [],
                spoofProfile: {
                  userAgent: 'Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0',
                  referer: 'removed',
                },
                logs: [
                  {
                    id: 'xss-test-1',
                    severity: 'high',
                    time: '12:00',
                    title: 'Test <img src="x" onerror="window.xss_successful = true">',
                    desc: 'Description <script>window.xss_successful = true</script>',
                    site: 'example.com',
                  },
                ],
              });
            },
            set: () => {},
          },
        },
        runtime: {
          sendMessage: () => Promise.resolve(),
          onMessage: { addListener: () => {} },
        },
      };
    });

    await page.goto(`http://127.0.0.1:${port}/unpacked/sidepanel.html`);
    await page.waitForSelector('#log .card');

    const isXssSuccessful = await page.evaluate(() => window.xss_successful === true);
    console.log(isXssSuccessful ? 'FAIL: XSS vulnerability is present!' : 'PASS: XSS vulnerability is mitigated.');
    if (isXssSuccessful) failures += 1;

    // Prove the log actually rendered (as inert text, not markup).
    const renderedText = await page.evaluate(() => document.getElementById('log').innerText);
    const renderedAsText = renderedText.includes('<img src="x"') && renderedText.includes('<script>');
    console.log(renderedAsText ? 'PASS: malicious log entry rendered as text.' : 'FAIL: log entry did not render as text.');
    if (!renderedAsText) failures += 1;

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
