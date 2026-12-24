// test_domain_validation.js
// Extracts the real isCrossDomain() from unpacked/background.js and tests it,
// so a regression in the production function fails this test.
const fs = require('fs');
const path = require('path');

const backgroundJs = fs.readFileSync(
  path.join(__dirname, 'unpacked', 'background.js'),
  'utf8'
);
const functionMatch = backgroundJs.match(/function isCrossDomain\(currentHost, targetHost\) \{[\s\S]*?\n\}/);
if (!functionMatch) {
  console.error('FAIL: isCrossDomain not found in unpacked/background.js');
  process.exit(1);
}
const isCrossDomain = eval(`(${functionMatch[0]})`);

function runTests() {
  const tests = [
    // Same host / subdomains in both directions
    { current: "example.com", target: "example.com", expectedAlert: false },
    { current: "example.com", target: "api.example.com", expectedAlert: false },
    { current: "api.example.com", target: "example.com", expectedAlert: false },
    { current: "app.com", target: "sub.app.com", expectedAlert: false },
    { current: "sub.app.com", target: "app.com", expectedAlert: false },
    { current: "sub.app.com", target: "deep.sub.app.com", expectedAlert: false },
    // Genuinely different hosts
    { current: "example.com", target: "bad-example.com", expectedAlert: true },
    { current: "example.com", target: "attacker.com", expectedAlert: true },
    { current: "app.com", target: "attackerapp.com", expectedAlert: true },
    { current: "app.com", target: "my-app.com", expectedAlert: true },
    { current: "app.com", target: "app.com.attacker.com", expectedAlert: true },
    { current: "sub.app.com", target: "other.app.com", expectedAlert: true },
    // Case and trailing-dot normalization
    { current: "Example.COM.", target: "API.EXAMPLE.COM", expectedAlert: false },
    { current: "example.com", target: "Example.com.", expectedAlert: false },
    // Empty / missing hosts never alert
    { current: "", target: "example.com", expectedAlert: false },
    { current: "example.com", target: "", expectedAlert: false },
    { current: null, target: "example.com", expectedAlert: false },
  ];

  let passed = 0;
  for (const t of tests) {
    const alert = isCrossDomain(t.current, t.target);
    if (alert === t.expectedAlert) {
      console.log(`✅ PASS: current=${t.current}, target=${t.target} -> Alert: ${alert}`);
      passed++;
    } else {
      console.error(`❌ FAIL: current=${t.current}, target=${t.target} -> Expected Alert: ${t.expectedAlert}, Got: ${alert}`);
    }
  }

  if (passed === tests.length) {
    console.log('All tests passed!');
    process.exit(0);
  } else {
    console.error(`${tests.length - passed} test(s) failed!`);
    process.exit(1);
  }
}

runTests();
