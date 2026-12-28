// Visual-check capture for CSS changes (Phase 0 safety net, 2026-12-27).
//
// Usage:
//   npm run build && npx vite preview --host 127.0.0.1 --port 4173 &
//   node scripts/visual-check-css.mjs <output-dir>
//   # make the CSS change, rebuild, restart preview, then:
//   node scripts/visual-check-css.mjs <output-dir-2>
//   node scripts/visual-check-css.mjs --compare <output-dir> <output-dir-2>
//
// Captures the unauthenticated landing/auth screen at desktop and mobile
// widths and reports the computed --fl-space-5 token. Logged-in workspaces
// need a real session and are not covered; see docs/CSS-VISUAL-CHECK.md.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const args = process.argv.slice(2);

if (args[0] === '--compare') {
  const [a, b] = args.slice(1);
  if (!a || !b) { console.error('usage: --compare <dir-a> <dir-b>'); process.exit(2); }
  const hash = p => createHash('sha256').update(readFileSync(p)).digest('hex');
  let differ = 0;
  for (const name of readdirSync(a).filter(n => n.endsWith('.png')).sort()) {
    let same = false;
    try { same = hash(join(a, name)) === hash(join(b, name)); } catch { same = false; }
    console.log(`${same ? 'IDENTICAL' : 'DIFFERS  '} ${name}`);
    if (!same) differ += 1;
  }
  process.exit(differ ? 1 : 0);
}

const outDir = args[0] || 'visual-baselines';
const base = process.env.VISUAL_BASE_URL || 'http://127.0.0.1:4173';
mkdirSync(outDir, { recursive: true });
const { chromium } = await import('playwright');
const browser = await chromium.launch();
for (const [name, viewport] of [['desktop', { width: 1440, height: 900 }], ['mobile', { width: 390, height: 844 }]]) {
  const page = await browser.newPage({ viewport });
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  await page.goto(`${base}/`, { waitUntil: 'networkidle', timeout: 30000 })
    .catch(e => errors.push(`goto: ${e.message}`));
  await page.waitForTimeout(2500);
  const info = await page.evaluate(() => ({
    url: location.href,
    title: document.title,
    heading: document.querySelector('h1')?.textContent?.trim() || '',
    space5: getComputedStyle(document.documentElement).getPropertyValue('--fl-space-5').trim(),
  }));
  console.log(name, JSON.stringify(info), 'pageerrors:', errors.slice(0, 3));
  await page.screenshot({ path: join(outDir, `landing-${name}.png`), fullPage: true });
  await page.close();
}
await browser.close();
console.log(`screenshots written to ${outDir}`);
