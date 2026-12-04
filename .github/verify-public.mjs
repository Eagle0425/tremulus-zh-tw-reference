import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(process.argv[2] || '.');
const site = resolve(root, 'site');
const publicFiles = ['.nojekyll', 'config.json', 'index.html', 'robots.txt', 'unlock.css', 'unlock.js'];
const expectedRoot = ['.github', ...(process.argv.includes('--ci') ? ['.git'] : []), 'integrity.json', 'site'].sort();
const expectedGitHub = ['verify-public.mjs', 'workflows'];
const expectedWorkflows = ['pages.yml'];
const binaryPattern = /^_locked\/[0-9a-f]{48}\.bin$/;
function assert(condition, message) { if (!condition) throw new Error(message); }
async function sameNames(dir, expected) {
  const actual = await readdir(dir);
  assert(JSON.stringify(actual.sort()) === JSON.stringify(expected.sort()), '檔案白名單不符 ' + dir);
}
async function regularFiles(dir, base = '') {
  const files = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const name = base + entry.name;
    if (entry.isFile()) files.push(name);
    else if (entry.isDirectory() && !base && name === '_locked') {
      files.push(...await regularFiles(resolve(dir, entry.name), '_locked/'));
    } else throw new Error('發布樹含非預期目錄或特殊檔 ' + name);
  }
  return files.sort();
}
await sameNames(root, expectedRoot);
await sameNames(resolve(root, '.github'), expectedGitHub);
await sameNames(resolve(root, '.github/workflows'), expectedWorkflows);
const config = JSON.parse(await readFile(resolve(site, 'config.json'), 'utf8'));
assert(config.mode === 'locked' && config.iterations === 600000 && /^[0-9a-f]{32}$/.test(config.release) &&
  Object.keys(config).sort().join(',') === 'iterations,manifest,mode,release,salt' &&
  Buffer.from(config.salt, 'base64').length === 32, '發布設定無效。');
const manifest = JSON.parse(await readFile(resolve(root, 'integrity.json'), 'utf8'));
const names = await regularFiles(site);
assert(names.includes('_locked/' + config.manifest), '缺少密文清單。');
assert(publicFiles.every(file => names.includes(file)), '缺少解鎖入口。');
assert(Object.keys(manifest).sort().join('\n') === names.join('\n'), '檔案與完整性清單不同。');
const nonces = new Set();
for (const name of names) {
  assert(publicFiles.includes(name) || binaryPattern.test(name), '發現未允許的網站檔 ' + name);
  const bytes = await readFile(resolve(site, name));
  assert(createHash('sha256').update(bytes).digest('hex') === manifest[name], '檔案雜湊不符 ' + name);
  if (!binaryPattern.test(name)) continue;
  assert(bytes.length > 32 && bytes.subarray(0, 4).toString() === 'TRM1', '密文格式不符。');
  const iv = bytes.subarray(4, 16).toString('hex');
  assert(!nonces.has(iv), '重複的加密 IV。');
  nonces.add(iv);
}
console.log('發布白名單、密文格式及 ' + names.length + ' 個檔案的雜湊通過。');
