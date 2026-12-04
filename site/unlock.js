const anchor = new URL('.', import.meta.url);
const gate = document.querySelector('#gate');
const form = document.querySelector('#unlock');
const field = document.querySelector('#password');
const status = document.querySelector('#gate-status');
const mount = document.querySelector('#app');
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const from64 = text => Uint8Array.from(atob(text), letter => letter.charCodeAt(0));
const to64 = bytes => btoa(String.fromCharCode(...bytes));

async function response(path) {
  const result = await fetch(new URL(path, anchor), { cache: 'no-cache' });
  if (!result.ok) throw new Error('網站檔案暫時無法載入。');
  return result;
}

function storage(action) {
  try { return action(sessionStorage); } catch { return null; }
}

async function start() {
  const config = await (await response('config.json')).json();
  const local = config.mode === 'local';
  if (!local && (!crypto.subtle || config.mode !== 'locked' || config.iterations !== 600000 ||
      !/^[0-9a-f]{32}$/.test(config.release) || from64(config.salt).length !== 32)) {
    throw new Error('需要 HTTPS 和支援 Web Crypto 的瀏覽器。');
  }
  const session = 'tremulus-key:' + anchor.pathname + ':' + config.release;
  let encryptedManifest;

  async function decrypt(key, blob) {
    if (!/^[0-9a-f]{48}\.bin$/.test(blob)) throw new Error('密文路徑無效。');
    const bytes = blob === config.manifest && encryptedManifest
      ? encryptedManifest
      : new Uint8Array(await (await response('_locked/' + blob)).arrayBuffer());
    if (bytes.length < 32 || decoder.decode(bytes.subarray(0, 4)) !== 'TRM1') {
      throw new Error('密文檔案損毀。');
    }
    if (blob === config.manifest) encryptedManifest = bytes;
    return crypto.subtle.decrypt({
      name: 'AES-GCM',
      iv: bytes.subarray(4, 16),
      additionalData: encoder.encode(config.release + ':' + blob),
    }, key, bytes.subarray(16));
  }

  async function open(rawKey) {
    let manifest;
    let key;
    if (local) {
      manifest = await (await response('local-manifest.json')).json();
    } else {
      key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
      manifest = JSON.parse(decoder.decode(await decrypt(key, config.manifest)));
    }
    async function load(logicalName) {
      const asset = manifest[logicalName];
      if (!asset) throw new Error('找不到此資料。');
      const bytes = local ? await (await response(asset.path)).arrayBuffer() : await decrypt(key, asset.path);
      return new Blob([bytes], { type: asset.type });
    }
    const [style, app] = await Promise.all([load('style'), load('app')]);
    const cssUrl = URL.createObjectURL(style);
    const appUrl = URL.createObjectURL(app);
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = cssUrl;
    try {
      const styled = new Promise((resolve, reject) => {
        link.onload = resolve;
        link.onerror = reject;
      });
      document.head.append(link);
      const [{ launch }] = await Promise.all([import(appUrl), styled]);
      mount.hidden = false;
      gate.hidden = true;
      await launch(mount, load, local ? null : () => {
        storage(store => store.removeItem(session));
        location.reload();
      });
    } catch (error) {
      link.remove();
      mount.hidden = true;
      mount.replaceChildren();
      gate.hidden = false;
      throw error;
    } finally {
      URL.revokeObjectURL(appUrl);
      URL.revokeObjectURL(cssUrl);
    }
  }

  if (local) return open();
  const remembered = storage(store => store.getItem(session));
  if (remembered) {
    try {
      await open(from64(remembered));
      return;
    } catch {
      storage(store => store.removeItem(session));
    }
  }
  status.textContent = '';
  form.hidden = false;
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const button = form.querySelector('button');
    button.disabled = true;
    status.textContent = '正在解鎖…';
    const password = encoder.encode(field.value);
    field.value = '';
    let rawKey;
    try {
      const base = await crypto.subtle.importKey('raw', password, 'PBKDF2', false, ['deriveBits']);
      rawKey = new Uint8Array(await crypto.subtle.deriveBits({
        name: 'PBKDF2', hash: 'SHA-256', iterations: config.iterations, salt: from64(config.salt),
      }, base, 256));
      await open(rawKey);
      storage(store => store.setItem(session, to64(rawKey)));
    } catch (error) {
      status.textContent = error.name === 'OperationError' ? '密碼錯誤，或網站資料已損毀。' : '解鎖後無法載入。請重新整理再試。';
      field.focus();
    } finally {
      password.fill(0);
      rawKey?.fill(0);
      button.disabled = false;
    }
  });
}

start().catch(error => { status.textContent = error.message; });
