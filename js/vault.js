// 星钻圣诞树 · 密码保险箱：歌曲、照片、开屏文字都用 AES-256-GCM 加密后才放进仓库
// 密钥由密码经 PBKDF2-SHA256 派生；没有密码的人即使下载了 secret/ 里的文件，也只能拿到乱码

const REMEMBER_KEY = 'xinzuan_vault_key_v1';
const te = new TextEncoder(), td = new TextDecoder();
const b64d = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export async function loadVaultConfig() {
  try {
    const res = await fetch('./secret/vault.json', { cache: 'no-cache' });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

async function deriveKey(password, cfg) {
  const base = await crypto.subtle.importKey('raw', te.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: b64d(cfg.salt), iterations: cfg.iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, true, ['decrypt'],
  );
}

// 文件格式：前 12 字节是 IV，后面是密文（含 GCM 校验标签）
export async function fetchDecrypt(key, url) {
  const res = await fetch(url, { cache: 'no-cache' });
  if (!res.ok) throw new Error(`下载失败：${url}`);
  const buf = new Uint8Array(await res.arrayBuffer());
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12));
}

async function openMeta(key) {
  return JSON.parse(td.decode(await fetchDecrypt(key, './secret/meta.enc')));
}

// 用密码解锁；密码错误时 GCM 校验失败会抛错
export async function unlockWithPassword(password, cfg, remember = true) {
  const key = await deriveKey(password, cfg);
  const meta = await openMeta(key);
  if (remember) {
    try { localStorage.setItem(REMEMBER_KEY, JSON.stringify({ salt: cfg.salt, jwk: await crypto.subtle.exportKey('jwk', key) })); } catch {}
  }
  return { key, meta };
}

// 本机之前解锁过就免输密码；换过密码（salt 变了）或解不开则作废
export async function unlockRemembered(cfg) {
  try {
    const saved = JSON.parse(localStorage.getItem(REMEMBER_KEY) || 'null');
    if (!saved || saved.salt !== cfg.salt) return null;
    const key = await crypto.subtle.importKey('jwk', saved.jwk, { name: 'AES-GCM' }, true, ['decrypt']);
    return { key, meta: await openMeta(key) };
  } catch {
    try { localStorage.removeItem(REMEMBER_KEY); } catch {}
    return null;
  }
}

export async function decryptToBlobUrl(key, url, type) {
  const plain = await fetchDecrypt(key, url);
  return URL.createObjectURL(new Blob([plain], { type }));
}
