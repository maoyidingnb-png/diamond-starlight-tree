// 用法：node tools/encrypt-gift.mjs "你的密码"
// 读取 private/ 里的原始素材，加密后写入 secret/（只有 secret/ 会被提交）
//   private/bgm.mp3        配乐
//   private/photos/*.jpg   回忆照片（按文件名排序挂上树）
//   private/meta.json      开屏文字，例如 {"title": "...", "sub": "..."}
import { webcrypto as crypto } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const password = process.argv[2] || process.env.GIFT_PASSWORD;
if (!password) { console.error('请提供密码：node tools/encrypt-gift.mjs "你的密码"'); process.exit(1); }

const SRC = 'private', OUT = 'secret', ITER = 600000;
const MIME = { '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp', '.gif': 'image/gif' };

const salt = crypto.getRandomValues(new Uint8Array(16));
const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey(
  { name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
  base, { name: 'AES-GCM', length: 256 }, false, ['encrypt'],
);
async function seal(bytes) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return out;
}

fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT, { recursive: true });

const metaPath = path.join(SRC, 'meta.json');
const meta = fs.existsSync(metaPath) ? JSON.parse(fs.readFileSync(metaPath, 'utf8')) : {};
meta.title ??= '一份给你的圣诞礼物';
meta.sub ??= '打开声音，轻触打开 ✦';

const bgm = path.join(SRC, 'bgm.mp3');
if (fs.existsSync(bgm)) {
  fs.writeFileSync(path.join(OUT, 'bgm.enc'), await seal(fs.readFileSync(bgm)));
  meta.music = { file: './secret/bgm.enc', type: 'audio/mpeg' };
}

meta.photos = [];
const photoDir = path.join(SRC, 'photos');
const photos = fs.existsSync(photoDir)
  ? fs.readdirSync(photoDir).filter((f) => MIME[path.extname(f).toLowerCase()]).sort()
  : [];
for (const [i, f] of photos.entries()) {
  const name = `p${String(i + 1).padStart(2, '0')}.enc`;
  fs.writeFileSync(path.join(OUT, name), await seal(fs.readFileSync(path.join(photoDir, f))));
  meta.photos.push({ file: `./secret/${name}`, type: MIME[path.extname(f).toLowerCase()] });
}

fs.writeFileSync(path.join(OUT, 'meta.enc'), await seal(new TextEncoder().encode(JSON.stringify(meta))));
fs.writeFileSync(path.join(OUT, 'vault.json'),
  JSON.stringify({ v: 1, iter: ITER, salt: Buffer.from(salt).toString('base64') }, null, 2) + '\n');
console.log(`已加密：配乐 ${meta.music ? 1 : 0} 首，照片 ${meta.photos.length} 张 → ${OUT}/`);
