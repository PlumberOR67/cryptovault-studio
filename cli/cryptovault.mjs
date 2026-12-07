#!/usr/bin/env node
/**
 * CryptoVault CLI — Консольная утилита криптографической защиты данных
 * Автор: Кайролданов Галымжан | Группа ИТЗД 25/23 | Esil University
 *
 * Совместима по формату контейнеров (.cvault / CVLT v1), PEM-ключам и .sig.json
 * с веб-интерфейсом CryptoVault Studio!
 *
 * Зависимости: только встроенные модули Node.js (node:crypto, node:fs, node:path).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const MAGIC = Buffer.from("CVLT", "ascii");
const VERSION = 1;
const PBKDF2_ITERS = 310000;

// -------------------- 1. AES-256-GCM Container (CVLT v1) --------------------
export function encryptBuffer(plainBuf, password, meta = {}) {
  if (!password) throw new Error("Требуется пароль (--password).");
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.pbkdf2Sync(password, salt, PBKDF2_ITERS, 32, "sha256");

  const metaBuf = Buffer.from(
    JSON.stringify({
      name: meta.name || "file.bin",
      type: meta.type || "application/octet-stream",
      ts: new Date().toISOString(),
    }),
    "utf8"
  );

  const header = Buffer.alloc(4 + 1 + 16 + 12 + 2 + metaBuf.length);
  MAGIC.copy(header, 0);
  header.writeUInt8(VERSION, 4);
  salt.copy(header, 5);
  iv.copy(header, 21);
  header.writeUInt16BE(metaBuf.length, 33);
  metaBuf.copy(header, 35);

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(header);
  const enc = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tag = cipher.getAuthTag(); // 16 bytes — Web Crypto appends tag right after ciphertext
  return Buffer.concat([header, enc, tag]);
}

export function decryptBuffer(containerBuf, password) {
  if (!password) throw new Error("Требуется пароль (--password).");
  if (containerBuf.length < 52 || !containerBuf.subarray(0, 4).equals(MAGIC)) {
    throw new Error("Неверная сигнатура файла — ожидался контейнер CVLT (.cvault).");
  }
  const ver = containerBuf.readUInt8(4);
  if (ver !== VERSION) throw new Error(`Неподдерживаемая версия контейнера: ${ver}`);

  const salt = containerBuf.subarray(5, 21);
  const iv = containerBuf.subarray(21, 33);
  const metaLen = containerBuf.readUInt16BE(33);
  const headerLen = 35 + metaLen;
  if (containerBuf.length <= headerLen + 16) throw new Error("Контейнер повреждён.");

  const header = containerBuf.subarray(0, headerLen);
  const cipherAndTag = containerBuf.subarray(headerLen);
  const ciphertext = cipherAndTag.subarray(0, cipherAndTag.length - 16);
  const tag = cipherAndTag.subarray(cipherAndTag.length - 16);

  const key = crypto.pbkdf2Sync(password, salt, PBKDF2_ITERS, 32, "sha256");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(header);
  decipher.setAuthTag(tag);

  try {
    const plainBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const meta = JSON.parse(containerBuf.subarray(35, headerLen).toString("utf8"));
    return { plainBuf, meta };
  } catch {
    throw new Error("Ошибка расшифровки: неверный пароль или нарушена целостность данных (GCM tag mismatch).");
  }
}

// -------------------- 2. RSA-OAEP-2048 Hybrid Encryption --------------------
export function generateRsaKeys() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

export function hybridRsaEncrypt(plainBuf, publicPem) {
  const sessionKey = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const encKey = crypto.publicEncrypt(
    { key: publicPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    sessionKey
  );
  const cipher = crypto.createCipheriv("aes-256-gcm", sessionKey, iv);
  const encData = Buffer.concat([cipher.update(plainBuf), cipher.final(), cipher.getAuthTag()]);
  return JSON.stringify(
    {
      scheme: "RSA-OAEP-2048 + AES-256-GCM",
      encryptedKey: encKey.toString("base64"),
      iv: iv.toString("base64"),
      ciphertext: encData.toString("base64"),
      createdAt: new Date().toISOString(),
    },
    null,
    2
  );
}

export function hybridRsaDecrypt(envelopeJson, privatePem) {
  const env = JSON.parse(envelopeJson);
  const sessionKey = crypto.privateDecrypt(
    { key: privatePem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    Buffer.from(env.encryptedKey, "base64")
  );
  const iv = Buffer.from(env.iv, "base64");
  const raw = Buffer.from(env.ciphertext, "base64");
  const ct = raw.subarray(0, raw.length - 16);
  const tag = raw.subarray(raw.length - 16);
  const decipher = crypto.createDecipheriv("aes-256-gcm", sessionKey, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

// -------------------- 3. ECDSA P-256 Digital Signatures --------------------
export function generateEcdsaKeys() {
  return crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

export function signBufferEcdsa(dataBuf, privatePem, signer = "Кайролданов Галымжан") {
  const sig = crypto.sign("sha256", dataBuf, { key: privatePem, dsaEncoding: "ieee-p1363" });
  const digest = crypto.createHash("sha256").update(dataBuf).digest("hex");
  return JSON.stringify(
    {
      algorithm: "ECDSA-P256-SHA256",
      signer,
      organization: "Esil University (ИТЗД 25/23)",
      sha256: digest,
      signature: sig.toString("base64"),
      signedAt: new Date().toISOString(),
    },
    null,
    2
  );
}

export function verifyBufferEcdsa(dataBuf, sigJson, publicPem) {
  const pkg = JSON.parse(sigJson);
  const valid = crypto.verify(
    "sha256",
    dataBuf,
    { key: publicPem, dsaEncoding: "ieee-p1363" },
    Buffer.from(pkg.signature, "base64")
  );
  const currentHash = crypto.createHash("sha256").update(dataBuf).digest("hex");
  return { valid, hashMatch: currentHash === pkg.sha256, currentHash, pkg };
}

// -------------------- 4. Hash & HMAC --------------------
export function hashBuffer(dataBuf, algo = "sha256") {
  return crypto.createHash(algo).update(dataBuf).digest("hex");
}

export function hmacBuffer(dataBuf, secret) {
  return crypto.createHmac("sha256", secret).update(dataBuf).digest("hex");
}

// -------------------- CLI Entrypoint --------------------
function parseArgs(argv) {
  const cmd = argv[2];
  const flags = {};
  for (let i = 3; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      const k = argv[i].slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        flags[k] = next;
        i++;
      } else {
        flags[k] = true;
      }
    }
  }
  return { cmd, flags };
}

function printHelp() {
  console.log(`
CryptoVault CLI v1.0 — Esil University (Кайролданов Галымжан, ИТЗД 25/23)

Команды:
  encrypt      --in <файл> --out <файл.cvault> --password <пароль>
  decrypt      --in <файл.cvault> --out <файл> --password <пароль>
  keygen-rsa   --out <префикс>                     (создаёт _public.pem и _private.pem)
  rsa-encrypt  --in <файл> --pub <pub.pem> --out <env.json>
  rsa-decrypt  --in <env.json> --priv <priv.pem> --out <файл>
  keygen-ecdsa --out <префикс>                     (создаёт ключи ЭЦП P-256)
  sign         --in <файл> --priv <priv.pem> --out <doc.sig.json> [--signer "Имя"]
  verify       --in <файл> --pub <pub.pem> --sig <doc.sig.json>
  hash         --in <файл> [--hmac <секрет>]
  genkey       [--bytes 32]
`);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));

if (isMain) {
  const { cmd, flags } = parseArgs(process.argv);
  try {
    switch (cmd) {
      case "encrypt": {
        const data = fs.readFileSync(flags.in);
        const out = encryptBuffer(data, flags.password, { name: path.basename(flags.in) });
        const outPath = flags.out || `${flags.in}.cvault`;
        fs.writeFileSync(outPath, out);
        console.log(`[OK] Зашифровано (AES-256-GCM): ${outPath} (${out.length} байт)`);
        break;
      }
      case "decrypt": {
        const data = fs.readFileSync(flags.in);
        const { plainBuf, meta } = decryptBuffer(data, flags.password);
        const outPath = flags.out || meta.name || "decrypted.bin";
        fs.writeFileSync(outPath, plainBuf);
        console.log(`[OK] Расшифровано и целостность подтверждена: ${outPath} (${plainBuf.length} байт)`);
        break;
      }
      case "keygen-rsa": {
        const prefix = flags.out || "rsa";
        const { publicKey, privateKey } = generateRsaKeys();
        fs.writeFileSync(`${prefix}_public.pem`, publicKey);
        fs.writeFileSync(`${prefix}_private.pem`, privateKey);
        console.log(`[OK] Ключи RSA-2048 сохранены: ${prefix}_public.pem и ${prefix}_private.pem`);
        break;
      }
      case "rsa-encrypt": {
        const data = fs.readFileSync(flags.in);
        const pub = fs.readFileSync(flags.pub, "utf8");
        const env = hybridRsaEncrypt(data, pub);
        fs.writeFileSync(flags.out || `${flags.in}.rsa.json`, env);
        console.log(`[OK] Создан гибридный конверт: ${flags.out || `${flags.in}.rsa.json`}`);
        break;
      }
      case "rsa-decrypt": {
        const env = fs.readFileSync(flags.in, "utf8");
        const priv = fs.readFileSync(flags.priv, "utf8");
        const plain = hybridRsaDecrypt(env, priv);
        fs.writeFileSync(flags.out || "rsa_decrypted.bin", plain);
        console.log(`[OK] Расшифровано ключом RSA: ${flags.out || "rsa_decrypted.bin"} (${plain.length} байт)`);
        break;
      }
      case "keygen-ecdsa": {
        const prefix = flags.out || "ecdsa";
        const { publicKey, privateKey } = generateEcdsaKeys();
        fs.writeFileSync(`${prefix}_public.pem`, publicKey);
        fs.writeFileSync(`${prefix}_private.pem`, privateKey);
        console.log(`[OK] Ключи ЭЦП (ECDSA P-256) сохранены: ${prefix}_public.pem и ${prefix}_private.pem`);
        break;
      }
      case "sign": {
        const data = fs.readFileSync(flags.in);
        const priv = fs.readFileSync(flags.priv, "utf8");
        const sig = signBufferEcdsa(data, priv, flags.signer);
        const outPath = flags.out || `${flags.in}.sig.json`;
        fs.writeFileSync(outPath, sig);
        console.log(`[OK] Файл подписан ЭЦП: ${outPath}`);
        break;
      }
      case "verify": {
        const data = fs.readFileSync(flags.in);
        const pub = fs.readFileSync(flags.pub, "utf8");
        const sig = fs.readFileSync(flags.sig, "utf8");
        const res = verifyBufferEcdsa(data, sig, pub);
        if (res.valid && res.hashMatch) {
          console.log(`[OK] ЭЦП ДЕЙСТВИТЕЛЬНА! Подписант: ${res.pkg.signer} | SHA-256: ${res.currentHash}`);
        } else {
          console.error(`[FAIL] ЭЦП НЕДЕЙСТВИТЕЛЬНА! Файл изменён или неверный открытый ключ.`);
          process.exit(1);
        }
        break;
      }
      case "hash": {
        const data = fs.readFileSync(flags.in);
        console.log(`SHA-256: ${hashBuffer(data, "sha256")}`);
        console.log(`SHA-512: ${hashBuffer(data, "sha512")}`);
        if (flags.hmac) console.log(`HMAC-SHA256: ${hmacBuffer(data, flags.hmac)}`);
        break;
      }
      case "genkey": {
        const n = parseInt(flags.bytes || "32", 10);
        const key = crypto.randomBytes(n);
        console.log(`HEX (${n * 8} бит):    ${key.toString("hex")}`);
        console.log(`Base64 (${n * 8} бит): ${key.toString("base64")}`);
        break;
      }
      default:
        printHelp();
    }
  } catch (err) {
    console.error(`[ОШИБКА] ${err.message}`);
    process.exit(1);
  }
}
