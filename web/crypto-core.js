/**
 * CryptoVault Studio — Cryptographic Core (Web Crypto API)
 * Author: Кайролданов Галымжан | Группа ИТЗД 25/23 | Esil University
 *
 * Implements:
 * 1. AES-256-GCM + PBKDF2-HMAC-SHA256 (310,000 iterations) authenticated encryption
 *    with custom CVLT binary container format (supports arbitrary files & text).
 * 2. Hybrid Asymmetric Encryption: RSA-OAEP-2048 (SHA-256) + AES-256-GCM.
 * 3. Digital Signatures (ЭЦП): ECDSA P-256 + SHA-256 with JSON signature certificates.
 * 4. Cryptographic Hashing (SHA-256 / SHA-384 / SHA-512) & HMAC-SHA256.
 * 5. LSB PNG Steganography combined with AES-256-GCM encryption.
 * 6. CSPRNG Key & Password Generator + Shannon/Pool Entropy estimation.
 */

const CryptoCore = (() => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const MAGIC = new Uint8Array([0x43, 0x56, 0x4c, 0x54]); // "CVLT"
  const VERSION = 1;
  const PBKDF2_ITERS = 310000;

  // ---------- Encoding Helpers ----------
  function bytesToBase64(bytes) {
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function base64ToBytes(b64) {
    const clean = b64.replace(/\s+/g, "");
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function toPEM(buffer, label) {
    const b64 = bytesToBase64(new Uint8Array(buffer));
    const lines = b64.match(/.{1,64}/g) || [];
    return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----`;
  }

  function fromPEM(pem) {
    const stripped = pem
      .replace(/-----BEGIN [^-]+-----/g, "")
      .replace(/-----END [^-]+-----/g, "")
      .replace(/\s+/g, "");
    return base64ToBytes(stripped).buffer;
  }

  function randomBytes(len) {
    const arr = new Uint8Array(len);
    crypto.getRandomValues(arr);
    return arr;
  }

  // ---------- 1. AES-256-GCM + PBKDF2 Container ----------
  async function deriveAesKey(password, salt) {
    const baseKey = await crypto.subtle.importKey(
      "raw",
      enc.encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: PBKDF2_ITERS, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptSymmetricBytes(plainBytes, password, meta = {}) {
    if (!password) throw new Error("Введите пароль для шифрования.");
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const key = await deriveAesKey(password, salt);

    const metaBytes = enc.encode(JSON.stringify({
      name: meta.name || "message.txt",
      type: meta.type || "text/plain",
      ts: new Date().toISOString(),
    }));

    // Authenticate container header + metadata via AAD
    const header = new Uint8Array(4 + 1 + 16 + 12 + 2 + metaBytes.length);
    const dv = new DataView(header.buffer);
    header.set(MAGIC, 0);
    header[4] = VERSION;
    header.set(salt, 5);
    header.set(iv, 21);
    dv.setUint16(33, metaBytes.length, false);
    header.set(metaBytes, 35);

    const cipherBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: header, tagLength: 128 },
      key,
      plainBytes
    );
    const cipherBytes = new Uint8Array(cipherBuf);
    const out = new Uint8Array(header.length + cipherBytes.length);
    out.set(header, 0);
    out.set(cipherBytes, header.length);
    return out;
  }

  async function decryptSymmetricBytes(containerBytes, password) {
    if (!password) throw new Error("Введите пароль для расшифровки.");
    if (containerBytes.length < 36) throw new Error("Повреждённый контейнер (.cvault).");
    for (let i = 0; i < 4; i++) {
      if (containerBytes[i] !== MAGIC[i]) {
        throw new Error("Неверная сигнатура файла — это не контейнер CryptoVault (CVLT).");
      }
    }
    const ver = containerBytes[4];
    if (ver !== VERSION) throw new Error(`Неподдерживаемая версия контейнера: ${ver}`);

    const salt = containerBytes.subarray(5, 21);
    const iv = containerBytes.subarray(21, 33);
    const dv = new DataView(containerBytes.buffer, containerBytes.byteOffset, containerBytes.byteLength);
    const metaLen = dv.getUint16(33, false);
    const headerLen = 35 + metaLen;
    if (containerBytes.length <= headerLen + 16) {
      throw new Error("Контейнер обрезан или повреждён.");
    }
    const header = containerBytes.subarray(0, headerLen);
    const cipherBytes = containerBytes.subarray(headerLen);

    const key = await deriveAesKey(password, salt);
    try {
      const plainBuf = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: header, tagLength: 128 },
        key,
        cipherBytes
      );
      const meta = JSON.parse(dec.decode(containerBytes.subarray(35, headerLen)));
      return { plainBytes: new Uint8Array(plainBuf), meta };
    } catch {
      throw new Error("Ошибка расшифровки: неверный пароль или нарушена целостность данных (GCM tag mismatch).");
    }
  }

  // ---------- 2. RSA-OAEP-2048 Hybrid Encryption ----------
  async function generateRsaKeyPair() {
    const pair = await crypto.subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["encrypt", "decrypt"]
    );
    const pubSpki = await crypto.subtle.exportKey("spki", pair.publicKey);
    const privPkcs8 = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
    return {
      publicPem: toPEM(pubSpki, "PUBLIC KEY"),
      privatePem: toPEM(privPkcs8, "PRIVATE KEY"),
    };
  }

  async function hybridRsaEncrypt(plainText, publicPem) {
    const pubKey = await crypto.subtle.importKey(
      "spki",
      fromPEM(publicPem),
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["encrypt"]
    );
    // Generate ephemeral AES-256 session key
    const aesKey = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"]
    );
    const rawSessionKey = await crypto.subtle.exportKey("raw", aesKey);
    const encSessionKey = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pubKey, rawSessionKey);
    const iv = randomBytes(12);
    const cipherBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      aesKey,
      enc.encode(plainText)
    );
    return JSON.stringify(
      {
        scheme: "RSA-OAEP-2048 + AES-256-GCM",
        encryptedKey: bytesToBase64(new Uint8Array(encSessionKey)),
        iv: bytesToBase64(iv),
        ciphertext: bytesToBase64(new Uint8Array(cipherBuf)),
        createdAt: new Date().toISOString(),
      },
      null,
      2
    );
  }

  async function hybridRsaDecrypt(envelopeJson, privatePem) {
    const env = JSON.parse(envelopeJson);
    const privKey = await crypto.subtle.importKey(
      "pkcs8",
      fromPEM(privatePem),
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["decrypt"]
    );
    const rawSessionKey = await crypto.subtle.decrypt(
      { name: "RSA-OAEP" },
      privKey,
      base64ToBytes(env.encryptedKey)
    );
    const aesKey = await crypto.subtle.importKey(
      "raw",
      rawSessionKey,
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(env.iv) },
      aesKey,
      base64ToBytes(env.ciphertext)
    );
    return dec.decode(plainBuf);
  }

  // ---------- 3. ECDSA P-256 Digital Signatures (ЭЦП) ----------
  async function generateEcdsaKeyPair() {
    const pair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const pubSpki = await crypto.subtle.exportKey("spki", pair.publicKey);
    const privPkcs8 = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
    return {
      publicPem: toPEM(pubSpki, "PUBLIC KEY"),
      privatePem: toPEM(privPkcs8, "PRIVATE KEY"),
    };
  }

  async function signBytesEcdsa(dataBytes, privatePem, signerName = "Кайролданов Галымжан") {
    const privKey = await crypto.subtle.importKey(
      "pkcs8",
      fromPEM(privatePem),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"]
    );
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      privKey,
      dataBytes
    );
    const digest = await hashBytes(dataBytes, "SHA-256");
    return JSON.stringify(
      {
        algorithm: "ECDSA-P256-SHA256",
        signer: signerName,
        organization: "Esil University (ИТЗД 25/23)",
        sha256: digest,
        signature: bytesToBase64(new Uint8Array(sigBuf)),
        signedAt: new Date().toISOString(),
      },
      null,
      2
    );
  }

  async function verifyBytesEcdsa(dataBytes, signatureJson, publicPem) {
    const pkg = JSON.parse(signatureJson);
    const pubKey = await crypto.subtle.importKey(
      "spki",
      fromPEM(publicPem),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      pubKey,
      base64ToBytes(pkg.signature),
      dataBytes
    );
    const currentHash = await hashBytes(dataBytes, "SHA-256");
    return { valid, hashMatch: currentHash === pkg.sha256, currentHash, expectedHash: pkg.sha256, pkg };
  }

  // ---------- 4. Hash & HMAC ----------
  async function hashBytes(bytes, algo = "SHA-256") {
    const buf = await crypto.subtle.digest(algo, bytes);
    return bytesToHex(new Uint8Array(buf));
  }

  async function computeHmacSha256(bytes, secretKey) {
    const key = await crypto.subtle.importKey(
      "raw",
      enc.encode(secretKey),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const sig = await crypto.subtle.sign("HMAC", key, bytes);
    return bytesToHex(new Uint8Array(sig));
  }

  // ---------- 5. LSB PNG Steganography (Encrypted) ----------
  function embedPayloadInImageData(imageData, payloadBytes) {
    const data = imageData.data; // RGBA
    const totalLen = payloadBytes.length;
    const lenPrefix = new Uint8Array(4);
    new DataView(lenPrefix.buffer).setUint32(0, totalLen, false);
    const full = new Uint8Array(4 + totalLen);
    full.set(lenPrefix, 0);
    full.set(payloadBytes, 4);

    const neededBits = full.length * 8;
    const availableBits = Math.floor(data.length / 4) * 3; // R, G, B channels only (preserve Alpha=255)
    if (neededBits > availableBits) {
      throw new Error(
        `Изображение слишком мало: нужно ${neededBits} бит, доступно ${availableBits} бит.`
      );
    }
    let bitIdx = 0;
    for (let i = 0; i < data.length && bitIdx < neededBits; i++) {
      if ((i + 1) % 4 === 0) {
        data[i] = 255; // keep opaque so canvas doesn't premultiply RGB
        continue;
      }
      const bytePos = Math.floor(bitIdx / 8);
      const bitPos = 7 - (bitIdx % 8);
      const bit = (full[bytePos] >> bitPos) & 1;
      data[i] = (data[i] & 0xfe) | bit;
      bitIdx++;
    }
    return imageData;
  }

  function extractPayloadFromImageData(imageData) {
    const data = imageData.data;
    function readBytes(startBit, numBytes) {
      const out = new Uint8Array(numBytes);
      let bitIdx = 0;
      let channelIdx = 0;
      const endBit = startBit + numBytes * 8;
      for (let i = 0; i < data.length && channelIdx < endBit; i++) {
        if ((i + 1) % 4 === 0) continue;
        if (channelIdx >= startBit) {
          const b = data[i] & 1;
          const bytePos = Math.floor(bitIdx / 8);
          out[bytePos] = (out[bytePos] << 1) | b;
          bitIdx++;
        }
        channelIdx++;
      }
      return out;
    }

    const lenBytes = readBytes(0, 4);
    const payloadLen = new DataView(lenBytes.buffer).getUint32(0, false);
    const maxBytes = Math.floor((Math.floor(data.length / 4) * 3) / 8) - 4;
    if (payloadLen <= 0 || payloadLen > maxBytes) {
      throw new Error("В этом изображении не обнаружены скрытые данные CryptoVault.");
    }
    return readBytes(32, payloadLen);
  }

  // ---------- 6. Password / Key Generator & Entropy ----------
  function generatePassword(length = 20, opts = { upper: true, lower: true, digits: true, symbols: true }) {
    let charset = "";
    if (opts.upper) charset += "ABCDEFGHJKLMNPQRSTUVWXYZ";
    if (opts.lower) charset += "abcdefghijkmnopqrstuvwxyz";
    if (opts.digits) charset += "23456789";
    if (opts.symbols) charset += "!@#$%^&*()-_=+[]{}?";
    if (!charset) charset = "abcdefghijklmnopqrstuvwxyz0123456789";

    const out = [];
    const maxValid = Math.floor(256 / charset.length) * charset.length;
    while (out.length < length) {
      const buf = randomBytes(length * 2);
      for (let i = 0; i < buf.length && out.length < length; i++) {
        if (buf[i] < maxValid) out.push(charset[buf[i] % charset.length]);
      }
    }
    return out.join("");
  }

  function analyzePasswordStrength(pwd) {
    if (!pwd) return { entropy: 0, label: "Нет пароля", level: 0, crackTime: "—" };
    let pool = 0;
    if (/[a-z]/.test(pwd)) pool += 26;
    if (/[A-Z]/.test(pwd)) pool += 26;
    if (/[0-9]/.test(pwd)) pool += 10;
    if (/[^a-zA-Z0-9\s]/.test(pwd)) pool += 32;
    if (/[а-яА-ЯёЁ]/.test(pwd)) pool += 66;
    const entropy = Math.round(pwd.length * Math.log2(Math.max(pool, 1)));

    // Assume 1e7 PBKDF2/offline guesses/sec
    const seconds = Math.pow(2, entropy - 1) / 1e7;
    let crackTime = "мгновенно";
    if (seconds > 3.15e16) crackTime = "> миллиарда лет";
    else if (seconds > 3.15e13) crackTime = "> миллиона лет";
    else if (seconds > 3.15e10) crackTime = "> тысячи лет";
    else if (seconds > 3.15e7) crackTime = `${Math.round(seconds / 3.15e7)} лет`;
    else if (seconds > 86400) crackTime = `${Math.round(seconds / 86400)} дн.`;
    else if (seconds > 3600) crackTime = `${Math.round(seconds / 3600)} ч.`;
    else if (seconds > 60) crackTime = `${Math.round(seconds / 60)} мин.`;

    let label = "Очень слабый", level = 1;
    if (entropy >= 90) { label = "Криптостойкий"; level = 4; }
    else if (entropy >= 65) { label = "Надёжный"; level = 3; }
    else if (entropy >= 45) { label = "Средний"; level = 2; }

    return { entropy, label, level, crackTime };
  }

  return {
    enc, dec,
    bytesToBase64, base64ToBytes, bytesToHex, randomBytes,
    encryptSymmetricBytes, decryptSymmetricBytes,
    generateRsaKeyPair, hybridRsaEncrypt, hybridRsaDecrypt,
    generateEcdsaKeyPair, signBytesEcdsa, verifyBytesEcdsa,
    hashBytes, computeHmacSha256,
    embedPayloadInImageData, extractPayloadFromImageData,
    generatePassword, analyzePasswordStrength,
  };
})();
