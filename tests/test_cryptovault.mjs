/**
 * Автоматические тесты криптографического ядра CryptoVault (CLI & совместимость форматов)
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import {
  encryptBuffer,
  decryptBuffer,
  generateRsaKeys,
  hybridRsaEncrypt,
  hybridRsaDecrypt,
  generateEcdsaKeys,
  signBufferEcdsa,
  verifyBufferEcdsa,
  hashBuffer,
  hmacBuffer,
} from "../cli/cryptovault.mjs";

console.log("Запуск тестов CryptoVault Studio...");

// 1. AES-256-GCM roundtrip + tamper detection
{
  const original = Buffer.from("Секретные данные Esil University — Кайролданов Галымжан (ИТЗД 25/23)", "utf8");
  const container = encryptBuffer(original, "SuperSecret#2026!", { name: "secret.txt" });
  const { plainBuf, meta } = decryptBuffer(container, "SuperSecret#2026!");
  assert.deepEqual(plainBuf, original, "AES-256-GCM: расшифрованный текст должен совпадать");
  assert.equal(meta.name, "secret.txt");

  // Wrong password must fail
  assert.throws(() => decryptBuffer(container, "WrongPassword"), /Ошибка расшифровки/);

  // Flipping 1 byte in ciphertext must fail GCM authentication
  const tampered = Buffer.from(container);
  tampered[tampered.length - 20] ^= 0x01;
  assert.throws(() => decryptBuffer(tampered, "SuperSecret#2026!"), /Ошибка расшифровки/);

  // Flipping 1 byte in header metadata (AAD) must also fail
  const tamperedHeader = Buffer.from(container);
  tamperedHeader[36] ^= 0x01;
  assert.throws(() => decryptBuffer(tamperedHeader, "SuperSecret#2026!"), /Ошибка расшифровки/);
  console.log("  [PASS] 1. AES-256-GCM + PBKDF2 + AAD + защита от подмены");
}

// 2. RSA-OAEP-2048 + AES-256-GCM Hybrid encryption
{
  const { publicKey, privateKey } = generateRsaKeys();
  const largePayload = Buffer.from("Гибридное шифрование ".repeat(200), "utf8");
  const envelope = hybridRsaEncrypt(largePayload, publicKey);
  const decrypted = hybridRsaDecrypt(envelope, privateKey);
  assert.deepEqual(decrypted, largePayload, "RSA hybrid: полезная нагрузка должна совпасть");

  // Another RSA keypair must fail to decrypt
  const other = generateRsaKeys();
  assert.throws(() => hybridRsaDecrypt(envelope, other.privateKey));
  console.log("  [PASS] 2. Гибридное шифрование RSA-OAEP-2048 + AES-256-GCM");
}

// 3. ECDSA P-256 Digital Signatures (ЭЦП)
{
  const { publicKey, privateKey } = generateEcdsaKeys();
  const doc = Buffer.from("Официальный документ Esil University №42", "utf8");
  const sigJson = signBufferEcdsa(doc, privateKey, "Кайролданов Галымжан");

  const ok = verifyBufferEcdsa(doc, sigJson, publicKey);
  assert.equal(ok.valid, true, "Подпись должна быть действительна");
  assert.equal(ok.hashMatch, true, "SHA-256 должен совпадать");

  // Modify 1 byte in document -> must fail
  const modifiedDoc = Buffer.from("Официальный документ Esil University №43", "utf8");
  const bad = verifyBufferEcdsa(modifiedDoc, sigJson, publicKey);
  assert.equal(bad.valid, false, "Изменённый документ должен отклоняться");
  assert.equal(bad.hashMatch, false);
  console.log("  [PASS] 3. Электронная цифровая подпись ECDSA P-256 + выявление подделки");
}

// 4. SHA-256 & HMAC-SHA256
{
  const msg = Buffer.from("CryptoVault", "utf8");
  const h1 = hashBuffer(msg, "sha256");
  const h2 = hashBuffer(Buffer.from("CryptoVaulT", "utf8"), "sha256");
  assert.equal(h1.length, 64);
  assert.notEqual(h1, h2, "Лавинный эффект SHA-256");

  const mac1 = hmacBuffer(msg, "key1");
  const mac2 = hmacBuffer(msg, "key2");
  assert.notEqual(mac1, mac2, "Разные ключи HMAC дают разные теги");
  console.log("  [PASS] 4. Контроль целостности SHA-256 и HMAC-SHA256");
}

// 5. Cross-compatibility Web Crypto (web/crypto-core.js) <-> Node CLI + Steganography
{
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const webCode = fs.readFileSync(path.join(__dirname, "..", "web", "crypto-core.js"), "utf8");
  const sandbox = {
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    btoa,
    atob,
    Uint8Array,
    DataView,
    Array,
    Math,
    Date,
    JSON,
    Error,
  };
  vm.runInNewContext(`${webCode}\nthis.CryptoCore = CryptoCore;`, sandbox);
  const WebCore = sandbox.CryptoCore;

  // Web encrypt -> CLI decrypt
  const msg = "Кросс-совместимость Web UI и CLI работает идеально!";
  const webContainer = await WebCore.encryptSymmetricBytes(
    WebCore.enc.encode(msg),
    "CrossTest#2026",
    { name: "cross.txt" }
  );
  const cliDec = decryptBuffer(Buffer.from(webContainer), "CrossTest#2026");
  assert.equal(cliDec.plainBuf.toString("utf8"), msg);

  // CLI sign -> Web verify
  const ec = generateEcdsaKeys();
  const docBytes = new TextEncoder().encode("Документ для кросс-проверки ЭЦП");
  const cliSig = signBufferEcdsa(Buffer.from(docBytes), ec.privateKey, "Кайролданов Галымжан");
  const webVer = await WebCore.verifyBytesEcdsa(docBytes, cliSig, ec.publicKey);
  assert.equal(webVer.valid, true);
  assert.equal(webVer.hashMatch, true);

  // Web RSA hybrid encrypt -> CLI decrypt
  const rsa = await WebCore.generateRsaKeyPair();
  const env = await WebCore.hybridRsaEncrypt("Секрет RSA Web -> CLI", rsa.publicPem);
  const cliPlain = hybridRsaDecrypt(env, rsa.privatePem).toString("utf8");
  assert.equal(cliPlain, "Секрет RSA Web -> CLI");

  // Steganography LSB roundtrip on synthetic 200x200 RGBA buffer
  const fakeImg = { data: new Uint8ClampedArray(200 * 200 * 4).fill(180) };
  WebCore.embedPayloadInImageData(fakeImg, webContainer);
  const extracted = WebCore.extractPayloadFromImageData(fakeImg);
  const restored = await WebCore.decryptSymmetricBytes(extracted, "CrossTest#2026");
  assert.equal(WebCore.dec.decode(restored.plainBytes), msg);

  console.log("  [PASS] 5. Кросс-совместимость Web Crypto API <-> CLI и стеганография PNG LSB");
}

console.log("\nВСЕ ТЕСТЫ ПРОЙДЕНЫ УСПЕШНО (5/5)!");
