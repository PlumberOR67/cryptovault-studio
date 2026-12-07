/**
 * CryptoVault Studio — UI Controller
 * Author: Кайролданов Галымжан | Группа ИТЗД 25/23 | Esil University
 */
(() => {
  const $ = (id) => document.getElementById(id);

  const TAB_META = {
    aes: [
      "Симметричное шифрование файлов и текста (AES-256-GCM)",
      "Аутентифицированное шифрование с защитой целостности и выработкой ключа PBKDF2-HMAC-SHA256 (310 000 итераций)",
    ],
    rsa: [
      "Асимметричное гибридное шифрование (RSA-OAEP-2048 + AES-256)",
      "Пара связанных ключей K1 (открытый) и K2 (секретный) — практическая реализация Лекции №10–11",
    ],
    ecdsa: [
      "Электронная цифровая подпись (ECDSA P-256 + SHA-256)",
      "Подтверждение авторства, защита от подделки и мгновенное выявление изменения данных",
    ],
    hash: [
      "Контроль целостности: Хеш-функции SHA-2 и HMAC-SHA256",
      "Односторонние криптографические дайджесты для проверки неизменности текста и файлов",
    ],
    stego: [
      "Крипто-стеганография в изображениях PNG (AES-256-GCM + LSB)",
      "Двойная защита: шифрование сообщения и невидимое встраивание в младшие биты пикселей",
    ],
    keygen: [
      "Криптографический генератор ключей и паролей (CSPRNG)",
      "Аппаратная/ОС энтропия браузера, оценка стойкости и связь проекта с курсом ИБ",
    ],
  };

  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove("show"), 2400);
  }

  function setStatus(id, kind, html) {
    const el = $(id);
    el.className = `status-box show status-${kind}`;
    el.innerHTML = html;
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function copyText(txt) {
    if (!txt) return;
    navigator.clipboard.writeText(txt).then(() => toast("Скопировано в буфер обмена"));
  }

  // ---------- Tab Navigation ----------
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      const tab = btn.dataset.tab;
      $(`tab-${tab}`).classList.add("active");
      $("pageTitle").textContent = TAB_META[tab][0];
      $("pageDesc").textContent = TAB_META[tab][1];
    });
  });

  // ---------- 1. AES-256-GCM ----------
  function updateAesStrength() {
    const pwd = $("aesPassword").value;
    const st = CryptoCore.analyzePasswordStrength(pwd);
    const colors = ["#334155", "#ef4444", "#f59e0b", "#10b981", "#00d4ff"];
    const widths = [0, 25, 55, 80, 100];
    $("aesStrengthFill").style.width = `${widths[st.level]}%`;
    $("aesStrengthFill").style.background = colors[st.level];
    $("aesStrengthLabel").textContent = `Стойкость: ${st.label} (перебор: ${st.crackTime})`;
    $("aesStrengthEntropy").textContent = `Энтропия: ${st.entropy} бит`;
  }

  $("aesPassword").addEventListener("input", updateAesStrength);
  $("aesGenPwdBtn").addEventListener("click", () => {
    $("aesPassword").value = CryptoCore.generatePassword(22);
    $("aesPassword").type = "text";
    $("aesTogglePwd").textContent = "Скрыть";
    updateAesStrength();
    toast("Сгенерирован криптостойкий пароль");
  });
  $("aesTogglePwd").addEventListener("click", () => {
    const inp = $("aesPassword");
    const show = inp.type === "password";
    inp.type = show ? "text" : "password";
    $("aesTogglePwd").textContent = show ? "Скрыть" : "Показать";
  });

  $("aesSampleBtn").addEventListener("click", () => {
    $("aesTextInput").value =
      "Конфиденциальный отчёт по информационной безопасности.\nСтудент: Кайролданов Галымжан, Группа ИТЗД 25/23, Esil University.\nСтатус канала: защищено AES-256-GCM.";
    if (!$("aesPassword").value) {
      $("aesPassword").value = "Esil#Sec2026!Vault";
      updateAesStrength();
    }
  });

  $("aesEncryptTextBtn").addEventListener("click", async () => {
    try {
      const text = $("aesTextInput").value;
      if (!text) throw new Error("Введите текст для шифрования.");
      const container = await CryptoCore.encryptSymmetricBytes(
        CryptoCore.enc.encode(text),
        $("aesPassword").value,
        { name: "message.txt", type: "text/plain" }
      );
      $("aesTextOutput").value = CryptoCore.bytesToBase64(container);
      setStatus("aesTextStatus", "ok",
        `Текст зашифрован алгоритмом <b>AES-256-GCM</b> (${container.length} байт, контейнер CVLT v1).`);
    } catch (e) {
      setStatus("aesTextStatus", "err", e.message);
    }
  });

  $("aesDecryptTextBtn").addEventListener("click", async () => {
    try {
      const b64 = $("aesTextInput").value.trim();
      if (!b64) throw new Error("Вставьте зашифрованный Base64-контейнер.");
      const bytes = CryptoCore.base64ToBytes(b64);
      const { plainBytes, meta } = await CryptoCore.decryptSymmetricBytes(bytes, $("aesPassword").value);
      $("aesTextOutput").value = CryptoCore.dec.decode(plainBytes);
      setStatus("aesTextStatus", "ok",
        `Расшифровка успешна! Целостность GCM подтверждена. Дата создания: ${meta.ts || "—"}`);
    } catch (e) {
      setStatus("aesTextStatus", "err", e.message);
    }
  });

  $("aesCopyOutBtn").addEventListener("click", () => copyText($("aesTextOutput").value));
  $("aesMoveInBtn").addEventListener("click", () => {
    if ($("aesTextOutput").value) {
      $("aesTextInput").value = $("aesTextOutput").value;
      toast("Перенесено в поле ввода");
    }
  });

  // File drag & drop
  let selectedAesFile = null;
  function setAesFile(file) {
    selectedAesFile = file;
    const chip = $("aesFileChip");
    if (file) {
      chip.style.display = "inline-block";
      chip.textContent = `${file.name} (${(file.size / 1024).toFixed(1)} КБ)`;
    } else {
      chip.style.display = "none";
    }
  }
  $("aesFileInput").addEventListener("change", (e) => setAesFile(e.target.files[0]));
  const dz = $("aesDropzone");
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("drag"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("drag");
    if (e.dataTransfer.files[0]) setAesFile(e.dataTransfer.files[0]);
  });

  $("aesEncryptFileBtn").addEventListener("click", async () => {
    try {
      if (!selectedAesFile) throw new Error("Сначала выберите файл.");
      const buf = new Uint8Array(await selectedAesFile.arrayBuffer());
      const out = await CryptoCore.encryptSymmetricBytes(buf, $("aesPassword").value, {
        name: selectedAesFile.name,
        type: selectedAesFile.type || "application/octet-stream",
      });
      const outName = `${selectedAesFile.name}.cvault`;
      downloadBlob(new Blob([out], { type: "application/octet-stream" }), outName);
      setStatus("aesFileStatus", "ok",
        `Файл <b>${selectedAesFile.name}</b> зашифрован и сохранён как <b>${outName}</b> (${out.length} байт).`);
    } catch (e) {
      setStatus("aesFileStatus", "err", e.message);
    }
  });

  $("aesDecryptFileBtn").addEventListener("click", async () => {
    try {
      if (!selectedAesFile) throw new Error("Выберите зашифрованный файл .cvault.");
      const buf = new Uint8Array(await selectedAesFile.arrayBuffer());
      const { plainBytes, meta } = await CryptoCore.decryptSymmetricBytes(buf, $("aesPassword").value);
      const restoreName = meta.name || selectedAesFile.name.replace(/\.cvault$/i, "") || "decrypted.bin";
      downloadBlob(new Blob([plainBytes], { type: meta.type || "application/octet-stream" }), restoreName);
      setStatus("aesFileStatus", "ok",
        `Файл расшифрован и целостность подтверждена! Восстановлен: <b>${restoreName}</b> (${plainBytes.length} байт).`);
    } catch (e) {
      setStatus("aesFileStatus", "err", e.message);
    }
  });

  // ---------- 2. RSA-OAEP HYBRID ----------
  $("rsaGenBtn").addEventListener("click", async () => {
    $("rsaGenBtn").disabled = true;
    $("rsaGenBtn").textContent = "Генерация 2048-бит ключей...";
    try {
      const pair = await CryptoCore.generateRsaKeyPair();
      $("rsaPubPem").value = pair.publicPem;
      $("rsaPrivPem").value = pair.privatePem;
      toast("Пара ключей RSA-2048 сгенерирована");
    } finally {
      $("rsaGenBtn").disabled = false;
      $("rsaGenBtn").textContent = "Сгенерировать пару ключей RSA-2048";
    }
  });

  $("rsaDlPubBtn").addEventListener("click", () => {
    if ($("rsaPubPem").value) downloadBlob(new Blob([$("rsaPubPem").value], { type: "text/plain" }), "rsa_public.pem");
  });
  $("rsaDlPrivBtn").addEventListener("click", () => {
    if ($("rsaPrivPem").value) downloadBlob(new Blob([$("rsaPrivPem").value], { type: "text/plain" }), "rsa_private.pem");
  });
  $("rsaCopyPubBtn").addEventListener("click", () => copyText($("rsaPubPem").value));
  $("rsaCopyPrivBtn").addEventListener("click", () => copyText($("rsaPrivPem").value));

  $("rsaSampleBtn").addEventListener("click", () => {
    $("rsaPlainInput").value =
      "Сеансовый ключ доступа к серверу БД: DB-KEY-9942-ESIL. Передаётся по открытому каналу с защитой RSA-OAEP-2048 + AES-256-GCM.";
  });

  $("rsaEncryptBtn").addEventListener("click", async () => {
    try {
      const pub = $("rsaPubPem").value.trim();
      const txt = $("rsaPlainInput").value;
      if (!pub) throw new Error("Сначала сгенерируйте или вставьте открытый ключ (Public Key PEM).");
      if (!txt) throw new Error("Введите сообщение для шифрования.");
      const env = await CryptoCore.hybridRsaEncrypt(txt, pub);
      $("rsaCipherOut").value = env;
      $("rsaCipherIn").value = env;
      setStatus("rsaStatus", "info", "Гибридный конверт создан (сеансовый ключ AES-256 зашифрован открытым ключом RSA-2048).");
    } catch (e) {
      setStatus("rsaStatus", "err", e.message);
    }
  });

  $("rsaCopyEnvBtn").addEventListener("click", () => {
    $("rsaCipherIn").value = $("rsaCipherOut").value;
    toast("Конверт перенесён для расшифровки");
  });

  $("rsaDecryptBtn").addEventListener("click", async () => {
    try {
      const priv = $("rsaPrivPem").value.trim();
      const env = $("rsaCipherIn").value.trim();
      if (!priv) throw new Error("Вставьте секретный ключ (Private Key PEM).");
      if (!env) throw new Error("Вставьте зашифрованный JSON-конверт.");
      const plain = await CryptoCore.hybridRsaDecrypt(env, priv);
      $("rsaPlainOut").value = plain;
      setStatus("rsaStatus", "ok", "Конверт успешно расшифрован секретным ключом K2!");
    } catch (e) {
      setStatus("rsaStatus", "err", `Ошибка расшифровки: неверный секретный ключ или повреждённый конверт (${e.message}).`);
    }
  });

  // ---------- 3. ECDSA DIGITAL SIGNATURES ----------
  let ecdsaFile = null;
  $("ecdsaFileInput").addEventListener("change", (e) => {
    ecdsaFile = e.target.files[0] || null;
    $("ecdsaFileLabel").textContent = ecdsaFile
      ? `Выбран файл: ${ecdsaFile.name} (${(ecdsaFile.size / 1024).toFixed(1)} КБ)`
      : "Опционально: выбрать файл для подписания / проверки";
  });
  $("ecdsaClearFileBtn").addEventListener("click", () => {
    ecdsaFile = null;
    $("ecdsaFileInput").value = "";
    $("ecdsaFileLabel").textContent = "Опционально: выбрать файл для подписания / проверки";
  });

  $("ecdsaGenBtn").addEventListener("click", async () => {
    const pair = await CryptoCore.generateEcdsaKeyPair();
    $("ecdsaPubPem").value = pair.publicPem;
    $("ecdsaPrivPem").value = pair.privatePem;
    toast("Ключи ЭЦП (ECDSA P-256) созданы");
  });

  $("ecdsaSampleBtn").addEventListener("click", () => {
    $("ecdsaDocText").value =
      "Приказ №42 от 07.12.2026\nУтвердить внедрение VPN и систем обнаружения вторжений (NIDS/HIDS) в корпоративной сети.\nПодписант: Кайролданов Галымжан (ИТЗД 25/23, Esil University).";
  });

  async function getEcdsaTargetBytes() {
    if (ecdsaFile) return new Uint8Array(await ecdsaFile.arrayBuffer());
    const txt = $("ecdsaDocText").value;
    if (!txt) throw new Error("Введите текст документа или выберите файл.");
    return CryptoCore.enc.encode(txt);
  }

  $("ecdsaSignBtn").addEventListener("click", async () => {
    try {
      const priv = $("ecdsaPrivPem").value.trim();
      if (!priv) throw new Error("Сначала сгенерируйте ключи ЭЦП.");
      const bytes = await getEcdsaTargetBytes();
      const sigJson = await CryptoCore.signBytesEcdsa(bytes, priv, $("ecdsaSigner").value.trim() || "Кайролданов Галымжан");
      $("ecdsaSigJson").value = sigJson;
      setStatus("ecdsaStatus", "info", "Электронная подпись создана. Теперь нажмите «Проверить подпись» или попробуйте изменить текст.");
    } catch (e) {
      setStatus("ecdsaStatus", "err", e.message);
    }
  });

  $("ecdsaVerifyBtn").addEventListener("click", async () => {
    try {
      const pub = $("ecdsaPubPem").value.trim();
      const sig = $("ecdsaSigJson").value.trim();
      if (!pub || !sig) throw new Error("Укажите открытый ключ и сертификат подписи (.sig.json).");
      const bytes = await getEcdsaTargetBytes();
      const res = await CryptoCore.verifyBytesEcdsa(bytes, sig, pub);
      if (res.valid && res.hashMatch) {
        setStatus("ecdsaStatus", "ok",
          `<b>ПОДПИСЬ ДЕЙСТВИТЕЛЬНА!</b><br>Подписант: ${res.pkg.signer} (${res.pkg.organization})<br>SHA-256 совпадает: <code>${res.currentHash.slice(0, 32)}...</code>`);
      } else {
        setStatus("ecdsaStatus", "err",
          `<b>ВНИМАНИЕ: ПОДПИСЬ НЕДЕЙСТВИТЕЛЬНА!</b><br>Документ был изменён после подписания либо использован чужой открытый ключ.`);
      }
    } catch (e) {
      setStatus("ecdsaStatus", "err", `Ошибка проверки: ${e.message}`);
    }
  });

  $("ecdsaTamperBtn").addEventListener("click", () => {
    if ($("ecdsaDocText").value) {
      $("ecdsaDocText").value += " ";
      toast("Добавлен 1 лишний пробел — нажмите «Проверить подпись»!");
    }
  });

  $("ecdsaDlSigBtn").addEventListener("click", () => {
    if ($("ecdsaSigJson").value) {
      downloadBlob(new Blob([$("ecdsaSigJson").value], { type: "application/json" }), "document.sig.json");
    }
  });

  // ---------- 4. HASHING & HMAC ----------
  let hashFile = null;
  $("hashFileInput").addEventListener("change", (e) => {
    hashFile = e.target.files[0] || null;
    $("hashFileLabel").textContent = hashFile
      ? `Файл: ${hashFile.name} (${(hashFile.size / 1024).toFixed(1)} КБ)`
      : "Или выберите файл для проверки целостности";
    computeHashes();
  });

  async function computeHashes() {
    const bytes = hashFile
      ? new Uint8Array(await hashFile.arrayBuffer())
      : CryptoCore.enc.encode($("hashTextInput").value);
    const [h256, h384, h512] = await Promise.all([
      CryptoCore.hashBytes(bytes, "SHA-256"),
      CryptoCore.hashBytes(bytes, "SHA-384"),
      CryptoCore.hashBytes(bytes, "SHA-512"),
    ]);
    $("outSha256").value = h256;
    $("outSha384").value = h384;
    $("outSha512").value = h512;

    const hmacKey = $("hmacKeyInput").value;
    $("outHmac").value = hmacKey ? await CryptoCore.computeHmacSha256(bytes, hmacKey) : "";
    compareHash();
  }

  function compareHash() {
    const expected = $("hashCompareInput").value.trim().toLowerCase();
    const actual = $("outSha256").value.trim().toLowerCase();
    if (!expected) {
      $("hashCompareStatus").className = "status-box";
      return;
    }
    if (expected === actual) {
      setStatus("hashCompareStatus", "ok", "<b>СОВПАДЕНИЕ 100%:</b> целостность данных подтверждена.");
    } else {
      setStatus("hashCompareStatus", "err", "<b>НЕСОВПАДЕНИЕ:</b> контрольные суммы различаются — данные изменены или повреждены!");
    }
  }

  $("hashTextInput").addEventListener("input", () => { hashFile = null; computeHashes(); });
  $("hmacKeyInput").addEventListener("input", computeHashes);
  $("hashComputeBtn").addEventListener("click", computeHashes);
  $("hashCompareInput").addEventListener("input", compareHash);

  // ---------- 5. STEGANOGRAPHY ----------
  const stegoCanvas = $("stegoCanvas");
  const stegoCtx = stegoCanvas.getContext("2d", { willReadFrequently: true });
  let stegoReady = false;

  function drawDemoCover() {
    stegoCanvas.width = 640;
    stegoCanvas.height = 360;
    const g = stegoCtx.createLinearGradient(0, 0, 640, 360);
    g.addColorStop(0, "#0b132b");
    g.addColorStop(0.5, "#1d3557");
    g.addColorStop(1, "#006d77");
    stegoCtx.fillStyle = g;
    stegoCtx.fillRect(0, 0, 640, 360);

    stegoCtx.strokeStyle = "rgba(0, 212, 255, 0.22)";
    stegoCtx.lineWidth = 1;
    for (let x = 0; x < 640; x += 32) {
      stegoCtx.beginPath(); stegoCtx.moveTo(x, 0); stegoCtx.lineTo(x, 360); stegoCtx.stroke();
    }
    for (let y = 0; y < 360; y += 32) {
      stegoCtx.beginPath(); stegoCtx.moveTo(0, y); stegoCtx.lineTo(640, y); stegoCtx.stroke();
    }
    stegoCtx.fillStyle = "#ffffff";
    stegoCtx.font = "bold 28px Segoe UI";
    stegoCtx.fillText("ESIL UNIVERSITY • CRYPTOVAULT", 82, 165);
    stegoCtx.fillStyle = "#7dd3fc";
    stegoCtx.font = "16px Segoe UI";
    stegoCtx.fillText("Контейнер стеганографии (LSB + AES-256-GCM)", 132, 205);
    stegoReady = true;
  }
  drawDemoCover();

  $("stegoDemoImgBtn").addEventListener("click", () => {
    drawDemoCover();
    $("stegoCoverLabel").textContent = "Используется демо-изображение 640×360";
    toast("Создан чистый PNG-контейнер 640×360");
  });

  $("stegoCoverInput").addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const img = new Image();
    img.onload = () => {
      stegoCanvas.width = img.width;
      stegoCanvas.height = img.height;
      stegoCtx.drawImage(img, 0, 0);
      stegoReady = true;
      $("stegoCoverLabel").textContent = `Загружен контейнер: ${file.name} (${img.width}×${img.height})`;
      URL.revokeObjectURL(img.src);
    };
    img.src = URL.createObjectURL(file);
  });

  $("stegoEmbedBtn").addEventListener("click", async () => {
    try {
      if (!stegoReady) throw new Error("Загрузите изображение или создайте демо-фон.");
      const secret = $("stegoSecretText").value;
      const pwd = $("stegoEncPwd").value;
      if (!secret) throw new Error("Введите секретное сообщение.");
      if (!pwd) throw new Error("Введите пароль защиты.");
      const encrypted = await CryptoCore.encryptSymmetricBytes(
        CryptoCore.enc.encode(secret), pwd, { name: "stego.txt" }
      );
      const imgData = stegoCtx.getImageData(0, 0, stegoCanvas.width, stegoCanvas.height);
      CryptoCore.embedPayloadInImageData(imgData, encrypted);
      stegoCtx.putImageData(imgData, 0, 0);
      $("stegoDownloadBtn").disabled = false;
      setStatus("stegoEmbedStatus", "ok",
        `Успешно! Зашифровано (${encrypted.length} байт) и незаметно встроено в пиксели PNG. Нажмите «Скачать stego.png».`);
    } catch (e) {
      setStatus("stegoEmbedStatus", "err", e.message);
    }
  });

  $("stegoDownloadBtn").addEventListener("click", () => {
    stegoCanvas.toBlob((blob) => downloadBlob(blob, "cryptovault_stego.png"), "image/png");
  });

  let stegoExtractFile = null;
  $("stegoExtractInput").addEventListener("change", (e) => {
    stegoExtractFile = e.target.files[0] || null;
    if (stegoExtractFile) $("stegoExtractLabel").textContent = `Выбран PNG: ${stegoExtractFile.name}`;
  });

  $("stegoExtractBtn").addEventListener("click", async () => {
    try {
      if (!stegoExtractFile) throw new Error("Загрузите PNG-файл со скрытыми данными.");
      const pwd = $("stegoDecPwd").value;
      if (!pwd) throw new Error("Введите пароль для расшифровки.");
      const img = await new Promise((resolve, reject) => {
        const i = new Image();
        i.onload = () => resolve(i);
        i.onerror = () => reject(new Error("Не удалось прочитать изображение."));
        i.src = URL.createObjectURL(stegoExtractFile);
      });
      const c = document.createElement("canvas");
      c.width = img.width;
      c.height = img.height;
      const ctx = c.getContext("2d");
      ctx.drawImage(img, 0, 0);
      URL.revokeObjectURL(img.src);
      const payload = CryptoCore.extractPayloadFromImageData(ctx.getImageData(0, 0, c.width, c.height));
      const { plainBytes } = await CryptoCore.decryptSymmetricBytes(payload, pwd);
      $("stegoExtractedText").value = CryptoCore.dec.decode(plainBytes);
      setStatus("stegoExtractStatus", "ok", `Сообщение успешно извлечено и расшифровано (${payload.length} байт контейнера)!`);
    } catch (e) {
      setStatus("stegoExtractStatus", "err", e.message);
    }
  });

  // ---------- 6. KEY GENERATOR ----------
  $("kgLen").addEventListener("input", () => { $("kgLenVal").textContent = $("kgLen").value; });

  function showKeygenResult(val, note) {
    $("kgOut").value = val;
    const st = CryptoCore.analyzePasswordStrength(val);
    $("kgAnalysis").className = "status-box status-ok show";
    $("kgAnalysis").innerHTML = `${note}<br>Оценка энтропии: <b>${st.entropy} бит</b> • Стойкость: <b>${st.label}</b> • Оценка перебора: <b>${st.crackTime}</b>`;
  }

  $("kgGenPwdBtn").addEventListener("click", () => {
    const pwd = CryptoCore.generatePassword(parseInt($("kgLen").value, 10), {
      upper: $("kgUpper").checked,
      lower: $("kgLower").checked,
      digits: $("kgDigits").checked,
      symbols: $("kgSymbols").checked,
    });
    showKeygenResult(pwd, "Сгенерирован криптостойкий пароль (CSPRNG).");
  });

  $("kgGenHex256Btn").addEventListener("click", () => {
    const hex = CryptoCore.bytesToHex(CryptoCore.randomBytes(32));
    showKeygenResult(hex, "Сгенерирован 256-битный симметричный ключ (HEX, 64 символа).");
  });

  $("kgGenB64Btn").addEventListener("click", () => {
    const b64 = CryptoCore.bytesToBase64(CryptoCore.randomBytes(32));
    showKeygenResult(b64, "Сгенерирован 256-битный ключ в формате Base64.");
  });

  $("kgCopyBtn").addEventListener("click", () => copyText($("kgOut").value));

  // Initial hash calc
  computeHashes();
})();
