(() => {
  "use strict";

  // ==========================================
  // COURIER TRACKER 3.0
  // IndexedDB + AES-GCM encryption
  // ==========================================

  const DB_NAME = "CourierTrackerDB";
  const DB_VERSION = 1;
  const STORE_NAME = "profiles";
  const PBKDF2_ITERATIONS = 310000;
  const MIN_PASSWORD = 8;
  const DEFAULT_PRICE = 0.60;

  const $ = id => document.getElementById(id);

  let data = [];
  let standard = DEFAULT_PRICE;
  let activeTour = null;
  let cryptoKey = null;
  let profileSalt = null;
  let busy = false;

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  // ==========================================
  // HELPERS
  // ==========================================

  const round2 = v => Math.round((Number(v) + Number.EPSILON) * 100) / 100;

  // Приема "0,60" и "0.60"; връща NaN при невалидна стойност.
  function parseNum(value) {
    const text = String(value ?? "").trim().replace(",", ".");
    if (text === "") return NaN;
    return Number(text);
  }

  function money(value) {
    return new Intl.NumberFormat("de-DE", {
      style: "currency",
      currency: "EUR"
    }).format(Number(value) || 0);
  }

  function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, char => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#039;"
    })[char]);
  }

  function localDate(date = new Date()) {
    const year = date.getFullYear();
    const month = String(date.getMonth() + 1).padStart(2, "0");
    const day = String(date.getDate()).padStart(2, "0");
    return `${year}-${month}-${day}`;
  }

  function newId() {
    if (crypto.randomUUID) return crypto.randomUUID();
    return Date.now().toString(36) + Math.random().toString(36).slice(2);
  }

  // Проверява и нормализира един запис. Връща null, ако е невалиден.
  function normalizeRecord(raw) {
    if (!raw || typeof raw !== "object") return null;

    const date = String(raw.date ?? "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return null;

    const packages = Number(raw.packages);
    const price = Number(raw.price);

    if (!Number.isFinite(packages) || packages < 0) return null;
    if (!Number.isFinite(price) || price < 0) return null;

    return {
      id: raw.id != null ? String(raw.id) : newId(),
      date,
      packages: Math.round(packages),
      price,
      total: round2(Math.round(packages) * price)
    };
  }

  // Нормализира списък; при дублирани дати остава последният.
  function normalizeRecords(list) {
    const byDate = new Map();

    (Array.isArray(list) ? list : []).forEach(raw => {
      const record = normalizeRecord(raw);
      if (record) byDate.set(record.date, record);
    });

    return [...byDate.values()].sort((a, b) => b.date.localeCompare(a.date));
  }

  // ==========================================
  // INDEXED DB
  // ==========================================

  function openDB() {
    return new Promise((resolve, reject) => {
      if (!("indexedDB" in window)) {
        reject(new Error("IndexedDB не се поддържа."));
        return;
      }

      const request = indexedDB.open(DB_NAME, DB_VERSION);

      request.onupgradeneeded = () => {
        const db = request.result;

        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME, { keyPath: "tour" });
        }
      };

      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  async function dbGet(tour) {
    const db = await openDB();

    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const request = tx.objectStore(STORE_NAME).get(tour);

      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(request.error);

      tx.oncomplete = () => db.close();
      tx.onerror = () => {
        db.close();
        reject(tx.error);
      };
    });
  }

  async function dbPut(profile) {
    const db = await openDB();

    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      tx.objectStore(STORE_NAME).put(profile);

      tx.oncomplete = () => {
        db.close();
        resolve(true);
      };

      tx.onerror = () => {
        db.close();
        reject(tx.error || new Error("Грешка при запис."));
      };

      tx.onabort = () => {
        db.close();
        reject(tx.error || new Error("Записът беше прекъснат."));
      };
    });
  }

  // ==========================================
  // ENCRYPTION
  // ==========================================

  function bytesToBase64(bytes) {
    let binary = "";
    bytes.forEach(byte => {
      binary += String.fromCharCode(byte);
    });
    return btoa(binary);
  }

  function base64ToBytes(value) {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }

    return bytes;
  }

  function randomBytes(length) {
    return crypto.getRandomValues(new Uint8Array(length));
  }

  async function deriveKey(password, salt) {
    const material = await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt,
        iterations: PBKDF2_ITERATIONS,
        hash: "SHA-256"
      },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptPayload(key, payload) {
    const iv = randomBytes(12);

    const encrypted = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      encoder.encode(JSON.stringify(payload))
    );

    return {
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(encrypted))
    };
  }

  async function decryptPayload(key, profile) {
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(profile.iv) },
      key,
      base64ToBytes(profile.ciphertext)
    );

    return JSON.parse(decoder.decode(decrypted));
  }

  // ==========================================
  // PROFILE SAVE
  // ==========================================

  async function saveProfile() {
    if (!activeTour || !cryptoKey || !profileSalt) {
      throw new Error("Няма активен профил.");
    }

    const encrypted = await encryptPayload(cryptoKey, {
      records: data,
      standardPrice: standard
    });

    await dbPut({
      tour: activeTour,
      version: 3,
      salt: bytesToBase64(profileSalt),
      iv: encrypted.iv,
      ciphertext: encrypted.ciphertext,
      updatedAt: new Date().toISOString()
    });
  }

  // ==========================================
  // AUTH SCREEN
  // ==========================================

  function showAuth(mode = "login", message = "") {
    $("authScreen").hidden = false;
    $("appShell").hidden = true;

    $("loginForm").hidden = mode !== "login";
    $("registerForm").hidden = mode !== "register";

    $("loginTab").classList.toggle("active", mode === "login");
    $("registerTab").classList.toggle("active", mode === "register");

    $("authMessage").textContent = message;
  }

  function showApp() {
    $("authScreen").hidden = true;
    $("appShell").hidden = false;
    $("authMessage").textContent = "";

    $("activeTour").textContent = `Тур № ${activeTour}`;
    $("defaultPrice").value = standard.toFixed(2);
    $("price").value = standard.toFixed(2);
    $("date").value = localDate();
    $("monthPicker").value = localDate().slice(0, 7);
    $("message").textContent = "";

    selectTab("history");
    stats();
    renderRecords();
    calculate();

    // Моли браузъра да не изтрива данните при липса на място/неизползване.
    if (navigator.storage && navigator.storage.persist) {
      navigator.storage.persist().catch(() => {});
    }
  }

  function clearScreenData() {
    ["records", "weekRows", "monthRows"].forEach(id => {
      $(id).innerHTML = "";
    });

    $("monthTotal").textContent = money(0);
    $("monthPackages").textContent = "0";
    $("monthDays").textContent = "0";
    $("weekTotal").textContent = money(0);
    $("weekMeta").textContent = "";
    $("chosenTotal").textContent = money(0);
    $("chosenMeta").textContent = "";
    $("recordCount").textContent = "0 записа";
    $("dailyTotal").textContent = money(0);
    $("packages").value = "";
    $("message").textContent = "";
    $("activeTour").textContent = "Тур № —";
  }

  async function register(event) {
    event.preventDefault();

    if (busy) return;
    busy = true;
    $("authMessage").textContent = "";

    try {
      if (!window.crypto || !crypto.subtle || !window.indexedDB) {
        throw new Error("Устройството не поддържа необходимото криптиране или хранилище.");
      }

      const tour = $("registerTour").value.trim();
      const password = $("registerPassword").value;
      const confirmPassword = $("registerConfirm").value;

      if (!tour || !password) {
        throw new Error("Попълни всички полета.");
      }

      if (password.length < MIN_PASSWORD) {
        throw new Error(`Паролата трябва да е поне ${MIN_PASSWORD} символа.`);
      }

      if (password !== confirmPassword) {
        throw new Error("Паролите не съвпадат.");
      }

      const existing = await dbGet(tour);

      if (existing) {
        throw new Error("Вече има профил с този тур номер.");
      }

      const salt = randomBytes(16);
      const key = await deriveKey(password, salt);

      const initial = await encryptPayload(key, {
        records: [],
        standardPrice: DEFAULT_PRICE
      });

      await dbPut({
        tour,
        version: 3,
        salt: bytesToBase64(salt),
        iv: initial.iv,
        ciphertext: initial.ciphertext,
        updatedAt: new Date().toISOString()
      });

      activeTour = tour;
      cryptoKey = key;
      profileSalt = salt;
      data = [];
      standard = DEFAULT_PRICE;

      $("registerForm").reset();
      showApp();

    } catch (error) {
      $("authMessage").textContent = error.message || "Грешка при регистрация.";
    } finally {
      busy = false;
    }
  }

  async function login(event) {
    event.preventDefault();

    if (busy) return;
    busy = true;
    $("authMessage").textContent = "";

    try {
      if (!window.crypto || !crypto.subtle || !window.indexedDB) {
        throw new Error("Устройството не поддържа необходимото криптиране или хранилище.");
      }

      const tour = $("loginTour").value.trim();
      const password = $("loginPassword").value;

      if (!tour || !password) {
        throw new Error("Въведи тур номер и парола.");
      }

      const profile = await dbGet(tour);

      if (!profile) {
        throw new Error("Няма профил с този тур номер. Създай го от „Регистрация“.");
      }

      if (profile.version !== 3 || !profile.salt) {
        throw new Error("Профилът е от неподдържана версия.");
      }

      const salt = base64ToBytes(profile.salt);
      const key = await deriveKey(password, salt);

      let payload;

      try {
        payload = await decryptPayload(key, profile);
      } catch {
        throw new Error("Грешна парола.");
      }

      activeTour = tour;
      cryptoKey = key;
      profileSalt = salt;

      data = normalizeRecords(payload.records);

      const savedPrice = Number(payload.standardPrice);
      standard = Number.isFinite(savedPrice) && savedPrice > 0
        ? savedPrice
        : DEFAULT_PRICE;

      $("loginForm").reset();
      showApp();

    } catch (error) {
      $("authMessage").textContent = error.message || "Грешка при вход.";
    } finally {
      busy = false;
    }
  }

  function logout() {
    activeTour = null;
    cryptoKey = null;
    profileSalt = null;
    data = [];
    standard = DEFAULT_PRICE;

    clearScreenData();
    $("printArea").innerHTML = "";
    showAuth("login");
  }

  // ==========================================
  // TABS
  // ==========================================

  function selectTab(name) {
    document.querySelectorAll(".tab").forEach(tab => {
      tab.classList.toggle("active", tab.dataset.view === name);
    });

    document.querySelectorAll(".view").forEach(view => {
      view.classList.toggle("active", view.id === name);
    });
  }

  // ==========================================
  // CALCULATIONS
  // ==========================================

  function currentPriceInput() {
    const value = parseNum($("price").value);
    // Празно или невалидно поле → стандартната цена; 0 е разрешена цена.
    return Number.isFinite(value) && value >= 0 ? value : standard;
  }

  function calculate() {
    const packages = Math.max(0, parseNum($("packages").value) || 0);
    $("dailyTotal").textContent = money(round2(packages * currentPriceInput()));
  }

  // ==========================================
  // DAILY REPORTS
  // ==========================================

  async function saveDailyReport() {
    if (busy) return;
    busy = true;

    const previous = data.map(item => ({ ...item }));

    try {
      const date = $("date").value;
      const packages = Math.round(Math.max(0, parseNum($("packages").value) || 0));
      const price = currentPriceInput();

      if (!date) {
        throw new Error("Избери дата.");
      }

      if (packages <= 0) {
        throw new Error("Въведи валиден брой пакети.");
      }

      const existingIndex = data.findIndex(item => item.date === date);

      if (existingIndex >= 0) {
        const ok = confirm(
          `Вече има отчет за ${date} (${data[existingIndex].packages} пакета). Да го заменя ли?`
        );

        if (!ok) {
          busy = false;
          return;
        }
      }

      const record = {
        id: existingIndex >= 0 ? data[existingIndex].id : newId(),
        date,
        packages,
        price,
        total: round2(packages * price)
      };

      if (existingIndex >= 0) {
        data[existingIndex] = record;
      } else {
        data.push(record);
      }

      data.sort((a, b) => b.date.localeCompare(a.date));

      await saveProfile();

      $("message").textContent = "Отчетът е записан успешно.";
      $("packages").value = "";

      renderRecords();
      stats();
      calculate();

    } catch (error) {
      data = previous;
      $("message").textContent = error.message || "Грешка при запис.";
      renderRecords();
      stats();
    } finally {
      busy = false;
    }
  }

  async function deleteRecord(id) {
    if (busy) return;

    if (!confirm("Сигурен ли си, че искаш да изтриеш този отчет?")) {
      return;
    }

    busy = true;
    const previous = data.map(item => ({ ...item }));

    try {
      data = data.filter(item => String(item.id) !== String(id));
      await saveProfile();

      renderRecords();
      stats();

    } catch (error) {
      data = previous;
      alert("Грешка при изтриване: " + error.message);
      renderRecords();
      stats();
    } finally {
      busy = false;
    }
  }

  async function editRecord(id) {
    if (busy) return;

    const record = data.find(item => String(item.id) === String(id));
    if (!record) return;

    const packagesText = prompt("Брой пакети:", record.packages);
    if (packagesText === null) return;

    const priceText = prompt("Цена за пакет (€):", String(record.price).replace(".", ","));
    if (priceText === null) return;

    const count = parseNum(packagesText);
    const unitPrice = parseNum(priceText);

    if (!Number.isFinite(count) || count < 0 ||
        !Number.isFinite(unitPrice) || unitPrice < 0) {
      alert("Въведени са невалидни стойности.");
      return;
    }

    busy = true;
    const previous = data.map(item => ({ ...item }));

    record.packages = Math.round(count);
    record.price = unitPrice;
    record.total = round2(record.packages * unitPrice);

    try {
      await saveProfile();
      renderRecords();
      stats();
    } catch (error) {
      data = previous;
      alert("Грешка при запис: " + error.message);
      renderRecords();
      stats();
    } finally {
      busy = false;
    }
  }

  // ==========================================
  // RECORD LIST
  // ==========================================

  function renderRecords() {
    const container = $("records");

    const sorted = [...data].sort((a, b) => b.date.localeCompare(a.date));

    $("recordCount").textContent = `${sorted.length} записа`;

    if (!sorted.length) {
      container.innerHTML = '<div class="empty">Все още няма записани отчети.</div>';
      return;
    }

    container.innerHTML = sorted.map(record => `
      <div class="entry">
        <div>
          <strong>${escapeHTML(record.date)}</strong>
          <small>${escapeHTML(record.packages)} пакета × ${money(record.price)}</small>
          <div class="actions">
            <button type="button" data-edit="${escapeHTML(record.id)}">Редакция</button>
            <button type="button" class="danger" data-delete="${escapeHTML(record.id)}">Изтрий</button>
          </div>
        </div>
        <strong>${money(record.total)}</strong>
      </div>
    `).join("");

    container.querySelectorAll("[data-edit]").forEach(button => {
      button.addEventListener("click", () => editRecord(button.dataset.edit));
    });

    container.querySelectorAll("[data-delete]").forEach(button => {
      button.addEventListener("click", () => deleteRecord(button.dataset.delete));
    });
  }

  // ==========================================
  // STATISTICS
  // ==========================================

  function sum(list, key) {
    return list.reduce((total, item) => total + item[key], 0);
  }

  function rowHTML(item) {
    return `
      <div class="entry">
        <div>
          <strong>${escapeHTML(item.date)}</strong>
          <small>${escapeHTML(item.packages)} пакета</small>
        </div>
        <strong>${money(item.total)}</strong>
      </div>
    `;
  }

  function stats() {
    const now = new Date();
    const monthKey = localDate(now).slice(0, 7);

    const monthRecords = data.filter(record => record.date.startsWith(monthKey));

    $("monthHeading").textContent = now.toLocaleDateString("bg-BG", {
      month: "long",
      year: "numeric"
    });

    $("monthTotal").textContent = money(round2(sum(monthRecords, "total")));
    $("monthPackages").textContent = sum(monthRecords, "packages");
    $("monthDays").textContent = monthRecords.length;

    // Текуща седмица: понеделник – неделя (сравнение по низове YYYY-MM-DD)
    const monday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    monday.setDate(monday.getDate() - ((monday.getDay() + 6) % 7));

    const nextMonday = new Date(monday);
    nextMonday.setDate(nextMonday.getDate() + 7);

    const startKey = localDate(monday);
    const endKey = localDate(nextMonday);

    const weekRecords = data
      .filter(record => record.date >= startKey && record.date < endKey)
      .sort((a, b) => b.date.localeCompare(a.date));

    $("weekTotal").textContent = money(round2(sum(weekRecords, "total")));
    $("weekMeta").textContent =
      `${sum(weekRecords, "packages")} пакета · ${weekRecords.length} работни дни`;

    $("weekRows").innerHTML = weekRecords.length
      ? weekRecords.map(rowHTML).join("")
      : '<div class="empty">Няма отчети за тази седмица.</div>';

    updateSelectedMonth();
  }

  function updateSelectedMonth() {
    const picker = $("monthPicker");
    const selected = picker.value || localDate().slice(0, 7);

    const records = data
      .filter(item => item.date.startsWith(selected))
      .sort((a, b) => b.date.localeCompare(a.date));

    $("chosenTotal").textContent = money(round2(sum(records, "total")));
    $("chosenMeta").textContent =
      `${sum(records, "packages")} пакета · ${records.length} работни дни`;

    $("monthRows").innerHTML = records.length
      ? records.map(rowHTML).join("")
      : '<div class="empty">Няма отчети за избрания месец.</div>';
  }

  // ==========================================
  // PRICE SETTINGS
  // ==========================================

  async function savePrice() {
    if (busy) return;

    const value = parseNum($("defaultPrice").value);

    if (!Number.isFinite(value) || value <= 0) {
      alert("Въведи валидна цена.");
      return;
    }

    busy = true;
    const previous = standard;
    standard = value;

    try {
      await saveProfile();
      $("price").value = standard.toFixed(2);
      $("defaultPrice").value = standard.toFixed(2);
      calculate();
      alert("Цената е запазена.");
    } catch (error) {
      standard = previous;
      alert("Грешка при запис: " + error.message);
    } finally {
      busy = false;
    }
  }

  // ==========================================
  // CSV EXPORT
  // ==========================================

  const csvNumber = value => Number(value).toFixed(2).replace(".", ",");

  function exportCSV() {
    const lines = [["Дата", "Пакети", "Цена", "Общо"].join(";")];

    [...data]
      .sort((a, b) => a.date.localeCompare(b.date))
      .forEach(item => {
        lines.push([
          item.date,
          item.packages,
          csvNumber(item.price),
          csvNumber(item.total)
        ].join(";"));
      });

    downloadFile(
      "\uFEFF" + lines.join("\r\n"),
      `courier-${activeTour}.csv`,
      "text/csv;charset=utf-8"
    );
  }

  // ==========================================
  // JSON BACKUP / RESTORE
  // ==========================================

  function backupJSON() {
    const backup = {
      version: 3,
      tour: activeTour,
      standardPrice: standard,
      records: data,
      createdAt: new Date().toISOString()
    };

    downloadFile(
      JSON.stringify(backup, null, 2),
      `courier-backup-${activeTour}.json`,
      "application/json"
    );
  }

  async function restoreJSON(event) {
    const input = event.target;
    const file = input.files && input.files[0];
    if (!file) return;

    if (busy) {
      input.value = "";
      return;
    }

    busy = true;

    try {
      const content = await file.text();

      let backup;
      try {
        backup = JSON.parse(content);
      } catch {
        throw new Error("Файлът не е валиден JSON.");
      }

      if (!backup || !Array.isArray(backup.records)) {
        throw new Error("Невалиден архив.");
      }

      if (backup.tour && String(backup.tour) !== String(activeTour)) {
        throw new Error("Архивът е от друг тур номер.");
      }

      const restored = normalizeRecords(backup.records);

      if (backup.records.length && !restored.length) {
        throw new Error("В архива няма валидни отчети.");
      }

      const skipped = backup.records.length - restored.length;

      const ok = confirm(
        `Ще бъдат възстановени ${restored.length} отчета` +
        (skipped > 0 ? ` (${skipped} невалидни/дублирани са пропуснати)` : "") +
        ". Текущите отчети ще бъдат заменени. Продължаваме ли?"
      );

      if (!ok) return;

      const previousData = data;
      const previousPrice = standard;

      data = restored;

      const price = Number(backup.standardPrice);
      standard = Number.isFinite(price) && price > 0 ? price : DEFAULT_PRICE;

      try {
        await saveProfile();
      } catch (error) {
        data = previousData;
        standard = previousPrice;
        throw error;
      }

      $("defaultPrice").value = standard.toFixed(2);
      $("price").value = standard.toFixed(2);

      renderRecords();
      stats();
      calculate();
      alert("Архивът е възстановен успешно.");

    } catch (error) {
      alert("Грешка: " + error.message);
    } finally {
      input.value = "";
      busy = false;
    }
  }

  // ==========================================
  // PDF / PRINT (в същата страница)
  // ==========================================

  function exportPDF() {
    const rows = [...data]
      .sort((a, b) => a.date.localeCompare(b.date))
      .map(item => `
        <tr>
          <td>${escapeHTML(item.date)}</td>
          <td>${escapeHTML(item.packages)}</td>
          <td>${money(item.price)}</td>
          <td>${money(item.total)}</td>
        </tr>
      `).join("");

    const total = round2(sum(data, "total"));

    $("printArea").innerHTML = `
      <h1>Courier Tracker</h1>
      <p>Тур номер: ${escapeHTML(activeTour)}</p>
      <table>
        <thead>
          <tr><th>Дата</th><th>Пакети</th><th>Цена</th><th>Общо</th></tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
      <div class="total">Общо: ${money(total)}</div>
    `;

    const cleanup = () => {
      $("printArea").innerHTML = "";
      window.removeEventListener("afterprint", cleanup);
    };

    window.addEventListener("afterprint", cleanup);
    window.print();
  }

  // ==========================================
  // FILE DOWNLOAD
  // ==========================================

  function downloadFile(content, filename, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ==========================================
  // EVENT LISTENERS
  // ==========================================

  $("loginTab").addEventListener("click", () => showAuth("login"));
  $("registerTab").addEventListener("click", () => showAuth("register"));

  $("loginForm").addEventListener("submit", login);
  $("registerForm").addEventListener("submit", register);

  $("logout").addEventListener("click", logout);

  document.querySelectorAll(".tab").forEach(tab => {
    tab.addEventListener("click", () => selectTab(tab.dataset.view));
  });

  $("packages").addEventListener("input", calculate);
  $("price").addEventListener("input", calculate);

  $("save").addEventListener("click", saveDailyReport);
  $("savePrice").addEventListener("click", savePrice);

  $("csv").addEventListener("click", exportCSV);
  $("pdf").addEventListener("click", exportPDF);
  $("backup").addEventListener("click", backupJSON);

  $("restore").addEventListener("change", restoreJSON);

  $("monthPicker").addEventListener("change", updateSelectedMonth);

  // ==========================================
  // INITIALIZATION
  // ==========================================

  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("./sw.js").catch(error => {
        console.error("Service worker:", error);
      });
    });
  }

  showAuth("login");

})();
