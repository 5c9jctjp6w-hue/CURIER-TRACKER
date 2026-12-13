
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

  const $ = id => document.getElementById(id);

  let data = [];
  let standard = 0.60;
  let activeTour = null;
  let cryptoKey = null;
  let profileSalt = null;
  let busy = false;

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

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
          db.createObjectStore(STORE_NAME, {
            keyPath: "tour"
          });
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
      {
        name: "AES-GCM",
        length: 256
      },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptPayload(key, payload) {
    const iv = randomBytes(12);

    const encrypted = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv
      },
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
      {
        name: "AES-GCM",
        iv: base64ToBytes(profile.iv)
      },
      key,
      base64ToBytes(profile.ciphertext)
    );

    return JSON.parse(decoder.decode(decrypted));
  }

  // ==========================================
  // PROFILE SAVE / LOAD
  // ==========================================

  async function saveProfile() {
    if (!activeTour || !cryptoKey || !profileSalt) {
      throw new Error("Няма активен профил.");
    }

    const encrypted = await encryptPayload(cryptoKey, {
      records: data,
      standardPrice: standard
    });

    // ВАЖНО: salt се запазва при всеки запис.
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

    $("activeTour").textContent = activeTour;

    if ($("defaultPrice")) {
      $("defaultPrice").value = standard.toFixed(2);
    }

    if ($("date") && !$("date").value) {
      $("date").value = localDate();
    }

    stats();
    renderRecords();
    calculate();
  }

  function localDate(date = new Date()) {
    const year = date.getFullYear();
    const month = String(date.getMonth() + 1).padStart(2, "0");
    const day = String(date.getDate()).padStart(2, "0");

    return `${year}-${month}-${day}`;
  }

  async function register(event) {
    event.preventDefault();

    if (busy) return;
    busy = true;

    try {
      if (!crypto.subtle || !window.indexedDB) {
        throw new Error("Устройството не поддържа необходимото криптиране или хранилище.");
      }

      const tour = $("registerTour").value.trim();
      const password = $("registerPassword").value;
      const confirm = $("registerConfirm").value;

      if (!tour || !password) {
        throw new Error("Попълни всички полета.");
      }

      if (password.length < 6) {
        throw new Error("Паролата трябва да е поне 6 символа.");
      }

      if (password !== confirm) {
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
        standardPrice: 0.60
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
      standard = 0.60;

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

    try {
      const tour = $("loginTour").value.trim();
      const password = $("loginPassword").value;

      if (!tour || !password) {
        throw new Error("Въведи тур номер и парола.");
      }

      const profile = await dbGet(tour);

      if (!profile || profile.version !== 3 || !profile.salt) {
        throw new Error(
          "Няма валиден нов профил с този тур номер. Регистрирай го отново."
        );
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

      data = Array.isArray(payload.records)
        ? payload.records
        : [];

      standard = Number(payload.standardPrice) || 0.60;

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
    standard = 0.60;

    showAuth("login");
  }

  // ==========================================
  // CALCULATIONS
  // ==========================================

  function calculate() {
    const packages = Math.max(
      0,
      Number($("packages").value) || 0
    );

    const price = Math.max(
      0,
      Number($("price").value) || standard
    );

    const total = packages * price;

    $("dailyTotal").textContent = money(total);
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

  // ==========================================
  // DAILY REPORTS
  // ==========================================

  async function saveDailyReport() {
    if (busy) return;
    busy = true;

    const previous = data.map(item => ({ ...item }));

    try {
      const date = $("date").value;
      const packages = Math.max(0, Number($("packages").value) || 0);
      const price = Math.max(0, Number($("price").value) || standard);

      if (!date) {
        throw new Error("Избери дата.");
      }

      if (!Number.isFinite(packages) || packages <= 0) {
        throw new Error("Въведи валиден брой пратки.");
      }

      const existingIndex = data.findIndex(item => item.date === date);

      const record = {
        id: existingIndex >= 0 ? data[existingIndex].id : Date.now(),
        date,
        packages,
        price,
        total: packages * price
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
    } finally {
      busy = false;
    }
  }

  async function editRecord(id) {
    const record = data.find(item => String(item.id) === String(id));
    if (!record) return;

    const packages = prompt("Брой пратки:", record.packages);
    if (packages === null) return;

    const price = prompt("Цена за пратка (€):", record.price);
    if (price === null) return;

    const count = Number(packages);
    const unitPrice = Number(price);

    if (!Number.isFinite(count) || count < 0 ||
        !Number.isFinite(unitPrice) || unitPrice < 0) {
      alert("Въведени са невалидни стойности.");
      return;
    }

    const previous = data.map(item => ({ ...item }));

    record.packages = count;
    record.price = unitPrice;
    record.total = count * unitPrice;

    try {
      await saveProfile();
      renderRecords();
      stats();
    } catch (error) {
      data = previous;
      alert("Грешка при запис: " + error.message);
      renderRecords();
    }
  }

  // ==========================================
  // RECORD LIST
  // ==========================================

  function renderRecords() {
    const container = $("records");
    if (!container) return;

    const sorted = [...data].sort((a, b) =>
      b.date.localeCompare(a.date)
    );

    $("recordCount").textContent = sorted.length;

    if (!sorted.length) {
      container.innerHTML = "<p>Все още няма записани отчети.</p>";
      return;
    }

    container.innerHTML = sorted.map(record => `
      <div class="record-row">
        <div>
          <strong>${escapeHTML(record.date)}</strong>
          <div>${record.packages} пратки × ${money(record.price)}</div>
        </div>
        <strong>${money(record.total)}</strong>
        <div class="record-actions">
          <button type="button" data-edit="${record.id}">Редакция</button>
          <button type="button" data-delete="${record.id}">Изтрий</button>
        </div>
      </div>
    `).join("");

    container.querySelectorAll("[data-edit]").forEach(button => {
      button.addEventListener("click", () => {
        editRecord(button.dataset.edit);
      });
    });

    container.querySelectorAll("[data-delete]").forEach(button => {
      button.addEventListener("click", () => {
        deleteRecord(button.dataset.delete);
      });
    });
  }

  // ==========================================
  // STATISTICS
  // ==========================================

  function stats() {
    const now = new Date();
    const year = now.getFullYear();
    const month = now.getMonth();

    const monthRecords = data.filter(record => {
      const date = new Date(record.date + "T12:00:00");
      return date.getFullYear() === year && date.getMonth() === month;
    });

    const monthTotal = monthRecords.reduce((sum, item) => sum + item.total, 0);
    const monthPackages = monthRecords.reduce((sum, item) => sum + item.packages, 0);

    $("monthHeading").textContent = now.toLocaleDateString("bg-BG", {
      month: "long",
      year: "numeric"
    });

    $("monthTotal").textContent = money(monthTotal);
    $("monthPackages").textContent = monthPackages;
    $("monthDays").textContent = monthRecords.length;

    // Current week: Monday to Sunday
    const monday = new Date(year, month, now.getDate());
    const day = (monday.getDay() + 6) % 7;
    monday.setDate(monday.getDate() - day);
    monday.setHours(0, 0, 0, 0);

    const sunday = new Date(monday);
    sunday.setDate(sunday.getDate() + 7);

    const weekRecords = data.filter(record => {
      const date = new Date(record.date + "T12:00:00");
      return date >= monday && date < sunday;
    });

    const weekTotal = weekRecords.reduce((sum, item) => sum + item.total, 0);
    const weekPackages = weekRecords.reduce((sum, item) => sum + item.packages, 0);

    $("weekTotal").textContent = money(weekTotal);
    $("weekMeta").textContent = `${weekPackages} пратки · ${weekRecords.length} работни дни`;

    $("weekRows").innerHTML = weekRecords.length
      ? weekRecords.map(item => `
          <div>${escapeHTML(item.date)} — ${money(item.total)}</div>
        `).join("")
      : "<p>Няма отчети за тази седмица.</p>";

    updateSelectedMonth();
  }

  function updateSelectedMonth() {
    const picker = $("monthPicker");
    if (!picker) return;

    const selected = picker.value || localDate().slice(0, 7);

    const records = data.filter(item => item.date.startsWith(selected));
    const total = records.reduce((sum, item) => sum + item.total, 0);
    const packages = records.reduce((sum, item) => sum + item.packages, 0);

    $("chosenTotal").textContent = money(total);
    $("chosenMeta").textContent = `${packages} пратки · ${records.length} работни дни`;

    $("monthRows").innerHTML = records.length
      ? records.sort((a, b) => b.date.localeCompare(a.date)).map(item => `
          <div>${escapeHTML(item.date)} — ${item.packages} пратки — ${money(item.total)}</div>
        `).join("")
      : "<p>Няма отчети за избрания месец.</p>";
  }

  // ==========================================
  // PRICE SETTINGS
  // ==========================================

  async function savePrice() {
    if (busy) return;

    const value = Number($("defaultPrice").value);

    if (!Number.isFinite(value) || value <= 0) {
      alert("Въведи валидна цена.");
      return;
    }

    const previous = standard;
    standard = value;

    try {
      await saveProfile();
      $("price").value = standard.toFixed(2);
      alert("Цената е запазена.");
    } catch (error) {
      standard = previous;
      alert("Грешка при запис: " + error.message);
    }
  }

  // ==========================================
  // CSV EXPORT
  // ==========================================

  function exportCSV() {
    const header = ["Дата", "Пратки", "Цена", "Общо"];
    const lines = [header.join(";")];

    data.forEach(item => {
      lines.push([
        item.date,
        item.packages,
        item.price.toFixed(2),
        item.total.toFixed(2)
      ].join(";"));
    });

    downloadFile(
      "\uFEFF" + lines.join("\n"),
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
    const file = event.target.files && event.target.files[0];
    if (!file) return;

    try {
      const content = await file.text();
      const backup = JSON.parse(content);

      if (!backup || !Array.isArray(backup.records)) {
        throw new Error("Невалиден архив.");
      }

      if (backup.tour && backup.tour !== activeTour) {
        throw new Error("Архивът е от друг тур номер.");
      }

      if (!confirm("Възстановяването ще замени текущите отчети. Продължаваме ли?")) {
        event.target.value = "";
        return;
      }

      const previousData = data;
      const previousPrice = standard;

      data = backup.records;
      standard = Number(backup.standardPrice) || 0.60;

      try {
        await saveProfile();
      } catch (error) {
        data = previousData;
        standard = previousPrice;
        throw error;
      }

      renderRecords();
      stats();
      alert("Архивът е възстановен успешно.");

    } catch (error) {
      alert("Грешка: " + error.message);
    } finally {
      event.target.value = "";
    }
  }

  // ==========================================
  // PDF / PRINT
  // ==========================================

  function exportPDF() {
    const rows = [...data]
      .sort((a, b) => a.date.localeCompare(b.date))
      .map(item => `
        <tr>
          <td>${escapeHTML(item.date)}</td>
          <td>${item.packages}</td>
          <td>${money(item.price)}</td>
          <td>${money(item.total)}</td>
        </tr>
      `).join("");

    const total = data.reduce((sum, item) => sum + item.total, 0);

    const printWindow = window.open("", "_blank");

    if (!printWindow) {
      alert("Разреши отварянето на прозорци, за да създадеш PDF.");
      return;
    }

    printWindow.document.write(`
      <!DOCTYPE html>
      <html lang="bg">
      <head>
        <meta charset="UTF-8">
        <title>Courier Tracker</title>
        <style>
          body { font-family: Arial, sans-serif; padding: 25px; color: #222; }
          h1 { margin-bottom: 5px; }
          table { width: 100%; border-collapse: collapse; margin-top: 20px; }
          th, td { border: 1px solid #ccc; padding: 9px; text-align: left; }
          th { background: #eee; }
          .total { margin-top: 20px; font-size: 20px; font-weight: bold; }
        </style>
      </head>
      <body>
        <h1>Courier Tracker</h1>
        <p>Тур номер: ${escapeHTML(activeTour)}</p>
        <table>
          <thead>
            <tr><th>Дата</th><th>Пратки</th><th>Цена</th><th>Общо</th></tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
        <div class="total">Общо: ${money(total)}</div>
        <script>
          window.onload = () => window.print();
        <\/script>
      </body>
      </html>
    `);

    printWindow.document.close();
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
