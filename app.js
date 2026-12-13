(() => {
  "use strict";

  // ==========================================
  // COURIER TRACKER
  // IndexedDB + AES-GCM encryption + i18n
  // ==========================================

  const APP_VERSION = "3.1";

  const DB_NAME = "CourierTrackerDB";
  const DB_VERSION = 1;
  const STORE_NAME = "profiles";
  const PBKDF2_ITERATIONS = 310000;
  const MIN_PASSWORD = 8;
  const DEFAULT_PRICE = 0.60;
  const LANG_KEY = "courierTrackerLang";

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
  // TRANSLATIONS
  // За нов език: добави обект тук, <option> в двата <select> и локал в LOCALES.
  // ==========================================

  const LOCALES = { bg: "bg-BG", en: "en-GB", de: "de-DE" };

  const I18N = {
    bg: {
      language: "Език",
      chooseLanguage: "Език на приложението",
      version: "Версия",
      appSubtitle: "ТВОЯТА КУРИЕРСКА СТАТИСТИКА",
      tabLogin: "Вход",
      tabRegister: "Регистрация",
      tourNumber: "Тур номер",
      tourPlaceholderLogin: "Въведи своя тур номер",
      tourExample: "Например 242",
      password: "Парола",
      passwordPlaceholder: "Въведи паролата",
      loginBtn: "ВЛЕЗ В ПРОФИЛА",
      createPassword: "Създай парола",
      minPlaceholder: "Минимум 8 символа",
      repeatPassword: "Повтори паролата",
      forgotWarn: "⚠️ Данните са криптирани с паролата ти. Ако я забравиш, не могат да бъдат възстановени.",
      registerBtn: "СЪЗДАЙ ПРОФИЛ",
      authNote: "Личните отчети се съхраняват криптирани на устройството. Запази резервно копие, за да не загубиш данните си.",
      activeProfile: "Активен профил",
      tourNo: "Тур № {0}",
      logout: "Изход",
      packagesThisMonth: "Пакета този месец",
      workDays: "Работни дни",
      addReport: "＋ Добави дневен отчет",
      date: "Дата",
      packagesDelivered: "Брой доставени пакети",
      packagesExample: "Например: 85",
      pricePerPackage: "Цена на пакет (€)",
      dailyIncome: "Дневен приход",
      saveReport: "Запази дневния отчет",
      tabHistory: "История",
      tabWeek: "Седмица",
      tabMonth: "Месец",
      tabSettings: "Настройки",
      historyByDate: "История по дати",
      recordsCount: "{0} записа",
      currentWeek: "Текуща седмица",
      monthlyStats: "Месечна статистика",
      chooseMonth: "Избери месец",
      standardPrice: "Стандартна цена",
      saveStdPrice: "Запази стандартната цена",
      exportArchive: "Експорт и архив",
      exportHint: "CSV файлът се отваря в Excel. PDF се създава чрез менюто за печат. JSON архивът не е криптиран — пази го на сигурно място.",
      csvBtn: "↓ Експорт за Excel (CSV)",
      pdfBtn: "↓ Създай PDF / Печат",
      backupBtn: "↓ Архив на данните (JSON)",
      restoreLabel: "Възстанови архив (JSON)",
      deviceData: "Данни на устройството",
      deviceHint: "Отчетите се пазят криптирани в браузъра на това устройство. Прави периодични резервни копия. Забравена парола = загубени данни.",
      // динамични
      noReports: "Все още няма записани отчети.",
      noWeek: "Няма отчети за тази седмица.",
      noMonth: "Няма отчети за избрания месец.",
      packagesTimes: "{0} пакета × {1}",
      packagesOnly: "{0} пакета",
      weekMeta: "{0} пакета · {1} работни дни",
      edit: "Редакция",
      del: "Изтрий",
      // грешки и съобщения
      errUnsupported: "Устройството не поддържа необходимото криптиране или хранилище.",
      errFillAll: "Попълни всички полета.",
      errPasswordShort: "Паролата трябва да е поне {0} символа.",
      errPasswordMatch: "Паролите не съвпадат.",
      errTourExists: "Вече има профил с този тур номер.",
      errRegister: "Грешка при регистрация.",
      errLoginFill: "Въведи тур номер и парола.",
      errNoProfile: "Няма профил с този тур номер. Създай го от „Регистрация“.",
      errBadVersion: "Профилът е от неподдържана версия.",
      errWrongPassword: "Грешна парола.",
      errLogin: "Грешка при вход.",
      errNoActive: "Няма активен профил.",
      errNoDate: "Избери дата.",
      errPackages: "Въведи валиден брой пакети.",
      errWrite: "Грешка при запис.",
      errDelete: "Грешка при изтриване: {0}",
      errSave: "Грешка при запис: {0}",
      errInvalidValues: "Въведени са невалидни стойности.",
      errInvalidPrice: "Въведи валидна цена.",
      errBadJson: "Файлът не е валиден JSON.",
      errBadArchive: "Невалиден архив.",
      errOtherTour: "Архивът е от друг тур номер.",
      errNoValid: "В архива няма валидни отчети.",
      errGeneric: "Грешка: {0}",
      reportSaved: "Отчетът е записан успешно.",
      priceSaved: "Цената е запазена.",
      restored: "Архивът е възстановен успешно.",
      confirmReplace: "Вече има отчет за {0} ({1} пакета). Да го заменя ли?",
      confirmDelete: "Сигурен ли си, че искаш да изтриеш този отчет?",
      confirmRestore: "Ще бъдат възстановени {0} отчета{1}. Текущите отчети ще бъдат заменени. Продължаваме ли?",
      skippedNote: " ({0} невалидни/дублирани са пропуснати)",
      promptPackages: "Брой пакети:",
      promptPrice: "Цена за пакет (€):",
      // експорт
      csvHeader: ["Дата", "Пакети", "Цена", "Общо"],
      printTour: "Тур номер: {0}",
      printTotal: "Общо: {0}"
    },

    en: {
      language: "Language",
      chooseLanguage: "App language",
      version: "Version",
      appSubtitle: "YOUR COURIER STATISTICS",
      tabLogin: "Log in",
      tabRegister: "Register",
      tourNumber: "Tour number",
      tourPlaceholderLogin: "Enter your tour number",
      tourExample: "For example 242",
      password: "Password",
      passwordPlaceholder: "Enter your password",
      loginBtn: "LOG IN",
      createPassword: "Create a password",
      minPlaceholder: "At least 8 characters",
      repeatPassword: "Repeat password",
      forgotWarn: "⚠️ Your data is encrypted with your password. If you forget it, the data cannot be recovered.",
      registerBtn: "CREATE PROFILE",
      authNote: "Your reports are stored encrypted on this device. Keep a backup so you don't lose your data.",
      activeProfile: "Active profile",
      tourNo: "Tour No. {0}",
      logout: "Log out",
      packagesThisMonth: "Packages this month",
      workDays: "Working days",
      addReport: "＋ Add daily report",
      date: "Date",
      packagesDelivered: "Packages delivered",
      packagesExample: "For example: 85",
      pricePerPackage: "Price per package (€)",
      dailyIncome: "Daily income",
      saveReport: "Save daily report",
      tabHistory: "History",
      tabWeek: "Week",
      tabMonth: "Month",
      tabSettings: "Settings",
      historyByDate: "History by date",
      recordsCount: "{0} records",
      currentWeek: "Current week",
      monthlyStats: "Monthly statistics",
      chooseMonth: "Choose month",
      standardPrice: "Default price",
      saveStdPrice: "Save default price",
      exportArchive: "Export and backup",
      exportHint: "The CSV file opens in Excel. PDF is created via the print menu. The JSON backup is not encrypted — keep it somewhere safe.",
      csvBtn: "↓ Export for Excel (CSV)",
      pdfBtn: "↓ Create PDF / Print",
      backupBtn: "↓ Data backup (JSON)",
      restoreLabel: "Restore backup (JSON)",
      deviceData: "Data on this device",
      deviceHint: "Reports are stored encrypted in this device's browser. Make regular backups. Forgotten password = lost data.",
      noReports: "No reports saved yet.",
      noWeek: "No reports for this week.",
      noMonth: "No reports for the selected month.",
      packagesTimes: "{0} packages × {1}",
      packagesOnly: "{0} packages",
      weekMeta: "{0} packages · {1} working days",
      edit: "Edit",
      del: "Delete",
      errUnsupported: "This device does not support the required encryption or storage.",
      errFillAll: "Fill in all fields.",
      errPasswordShort: "The password must be at least {0} characters.",
      errPasswordMatch: "The passwords do not match.",
      errTourExists: "A profile with this tour number already exists.",
      errRegister: "Registration error.",
      errLoginFill: "Enter your tour number and password.",
      errNoProfile: "No profile with this tour number. Create one under “Register”.",
      errBadVersion: "This profile is from an unsupported version.",
      errWrongPassword: "Wrong password.",
      errLogin: "Login error.",
      errNoActive: "No active profile.",
      errNoDate: "Choose a date.",
      errPackages: "Enter a valid number of packages.",
      errWrite: "Error while saving.",
      errDelete: "Error while deleting: {0}",
      errSave: "Error while saving: {0}",
      errInvalidValues: "Invalid values entered.",
      errInvalidPrice: "Enter a valid price.",
      errBadJson: "The file is not valid JSON.",
      errBadArchive: "Invalid backup.",
      errOtherTour: "This backup belongs to a different tour number.",
      errNoValid: "The backup contains no valid reports.",
      errGeneric: "Error: {0}",
      reportSaved: "Report saved successfully.",
      priceSaved: "Price saved.",
      restored: "Backup restored successfully.",
      confirmReplace: "A report for {0} already exists ({1} packages). Replace it?",
      confirmDelete: "Are you sure you want to delete this report?",
      confirmRestore: "{0} reports will be restored{1}. Current reports will be replaced. Continue?",
      skippedNote: " ({0} invalid/duplicate skipped)",
      promptPackages: "Number of packages:",
      promptPrice: "Price per package (€):",
      csvHeader: ["Date", "Packages", "Price", "Total"],
      printTour: "Tour number: {0}",
      printTotal: "Total: {0}"
    },

    de: {
      language: "Sprache",
      chooseLanguage: "App-Sprache",
      version: "Version",
      appSubtitle: "DEINE KURIER-STATISTIK",
      tabLogin: "Anmelden",
      tabRegister: "Registrieren",
      tourNumber: "Tournummer",
      tourPlaceholderLogin: "Tournummer eingeben",
      tourExample: "Zum Beispiel 242",
      password: "Passwort",
      passwordPlaceholder: "Passwort eingeben",
      loginBtn: "ANMELDEN",
      createPassword: "Passwort erstellen",
      minPlaceholder: "Mindestens 8 Zeichen",
      repeatPassword: "Passwort wiederholen",
      forgotWarn: "⚠️ Deine Daten sind mit deinem Passwort verschlüsselt. Wenn du es vergisst, können sie nicht wiederhergestellt werden.",
      registerBtn: "PROFIL ERSTELLEN",
      authNote: "Deine Berichte werden verschlüsselt auf diesem Gerät gespeichert. Erstelle eine Sicherung, damit keine Daten verloren gehen.",
      activeProfile: "Aktives Profil",
      tourNo: "Tour-Nr. {0}",
      logout: "Abmelden",
      packagesThisMonth: "Pakete diesen Monat",
      workDays: "Arbeitstage",
      addReport: "＋ Tagesbericht hinzufügen",
      date: "Datum",
      packagesDelivered: "Zugestellte Pakete",
      packagesExample: "Zum Beispiel: 85",
      pricePerPackage: "Preis pro Paket (€)",
      dailyIncome: "Tageseinnahmen",
      saveReport: "Tagesbericht speichern",
      tabHistory: "Verlauf",
      tabWeek: "Woche",
      tabMonth: "Monat",
      tabSettings: "Einstellungen",
      historyByDate: "Verlauf nach Datum",
      recordsCount: "{0} Einträge",
      currentWeek: "Aktuelle Woche",
      monthlyStats: "Monatsstatistik",
      chooseMonth: "Monat wählen",
      standardPrice: "Standardpreis",
      saveStdPrice: "Standardpreis speichern",
      exportArchive: "Export und Sicherung",
      exportHint: "Die CSV-Datei lässt sich in Excel öffnen. PDF wird über das Druckmenü erstellt. Die JSON-Sicherung ist nicht verschlüsselt — bewahre sie sicher auf.",
      csvBtn: "↓ Export für Excel (CSV)",
      pdfBtn: "↓ PDF erstellen / Drucken",
      backupBtn: "↓ Datensicherung (JSON)",
      restoreLabel: "Sicherung wiederherstellen (JSON)",
      deviceData: "Daten auf dem Gerät",
      deviceHint: "Berichte werden verschlüsselt im Browser dieses Geräts gespeichert. Erstelle regelmäßig Sicherungen. Passwort vergessen = Daten verloren.",
      noReports: "Noch keine Berichte gespeichert.",
      noWeek: "Keine Berichte für diese Woche.",
      noMonth: "Keine Berichte für den gewählten Monat.",
      packagesTimes: "{0} Pakete × {1}",
      packagesOnly: "{0} Pakete",
      weekMeta: "{0} Pakete · {1} Arbeitstage",
      edit: "Bearbeiten",
      del: "Löschen",
      errUnsupported: "Dieses Gerät unterstützt die nötige Verschlüsselung oder Speicherung nicht.",
      errFillAll: "Bitte alle Felder ausfüllen.",
      errPasswordShort: "Das Passwort muss mindestens {0} Zeichen lang sein.",
      errPasswordMatch: "Die Passwörter stimmen nicht überein.",
      errTourExists: "Für diese Tournummer gibt es bereits ein Profil.",
      errRegister: "Fehler bei der Registrierung.",
      errLoginFill: "Tournummer und Passwort eingeben.",
      errNoProfile: "Kein Profil mit dieser Tournummer. Erstelle eines unter „Registrieren“.",
      errBadVersion: "Das Profil stammt aus einer nicht unterstützten Version.",
      errWrongPassword: "Falsches Passwort.",
      errLogin: "Fehler bei der Anmeldung.",
      errNoActive: "Kein aktives Profil.",
      errNoDate: "Datum wählen.",
      errPackages: "Gültige Paketanzahl eingeben.",
      errWrite: "Fehler beim Speichern.",
      errDelete: "Fehler beim Löschen: {0}",
      errSave: "Fehler beim Speichern: {0}",
      errInvalidValues: "Ungültige Werte eingegeben.",
      errInvalidPrice: "Gültigen Preis eingeben.",
      errBadJson: "Die Datei ist kein gültiges JSON.",
      errBadArchive: "Ungültige Sicherung.",
      errOtherTour: "Die Sicherung gehört zu einer anderen Tournummer.",
      errNoValid: "Die Sicherung enthält keine gültigen Berichte.",
      errGeneric: "Fehler: {0}",
      reportSaved: "Bericht erfolgreich gespeichert.",
      priceSaved: "Preis gespeichert.",
      restored: "Sicherung erfolgreich wiederhergestellt.",
      confirmReplace: "Für {0} gibt es bereits einen Bericht ({1} Pakete). Ersetzen?",
      confirmDelete: "Möchtest du diesen Bericht wirklich löschen?",
      confirmRestore: "{0} Berichte werden wiederhergestellt{1}. Die aktuellen Berichte werden ersetzt. Fortfahren?",
      skippedNote: " ({0} ungültige/doppelte übersprungen)",
      promptPackages: "Anzahl Pakete:",
      promptPrice: "Preis pro Paket (€):",
      csvHeader: ["Datum", "Pakete", "Preis", "Gesamt"],
      printTour: "Tournummer: {0}",
      printTotal: "Gesamt: {0}"
    }
  };

  let lang = "bg";

  function detectLanguage() {
    try {
      const saved = localStorage.getItem(LANG_KEY);
      if (saved && I18N[saved]) return saved;
    } catch { /* localStorage може да е недостъпен */ }

    const browser = (navigator.language || "bg").slice(0, 2).toLowerCase();
    return I18N[browser] ? browser : "bg";
  }

  function t(key, ...args) {
    const value = (I18N[lang] && I18N[lang][key] !== undefined)
      ? I18N[lang][key]
      : (I18N.bg[key] !== undefined ? I18N.bg[key] : key);

    if (typeof value !== "string") return value;

    return value.replace(/\{(\d+)\}/g, (_, i) =>
      args[i] !== undefined ? args[i] : ""
    );
  }

  function locale() {
    return LOCALES[lang] || "bg-BG";
  }

  function applyTranslations() {
    document.documentElement.lang = lang;

    document.querySelectorAll("[data-i18n]").forEach(el => {
      el.textContent = t(el.dataset.i18n);
    });

    document.querySelectorAll("[data-i18n-placeholder]").forEach(el => {
      el.placeholder = t(el.dataset.i18nPlaceholder);
    });

    $("langAuth").value = lang;
    $("langSettings").value = lang;

    const versionText = `${t("version")} ${APP_VERSION}`;
    $("authVersion").textContent = `Courier Tracker · ${versionText}`;
    $("appVersion").textContent = `Courier Tracker · ${versionText}`;

    // Динамично съдържание
    $("authMessage").textContent = "";
    $("message").textContent = "";

    if (activeTour) {
      $("activeTour").textContent = t("tourNo", activeTour);
      stats();
      renderRecords();
      calculate();
    } else {
      $("activeTour").textContent = "—";
    }
  }

  function setLanguage(newLang) {
    if (!I18N[newLang]) return;
    lang = newLang;

    try {
      localStorage.setItem(LANG_KEY, lang);
    } catch { /* игнорирай */ }

    applyTranslations();
  }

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
    return new Intl.NumberFormat(locale(), {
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
        reject(new Error(t("errUnsupported")));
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
        reject(tx.error || new Error(t("errWrite")));
      };

      tx.onabort = () => {
        db.close();
        reject(tx.error || new Error(t("errWrite")));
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
      throw new Error(t("errNoActive"));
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

    $("activeTour").textContent = t("tourNo", activeTour);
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
    $("recordCount").textContent = t("recordsCount", 0);
    $("dailyTotal").textContent = money(0);
    $("packages").value = "";
    $("message").textContent = "";
    $("activeTour").textContent = "—";
  }

  async function register(event) {
    event.preventDefault();

    if (busy) return;
    busy = true;
    $("authMessage").textContent = "";

    try {
      if (!window.crypto || !crypto.subtle || !window.indexedDB) {
        throw new Error(t("errUnsupported"));
      }

      const tour = $("registerTour").value.trim();
      const password = $("registerPassword").value;
      const confirmPassword = $("registerConfirm").value;

      if (!tour || !password) {
        throw new Error(t("errFillAll"));
      }

      if (password.length < MIN_PASSWORD) {
        throw new Error(t("errPasswordShort", MIN_PASSWORD));
      }

      if (password !== confirmPassword) {
        throw new Error(t("errPasswordMatch"));
      }

      const existing = await dbGet(tour);

      if (existing) {
        throw new Error(t("errTourExists"));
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
      $("authMessage").textContent = error.message || t("errRegister");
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
        throw new Error(t("errUnsupported"));
      }

      const tour = $("loginTour").value.trim();
      const password = $("loginPassword").value;

      if (!tour || !password) {
        throw new Error(t("errLoginFill"));
      }

      const profile = await dbGet(tour);

      if (!profile) {
        throw new Error(t("errNoProfile"));
      }

      if (profile.version !== 3 || !profile.salt) {
        throw new Error(t("errBadVersion"));
      }

      const salt = base64ToBytes(profile.salt);
      const key = await deriveKey(password, salt);

      let payload;

      try {
        payload = await decryptPayload(key, profile);
      } catch {
        throw new Error(t("errWrongPassword"));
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
      $("authMessage").textContent = error.message || t("errLogin");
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
        throw new Error(t("errNoDate"));
      }

      if (packages <= 0) {
        throw new Error(t("errPackages"));
      }

      const existingIndex = data.findIndex(item => item.date === date);

      if (existingIndex >= 0) {
        const ok = confirm(t("confirmReplace", date, data[existingIndex].packages));

        if (!ok) {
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

      $("message").textContent = t("reportSaved");
      $("packages").value = "";

      renderRecords();
      stats();
      calculate();

    } catch (error) {
      data = previous;
      $("message").textContent = error.message || t("errWrite");
      renderRecords();
      stats();
    } finally {
      busy = false;
    }
  }

  async function deleteRecord(id) {
    if (busy) return;

    if (!confirm(t("confirmDelete"))) {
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
      alert(t("errDelete", error.message));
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

    const packagesText = prompt(t("promptPackages"), record.packages);
    if (packagesText === null) return;

    const priceText = prompt(t("promptPrice"), String(record.price).replace(".", ","));
    if (priceText === null) return;

    const count = parseNum(packagesText);
    const unitPrice = parseNum(priceText);

    if (!Number.isFinite(count) || count < 0 ||
        !Number.isFinite(unitPrice) || unitPrice < 0) {
      alert(t("errInvalidValues"));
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
      alert(t("errSave", error.message));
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

    $("recordCount").textContent = t("recordsCount", sorted.length);

    if (!sorted.length) {
      container.innerHTML = `<div class="empty">${escapeHTML(t("noReports"))}</div>`;
      return;
    }

    container.innerHTML = sorted.map(record => `
      <div class="entry">
        <div>
          <strong>${escapeHTML(record.date)}</strong>
          <small>${escapeHTML(t("packagesTimes", record.packages, money(record.price)))}</small>
          <div class="actions">
            <button type="button" data-edit="${escapeHTML(record.id)}">${escapeHTML(t("edit"))}</button>
            <button type="button" class="danger" data-delete="${escapeHTML(record.id)}">${escapeHTML(t("del"))}</button>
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
          <small>${escapeHTML(t("packagesOnly", item.packages))}</small>
        </div>
        <strong>${money(item.total)}</strong>
      </div>
    `;
  }

  function stats() {
    const now = new Date();
    const monthKey = localDate(now).slice(0, 7);

    const monthRecords = data.filter(record => record.date.startsWith(monthKey));

    $("monthHeading").textContent = now.toLocaleDateString(locale(), {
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
      t("weekMeta", sum(weekRecords, "packages"), weekRecords.length);

    $("weekRows").innerHTML = weekRecords.length
      ? weekRecords.map(rowHTML).join("")
      : `<div class="empty">${escapeHTML(t("noWeek"))}</div>`;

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
      t("weekMeta", sum(records, "packages"), records.length);

    $("monthRows").innerHTML = records.length
      ? records.map(rowHTML).join("")
      : `<div class="empty">${escapeHTML(t("noMonth"))}</div>`;
  }

  // ==========================================
  // PRICE SETTINGS
  // ==========================================

  async function savePrice() {
    if (busy) return;

    const value = parseNum($("defaultPrice").value);

    if (!Number.isFinite(value) || value <= 0) {
      alert(t("errInvalidPrice"));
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
      alert(t("priceSaved"));
    } catch (error) {
      standard = previous;
      alert(t("errSave", error.message));
    } finally {
      busy = false;
    }
  }

  // ==========================================
  // CSV EXPORT
  // ==========================================

  const csvNumber = value => Number(value).toFixed(2).replace(".", ",");

  function exportCSV() {
    const lines = [t("csvHeader").join(";")];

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
      app: APP_VERSION,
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
        throw new Error(t("errBadJson"));
      }

      if (!backup || !Array.isArray(backup.records)) {
        throw new Error(t("errBadArchive"));
      }

      if (backup.tour && String(backup.tour) !== String(activeTour)) {
        throw new Error(t("errOtherTour"));
      }

      const restored = normalizeRecords(backup.records);

      if (backup.records.length && !restored.length) {
        throw new Error(t("errNoValid"));
      }

      const skipped = backup.records.length - restored.length;

      const ok = confirm(
        t("confirmRestore", restored.length, skipped > 0 ? t("skippedNote", skipped) : "")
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
      alert(t("restored"));

    } catch (error) {
      alert(t("errGeneric", error.message));
    } finally {
      input.value = "";
      busy = false;
    }
  }

  // ==========================================
  // PDF / PRINT (в същата страница)
  // ==========================================

  function exportPDF() {
    const head = t("csvHeader");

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
      <p>${escapeHTML(t("printTour", activeTour))}</p>
      <table>
        <thead>
          <tr>${head.map(h => `<th>${escapeHTML(h)}</th>`).join("")}</tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
      <div class="total">${escapeHTML(t("printTotal", money(total)))}</div>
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

  document.querySelectorAll(".lang-select").forEach(select => {
    select.addEventListener("change", () => setLanguage(select.value));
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

  lang = detectLanguage();
  showAuth("login");
  applyTranslations();

})();
