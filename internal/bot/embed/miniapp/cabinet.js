"use strict";
const tg = window.Telegram?.WebApp;
tg?.ready();
tg?.expand();
function syncTheme() {
  if (tg?.colorScheme && document.documentElement)
    document.documentElement.dataset.theme = tg.colorScheme;
}
syncTheme();
tg?.onEvent?.("themeChanged", syncTheme);
const app = document.querySelector("#app"),
  dialog = document.querySelector("#dialog"),
  nav = document.querySelector("#nav");
const selfMode =
  location.pathname === "/member" ||
  document.body?.dataset.cabinet === "member";
let viewVersion = 0;
let currentPerson = null,
  currentTab = "overview",
  memberCache = [],
  subscription = null,
  subscriptionRequest = null,
  subscriptionOwner = null,
  noticeTimer,
  refreshTimer;
const notificationKeys = ["credentials", "access", "quota", "availability"];
let notificationDirty = false;
let notificationBusy = false;
let notificationLoaded = false;
const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
async function api(path, method = "GET", body) {
  const changesState = method !== "GET";
  const actionId = changesState
    ? globalThis.crypto?.randomUUID?.() || `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`
    : null;
  const headers = {
    "X-Telegram-Init-Data": tg?.initData || "",
    "Content-Type": "application/json",
  };
  if (actionId) headers["X-Ultra-Action-ID"] = actionId;
  const r = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
    signal: globalThis.AbortSignal?.timeout?.(25000),
  }).catch((error) => {
    if (error.name === "TimeoutError") {
      const timeout = new Error(changesState
        ? "Ответ не получен вовремя. Результат действия неизвестен."
        : "Сервер долго отвечает. Повторите загрузку.");
      timeout.resultUnknown = changesState;
      timeout.actionId = actionId;
      throw timeout;
    }
    if (changesState) {
      const unknown = new Error("Связь прервалась до подтверждения. Результат действия неизвестен.");
      unknown.resultUnknown = true;
      unknown.actionId = actionId;
      throw unknown;
    }
    throw error;
  });
  if (!r.ok) {
    const e = new Error(
      r.status === 401
        ? "Откройте кабинет заново из личного чата с ботом."
        : r.status === 403
          ? "Для этого действия нет доступа."
          : r.status === 409
            ? "Состояние изменилось. Обновите экран и повторите действие."
            : "Операция временно недоступна. Попробуйте ещё раз.",
    );
    e.status = r.status;
    e.actionId = actionId;
    if (changesState && (r.status === 408 || r.status >= 500)) {
      e.resultUnknown = true;
      e.message = "Сервер не подтвердил результат. Возможно, действие уже выполнено.";
    }
    if (path.startsWith("/api/cloud/")) {
      try {
        const detail = await r.json();
        if (typeof detail.message === "string" && detail.message.length < 700)
          e.message = detail.message;
      } catch {}
    }
    throw e;
  }
  if (r.status === 204) return null;
  if (!changesState) return r.json();
  try {
    return await r.json();
  } catch (error) {
    const unknown = new Error("Ответ не удалось прочитать. Результат действия неизвестен.");
    unknown.resultUnknown = true;
    unknown.actionId = actionId;
    throw unknown;
  }
}
function notice(t) {
  const n = document.querySelector("#notice");
  n.textContent = t;
  n.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => (n.hidden = true), 5000);
}
function showActionError(error, dialogError) {
  const message = error.resultUnknown
    ? `${error.message} Не повторяйте действие, пока не проверите состояние.${error.actionId ? ` Код обращения: ${error.actionId}.` : ""}`
    : error.message;
  const target = dialogError || document.querySelector("#notice");
  if (error.resultUnknown) {
    target.innerHTML = `${esc(message)} <button class="notice-refresh" type="button">Обновить состояние</button>`;
    target.hidden = false;
    target.querySelector("button").onclick = () => location.reload();
    if (!dialogError) {
      clearTimeout(noticeTimer);
      noticeTimer = setTimeout(() => (target.hidden = true), 15000);
    }
    return;
  }
  if (dialogError) {
    dialogError.textContent = message;
    dialogError.hidden = false;
  } else notice(message);
}
let unknownActions = [];
let pageHidden = false;
const unknownWarning = document.createElement("div");
unknownWarning.id = "unknown-actions";
unknownWarning.setAttribute("role", "alert");
unknownWarning.hidden = true;
document.querySelector("#notice").insertAdjacentElement("afterend", unknownWarning);
function renderUnknownActions() {
  if (pageHidden) return;
  unknownWarning.hidden = unknownActions.length === 0;
  if (!unknownActions.length) {
    unknownWarning.innerHTML = "";
    return;
  }
  const ids = unknownActions.filter(Boolean);
  unknownWarning.innerHTML = `<p>Результат действия неизвестен (${unknownActions.length}). Не повторяйте действие, пока не проверите состояние.${ids.length ? ` Коды обращения: ${esc(ids.join(", "))}.` : ""}</p><button type="button" data-refresh>Обновить состояние</button><button type="button" data-ack>Я проверил — обновить состояние</button>`;
  unknownWarning.querySelector("[data-refresh]").onclick = () => location.reload();
  unknownWarning.querySelector("[data-ack]").onclick = () => location.reload();
}
function reportUnknown(error) {
  const actionId = typeof error.actionId === "string" && /^[A-Za-z0-9-]{1,100}$/.test(error.actionId) ? error.actionId : null;
  unknownActions.push(actionId);
  renderUnknownActions();
}
function button(id, fn, disabledAfter = () => false) {
  const el = document.getElementById(id);
  if (el)
    el.onclick = async () => {
      if (el.disabled) return;
      const hideVersion = pageHideVersion;
      const dialogVersion = modalVersion;
      const version = viewVersion;
      const startedInDialog = dialog.open && dialog.contains(el);
      const label = typeof el.textContent === "string" ? el.textContent : "";
      let outcomeUnknown = false;
      el.disabled = true;
      el.setAttribute("aria-busy", "true");
      if (label.trim()) el.textContent = "Выполняется…";
      try {
        await fn();
      } catch (e) {
        outcomeUnknown = e.resultUnknown === true;
        if (outcomeUnknown) {
          reportUnknown(e);
          return;
        }
        if (hideVersion !== pageHideVersion || version !== viewVersion) return;
        if (startedInDialog && dialog.open && dialogVersion === modalVersion && dialog.contains(el)) {
          const error = document.getElementById("dialog-error");
          showActionError(e, error);
        } else if (dialogVersion === modalVersion && !startedInDialog && !dialog.open) showActionError(e);
      } finally {
        el.removeAttribute?.("aria-busy");
        if (el.isConnected !== false && !outcomeUnknown) {
          el.textContent = label;
          el.disabled = disabledAfter();
        } else if (el.isConnected !== false && outcomeUnknown) {
          el.textContent = "Проверьте результат";
        }
      }
    };
}
let modalVersion = 0;
let pageHideVersion = 0;
function modal(html) {
  modalVersion++;
  document.querySelector("#notice").insertAdjacentElement("afterend", unknownWarning);
  dialog.innerHTML =
    '<p id="dialog-error" class="bad" role="alert" hidden></p>' +
    html +
    '<button class="btn secondary" id="close-dialog">Закрыть</button>';
  dialog.appendChild(unknownWarning);
  document.querySelector("#close-dialog").onclick = () => dialog.close();
  dialog.showModal();
}
function confirm(title, text, label, action) {
  modal(
    `<h2>${esc(title)}</h2><p>${esc(text)}</p><button id="confirm-action" class="btn danger">${esc(label)}</button>`,
  );
  button("confirm-action", async () => {
    const control = document.getElementById("confirm-action");
    const dialogVersion = modalVersion;
    control.textContent = "Отправляем…";
    document.getElementById("dialog-error").hidden = true;
    try {
      await action();
      if (dialog.open && dialogVersion === modalVersion && document.getElementById("confirm-action") === control)
        dialog.close();
    } finally {
      control.textContent = label;
    }
  });
}
async function copy(text) {
  const hideVersion = pageHideVersion, dialogVersion = modalVersion, version = viewVersion;
  const wasOpen = dialog.open;
  const current = () => hideVersion === pageHideVersion && dialogVersion === modalVersion && version === viewVersion && (!wasOpen || dialog.open);
  try {
    await navigator.clipboard.writeText(text);
    if (!current()) return false;
    notice("Ссылка скопирована");
  } catch {
    if (!current()) return false;
    modal(`<h2>Скопируйте ссылку</h2><p class="secret">${esc(text)}</p>`);
  }
  return true;
}
function openExternal(url) {
  const u = new URL(url);
  if (u.protocol !== "https:") throw new Error("Некорректная ссылка");
  if (tg?.openLink) tg.openLink(u.href);
  else window.open(u.href, "_blank", "noopener,noreferrer");
}
function selectTab(name) {
  currentTab = name;
  location.hash = name;
  window.scrollTo?.(0, 0);
  nav.querySelectorAll("button").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === name);
    b.setAttribute("aria-current", b.dataset.tab === name ? "page" : "false");
  });
}
function status(m) {
  if (m.pending)
    return `<span class="badge wait">${m.active ? "Разрешаем доступ" : "Отзываем доступ"} · применяется</span>`;
  if (!m.active) return '<span class="badge bad">Доступ отозван</span>';
  if (m.subscription_reissue?.status === "pending")
    return '<span class="badge wait">Перевыпуск выполняется</span>';
  if (m.subscription_reissue?.status === "failed")
    return '<span class="badge bad">Перевыпуск не выполнен</span>';
  if (m.subscription_reissue?.status === "succeeded")
    return '<span class="badge good">Подписка перевыпущена</span>';
  return '<span class="badge good">Доступ разрешён</span>';
}
function usage(m, now = Date.now()) {
  if (!m.last_traffic_at) return "Трафик ещё не зафиксирован";
  const at = Date.parse(m.last_traffic_at);
  if (!Number.isFinite(at) || at > now + 30000) return "Активность неизвестна";
  const minutes = Math.max(0, Math.floor((now - at) / 60000));
  if (minutes < 2 && m.active && !m.pending) return "Трафик за последние 2 мин";
  if (minutes < 1) return "Последний трафик: менее минуты назад";
  if (minutes < 60) return `Без трафика ${minutes} мин`;
  if (minutes < 1440) return `Без трафика ${Math.floor(minutes / 60)} ч`;
  return `Без трафика ${Math.floor(minutes / 1440)} дн`;
}
function recentlyUsed(m) {
  return (
    m.active &&
    !m.pending &&
    m.last_traffic_at &&
    Date.now() - Date.parse(m.last_traffic_at) >= 0 &&
    Date.now() - Date.parse(m.last_traffic_at) < 120000
  );
}
async function self() {
  const version = ++viewVersion;
  notificationDirty = false;
  notificationBusy = false;
  notificationLoaded = false;
  clearTimeout(refreshTimer);
  const data = await api("/api/self");
  if (version !== viewVersion) return;
  document.querySelector("#switch").hidden = !data.is_admin;
  if (!data.registered) {
    app.innerHTML =
      '<h1>Мой VPN</h1><div class="card"><h2>Личного доступа пока нет</h2><p>Для регистрации нужна ссылка из разрешённой группы или именное приглашение.</p>' +
      (data.is_admin
        ? '<a class="btn" href="/#invites">Выдать именное приглашение</a><p class="muted">Администратор может пригласить свой Telegram-аккаунт.</p>'
        : "") +
      "</div>";
    return;
  }
  const m = data.member;
  if (subscriptionOwner !== m.uuid) {
    subscription = null;
    subscriptionRequest = null;
    subscriptionOwner = m.uuid;
  }
  const ready = m.active && !m.pending;
  app.innerHTML = `<div class="page-heading"><div><p class="eyebrow">ЛИЧНЫЙ КАБИНЕТ</p><h1>Доступ и устройства</h1><p class="muted">Состояние подписки, маршруты и расход трафика</p></div></div><div class="member-grid"><div class="card connect-card">${status(m)}<p class="muted">${esc(usage(m))}</p><h2 class="connect-title">${ready ? "Подключитесь через Happ" : m.pending ? "Подтверждаем изменение на сервере" : "Доступ приостановлен"}</h2><p class="muted">${ready ? "Добавьте подписку один раз. Затем включайте VPN в Happ." : m.pending ? "Повторная регистрация не нужна. Дождитесь подтверждения применения." : "Обратитесь к администратору. Новое приглашение не восстановит доступ."}</p>${ready ? '<button class="btn" id="connect">Подключить Happ</button><button class="btn secondary" id="copy-sub">Скопировать подписку</button><small>Не передавайте ссылку другим: она открывает доступ к VPN.</small>' : ""}</div>${ready ? '<div class="card route-card" id="locations">Загружаем локации…</div>' : ""}</div><section class="card notifications-card" id="notifications-card" aria-labelledby="notifications-title"><h2 id="notifications-title">Уведомления в Telegram</h2><p class="muted">Все категории можно отключить. Настройки не отправляют прошлые события.</p><div class="notification-options">${notificationKeys.map((key) => `<label class="notification-option" for="notify-${key}"><input type="checkbox" id="notify-${key}" aria-describedby="notify-help-${key}" disabled><span><strong>${{ credentials: "Данные подключения", access: "Доступ к VPN", quota: "Лимит трафика", availability: "Сбои VPN" }[key]}</strong><small id="notify-help-${key}">${{ credentials: "Администратор или система меняют ключ или подписку.", access: "Доступ отключён или возвращён.", quota: "Квота фактически блокирует VPN или блокировка снята.", availability: "VPN недоступен 5 минут или связь восстановилась и работает 2 минуты." }[key]}</small></span></label>`).join("")}</div><p id="notifications-error" class="bad" role="alert" hidden></p><p id="notifications-status" class="muted" role="status" aria-live="polite">Загружаем настройки…</p><button class="btn secondary" id="retry-notifications" hidden>Повторить загрузку настроек</button><button class="btn secondary" id="save-notifications" disabled>Сохранить настройки</button></section><section id="self-traffic" aria-live="polite">Загружаем статистику…</section><button class="btn secondary" id="refresh-self-traffic">Обновить статистику</button><div class="help-grid"><button class="btn secondary" id="instructions">Как подключить устройство</button><button class="btn secondary" id="help">Не получается подключиться</button></div>`;
  loadNotifications(version);
  button("instructions", instructions);
  button("help", () =>
    modal(
      "<h2>Проверка подключения</h2><p>Откройте Happ, обновите подписку и включите VPN. При необходимости выберите другой профиль.</p><p>Если ошибка осталась, сообщите администратору устройство, сеть и время ошибки. Не отправляйте подписку, QR-код или ключ.</p>",
    ),
  );
  async function getSubscription() {
    if (!subscriptionRequest) {
      const hideVersion = pageHideVersion;
      const current = () => hideVersion === pageHideVersion && version === viewVersion;
      const request = (async () => {
        if (subscription) {
          const state = await api("/api/self");
          if (!current()) return null;
          const owner = state.member;
          if (!state.registered || !owner?.active || owner.pending) {
            subscription = null;
            throw new Error("Доступ изменился. Обновите кабинет.");
          }
          if (subscriptionOwner !== owner.uuid) {
            subscription = null;
            subscriptionOwner = owner.uuid;
          }
        }
        if (!subscription) {
          const result = await api("/api/self/subscription", "POST", {});
          if (!current()) return null;
          subscription = result;
        }
        return subscription;
      })();
      subscriptionRequest = request;
      request.finally(() => {
        if (subscriptionRequest === request) subscriptionRequest = null;
      }).catch(() => {});
    }
    return subscriptionRequest;
  }
  button("connect", async () => {
    const hideVersion = pageHideVersion;
    const result = await getSubscription();
    if (!result || hideVersion !== pageHideVersion || version !== viewVersion) return;
    openExternal(result.import_url);
    if (result.rotated)
      notice("Старая ссылка подписки отозвана. Подключена новая ссылка.");
  });
  button("copy-sub", async () => {
    const hideVersion = pageHideVersion;
    const result = await getSubscription();
    if (!result || hideVersion !== pageHideVersion || version !== viewVersion) return;
    const copied = await copy(result.url);
    if (copied && result.rotated)
      notice("Старая ссылка подписки отозвана. Скопирована новая ссылка.");
  });
  await Promise.all([
    loadSelfTraffic(),
    ready
      ? locations().catch(() => {
          document.querySelector("#locations").innerHTML =
            '<h2>Маршрут временно недоступен</h2><p class="muted">Подключение Happ доступно независимо от этой проверки.</p><button class="btn secondary" id="retry-route">Повторить</button>';
          button("retry-route", locations);
        })
      : Promise.resolve(),
  ]);
  if (version !== viewVersion) return;
  if (m.pending) {
    const refreshPending = () => {
      if (version !== viewVersion) return;
      if (notificationDirty) {
        refreshTimer = setTimeout(refreshPending, 5000);
        return;
      }
      self().catch((e) => notice(e.message));
    };
    refreshTimer = setTimeout(refreshPending, 5000);
  }
}
async function loadNotifications(version) {
  const card = document.querySelector("#notifications-card");
  const status = document.querySelector("#notifications-status");
  const error = document.querySelector("#notifications-error");
  const save = document.querySelector("#save-notifications");
  const retry = document.querySelector("#retry-notifications");
  if (version !== viewVersion || document.querySelector("#notifications-card") !== card) return;
  notificationLoaded = false;
  save.disabled = true;
  retry.hidden = true;
  error.hidden = true;
  status.textContent = "Загружаем настройки…";
  for (const key of notificationKeys) {
    document.querySelector(`#notify-${key}`).disabled = true;
  }
  retry.onclick = () => loadNotifications(version);
  for (const key of notificationKeys) {
    document.querySelector(`#notify-${key}`).onchange = () => {
      if (!notificationLoaded || notificationBusy || version !== viewVersion) return;
      notificationDirty = true;
      status.textContent = "Есть несохранённые изменения.";
      error.hidden = true;
    };
  }
  try {
    const prefs = await api("/api/self/notifications");
    if (version !== viewVersion || document.querySelector("#notifications-card") !== card) return;
    for (const key of notificationKeys) document.querySelector(`#notify-${key}`).checked = prefs[key] === true;
    notificationLoaded = true;
    for (const key of notificationKeys) document.querySelector(`#notify-${key}`).disabled = false;
    status.textContent = "Изменения сохраняются только после нажатия кнопки.";
    save.disabled = false;
  } catch (e) {
    if (version !== viewVersion || document.querySelector("#notifications-card") !== card) return;
    status.textContent = "Настройки не удалось загрузить. Подключение и статистика доступны отдельно.";
    error.textContent = e.message;
    error.hidden = false;
    retry.hidden = false;
  }
  save.onclick = async () => {
    if (!notificationLoaded || notificationBusy || version !== viewVersion) return;
    notificationBusy = true;
    let outcomeUnknown = false;
    const selected = Object.fromEntries(notificationKeys.map((key) => [key, document.querySelector(`#notify-${key}`).checked === true]));
    save.disabled = true;
    save.textContent = "Сохраняем…";
    save.setAttribute("aria-busy", "true");
    error.hidden = true;
    for (const key of notificationKeys) document.querySelector(`#notify-${key}`).disabled = true;
    try {
      await api("/api/self/notifications", "PUT", selected);
      if (version !== viewVersion || document.querySelector("#notifications-card") !== card) return;
      notificationDirty = false;
      status.textContent = "Настройки сохранены.";
    } catch (e) {
      if (version !== viewVersion || document.querySelector("#notifications-card") !== card) return;
      outcomeUnknown = e.resultUnknown === true;
      showActionError(e, error);
      status.textContent = e.resultUnknown
        ? "Результат сохранения неизвестен. Обновите экран и проверьте настройки перед повтором."
        : "Не удалось сохранить настройки. Ваш выбор остался на экране.";
    } finally {
      notificationBusy = false;
      if (version === viewVersion && document.querySelector("#notifications-card") === card) {
        save.removeAttribute?.("aria-busy");
        save.textContent = outcomeUnknown ? "Проверьте результат" : "Сохранить настройки";
        save.disabled = outcomeUnknown;
        if (!outcomeUnknown)
          for (const key of notificationKeys) document.querySelector(`#notify-${key}`).disabled = false;
      }
    }
  };
}
let locationRefreshTimer;
async function locations() {
  clearTimeout(locationRefreshTimer);
  const target = document.querySelector("#locations");
  const version = viewVersion;
  if (!target) return;
  try {
    const data = await api("/api/self/exits");
    if (version !== viewVersion || document.querySelector("#locations") !== target)
      return;
    const summary = target.querySelector("summary");
    const detailsOpen = target.querySelector("details")?.open;
    const preserveFocus = summary === document.activeElement;
    target.innerHTML = routingHTML(data);
    if (detailsOpen) target.querySelector("details").open = true;
    if (preserveFocus) target.querySelector("summary")?.focus({ preventScroll: true });
  } finally {
    if (version === viewVersion && document.querySelector("#locations") === target)
      locationRefreshTimer = setTimeout(() => {
        if (version !== viewVersion || document.querySelector("#locations") !== target)
          return;
        locations().catch(() => {
          const status = target.querySelector("#route-refresh-status");
          if (status) status.textContent = "Обновление задерживается. Повторяем автоматически.";
        });
      }, 10000);
  }
}

function instructions() {
  modal(
    '<h2>Подключить устройство</h2><label for="device">Ваша система</label><select id="device"><option>iPhone / iPad</option><option>Android</option><option>macOS</option><option>Windows</option><option>Linux</option></select><ol><li>Установите Happ из официального источника.</li><li>Нажмите «Подключить Happ» в личном кабинете.</li><li>Подтвердите импорт и включите VPN.</li></ol><p>Если импорт не открылся, скопируйте подписку и добавьте её в Happ вручную. На своих устройствах используйте одну подписку.</p><a href="https://www.happ.su/" target="_blank" rel="noopener noreferrer">Официальный сайт Happ</a>',
  );
}
async function people() {
  const version = ++viewVersion;
  currentPerson = null;
  clearTimeout(refreshTimer);
  const members = await api("/api/members");
  if (version !== viewVersion) return;
  memberCache = members;
  app.innerHTML =
    '<div class="row"><h1>Люди</h1><button class="btn secondary" style="width:auto" id="invite-shortcut">Пригласить</button></div><div class="section-tabs"><button class="active" id="members-view">Участники</button><button id="manual-users">Конфиги</button></div><input id="search" aria-label="Поиск" placeholder="Имя или Telegram ID"><select id="filter" aria-label="Статус"><option value="all">Все</option><option value="active">Доступ разрешён</option><option value="recent">Недавно использовали</option><option value="unused">Трафика ещё не было</option><option value="disabled">Доступ отозван</option><option value="pending">Применяются</option></select><div id="people-list"></div>';
  button("invite-shortcut", () => tab("invites"));
  button("manual-users", manualUsers);
  document.querySelector("#search").oninput = drawPeople;
  document.querySelector("#filter").onchange = drawPeople;
  drawPeople();
  refreshPeopleLater();
}
function drawPeople() {
  const q = document.querySelector("#search").value.toLowerCase(),
    filter = document.querySelector("#filter").value;
  const list = memberCache.filter(
    (m) =>
      (m.name.toLowerCase().includes(q) || String(m.telegram_id).includes(q)) &&
      (filter === "all" ||
        (filter === "pending" && m.pending) ||
        (filter === "active" && m.active && !m.pending) ||
        (filter === "recent" && recentlyUsed(m)) ||
        (filter === "unused" && !m.last_traffic_at) ||
        (filter === "disabled" && !m.active && !m.pending)),
  );
  document.querySelector("#people-list").innerHTML =
    list
      .map(
        (m) =>
          `<button class="person" data-member="${m.telegram_id}"><div class="person-title"><span class="avatar">${esc((m.name || "?").slice(0, 1))}</span><strong>${esc(m.name)}</strong></div><div class="row"><small>${m.telegram_id} · ${m.source === "group" ? "Из группы" : "По приглашению"}</small>${status(m)}</div><p class="muted">${esc(usage(m))}</p><small>${esc(groupLabel(m))}</small></button>`,
      )
      .join("") || '<p class="muted">Пользователи не найдены</p>';
  document
    .querySelectorAll("[data-member]")
    .forEach(
      (el) =>
        (el.onclick = () =>
          person(
            memberCache.find(
              (m) => String(m.telegram_id) === el.dataset.member,
            ),
          )),
    );
}
function person(m) {
  viewVersion++;
  window.scrollTo?.(0, 0);
  currentPerson = m.telegram_id;
  clearTimeout(refreshTimer);
  const reissuePending = m.subscription_reissue?.status === "pending";
  app.innerHTML = `<button class="back-link" id="back-people">← Люди</button><div class="person-heading"><h1>${esc(m.name)}</h1><small>ID ${m.telegram_id} · ${esc(groupLabel(m).split(" · проверка")[0])}</small></div><div class="row wrap person-status">${status(m)}<small>${esc(usage(m))}</small></div>${reissuePending ? '<p class="muted" role="status" aria-live="polite">Запрос принят. Подписка перевыпускается. Не запускайте операцию повторно.</p>' : m.subscription_reissue?.status === "failed" ? '<p class="bad" role="status">Перевыпуск не завершился. Проверьте состояние подписки перед повтором.</p>' : m.subscription_reissue?.status === "succeeded" ? '<p class="muted" role="status">Перевыпуск завершён. Пользователю доступна новая подписка.</p>' : ""}<section id="person-traffic" aria-live="polite">Загружаем статистику владельца…</section><p class="muted">Статистика выше относится к Telegram-аккаунту. Следующая карточка показывает активность VPN-доступа.</p><section id="person-activity" aria-live="polite">Загружаем активность VPN-доступа…</section><div class="card person-controls"><h2>Управление доступом</h2><button class="btn ${m.active ? "danger" : ""}" id="toggle-access" ${m.pending || reissuePending ? "disabled" : ""}>${m.active ? "Отключить" : "Включить"} доступ</button><button class="btn secondary" id="reset-access" ${m.pending || reissuePending || !m.active ? "disabled" : ""}>${reissuePending ? "Перевыпуск выполняется…" : "Аварийно перевыпустить подписку"}</button></div>`;
  loadPersonTraffic(m.telegram_id);
  loadPersonActivity(m.uuid, viewVersion);
  button("back-people", people);
  async function act(action) {
    const version = viewVersion;
    const updated = await api(`/api/members/${m.telegram_id}/action`, "POST", {
      action,
      expected_uuid: m.uuid,
    });
    subscription = null;
    if (version === viewVersion) {
      if (action === "reset" && ["pending", "succeeded", "failed"].includes(updated.status)) {
        if (updated.status === "pending")
          notice("Запрос принят. Подписка перевыпускается.");
        try {
          const current = await api(`/api/members/${m.telegram_id}`);
          if (version === viewVersion) person(current);
        } catch {
          if (version === viewVersion)
            person({ ...m, subscription_reissue: updated });
        }
      } else {
        person(updated);
      }
    }
  }
  button("toggle-access", () =>
    confirm(
      m.active ? "Отключить доступ?" : "Включить доступ?",
      m.active
        ? "Подписка и скачанные через неё конфиги перестанут работать. Ручные конфиги не затрагиваются."
        : "Прежняя подписка и конфиги снова будут действовать.",
      m.active ? "Отключить" : "Включить",
      () => act(m.active ? "disable" : "enable"),
    ),
  );
  button("reset-access", () =>
    confirm(
      "Аварийно перевыпустить подписку?",
      "Старая ссылка будет отозвана. Xray отключит доступ по скачанным профилям после применения. Новая ссылка появится в «Мой VPN» пользователя.",
      "Перевыпустить и отозвать доступ",
      () => act("reset"),
    ),
  );
  if (m.pending || reissuePending) {
    const version = viewVersion;
    const poll = async () => {
      if (version !== viewVersion || currentPerson !== m.telegram_id) return;
      try {
        const updated = await api(`/api/members/${m.telegram_id}`);
        if (version !== viewVersion || currentPerson !== m.telegram_id) return;
        if (updated.pending || updated.subscription_reissue?.status === "pending") {
          person(updated);
          return;
        }
        person(updated);
        return;
      } catch {}
      if (version === viewVersion && currentPerson === m.telegram_id)
        refreshTimer = setTimeout(poll, 5000);
    };
    refreshTimer = setTimeout(poll, 5000);
  }
}
async function loadPersonActivity(uuid, version) {
  const target = document.querySelector("#person-activity");
  if (!uuid) {
    target.innerHTML = '<div class="card empty-state"><h2>Активность VPN-доступа</h2><p>Для участника не найден идентификатор доступа.</p></div>';
    return;
  }
  try {
    const data = await api(`/api/users/${encodeURIComponent(uuid)}/leak`);
    if (version !== viewVersion || currentPerson === null) return;
    target.innerHTML = renderActivityCard(data);
  } catch {
    if (version !== viewVersion || currentPerson === null) return;
    target.innerHTML = panelError("Активность VPN-доступа", "retry-person-activity");
    button("retry-person-activity", () => loadPersonActivity(uuid, version));
  }
}
async function invites() {
  const version = ++viewVersion;
  const [group, list] = await Promise.all([
    api("/api/enrollment/group"),
    api("/api/enrollment/invites"),
  ]);
  if (version !== viewVersion) return;
  app.innerHTML = `<p class="eyebrow">УПРАВЛЕНИЕ ДОСТУПОМ</p><h1>Приглашения</h1><p class="muted">Ваш круг. Ваши правила доступа.</p><div class="card"><h2>Именное приглашение</h2><p class="muted">Только выбранному аккаунту. Одно использование, срок — 7 дней.</p><button class="btn" id="native-invite">Выбрать получателя в боте</button><label for="recipient">Или числовой Telegram ID</label><input id="recipient" inputmode="numeric" placeholder="Telegram ID"><button class="btn secondary" id="invite-id">Продолжить</button></div><div class="card"><h2>Закрытая группа</h2><p><strong>${esc(group.title || "Не настроена")}</strong></p><p>${group.enabled ? "Регистрация открыта" : "Регистрация закрыта"}${typeof group.group_url === "string" && group.group_url.startsWith("https://t.me/") ? ` · <a href="${esc(group.group_url)}" target="_blank" rel="noopener noreferrer">Открыть группу ↗</a>` : ""}</p><small>Выход из группы после регистрации не отключает VPN.</small>${group.enabled ? '<button class="btn secondary" id="copy-group">Скопировать общую ссылку</button>' : ""}<button class="btn" id="native-group">Выбрать группу в Telegram</button><details><summary>Ввести ID вручную</summary><label for="group-id">Telegram ID закрытой группы</label><input id="group-id" value="${group.chat_id || ""}" inputmode="numeric"><button class="btn secondary" id="save-group">Проверить и включить</button></details>${group.chat_id ? '<button class="btn secondary" id="disable-group">Закрыть регистрацию</button>' : ""}</div><h2>Выданные приглашения</h2>${list.map((i) => `<div class="card"><strong>${esc(i.recipient_name || "Пользователь Telegram")}</strong><p><a href="tg://user?id=${Number(i.recipient)}">Открыть профиль ↗</a> · <small>ID ${i.recipient}</small></p><p class="muted">${i.used_at ? "Активировано" : i.cancelled_at ? "Отменено" : new Date(i.expires_at) < new Date() ? "Истекло" : "До " + new Date(i.expires_at).toLocaleDateString("ru")}</p>${!i.used_at && !i.cancelled_at ? `<button class="btn secondary" data-cancel="${i.id}">Отменить</button>` : ""}</div>`).join("") || '<p class="muted">Приглашений пока нет</p>'}`;
  button("native-group", async () => {
    await api("/api/enrollment/group-picker", "POST", {});
    notice("Выберите группу в личном чате с ботом.");
    tg?.close();
  });
  button("native-invite", async () => {
    await api("/api/enrollment/picker", "POST", {});
    notice("Откройте личный чат с ботом: там появился выбор получателя.");
    tg?.close();
  });
  button("invite-id", () => {
    const value = document.querySelector("#recipient").value;
    if (!/^[1-9]\d{0,14}$/.test(value))
      throw new Error("Введите числовой Telegram ID");
    confirm(
      "Подтвердите получателя",
      `Пригласить Telegram ID ${value}? Административных прав приглашение не даёт.`,
      "Выдать приглашение",
      async () => {
        const hideVersion = pageHideVersion, version = viewVersion, dialogVersion = modalVersion;
        const confirmation = document.getElementById("confirm-action");
        const r = await api("/api/enrollment/invites", "POST", {
          recipient: Number(value),
        });
        if (hideVersion !== pageHideVersion || version !== viewVersion || dialogVersion !== modalVersion || !dialog.open || confirmation !== document.getElementById("confirm-action")) return;
        if (!await copy(r.url)) return;
        notice("Приглашение выдано и скопировано");
        await invites();
      },
    );
  });
  button("copy-group", () => copy(group.url));
  button("save-group", async () => {
    const id = Number(document.querySelector("#group-id").value);
    if (!Number.isSafeInteger(id) || id >= 0)
      throw new Error("Введите отрицательный Telegram ID группы");
    await api("/api/enrollment/group", "PUT", { chat_id: id, enabled: true });
    await invites();
  });
  button("disable-group", () =>
    confirm(
      "Закрыть регистрацию?",
      "Уже выданный доступ сохранится. Именные приглашения продолжат работать.",
      "Закрыть регистрацию",
      async () => {
        await api("/api/enrollment/group", "PUT", {
          chat_id: group.chat_id,
          title: group.title,
          enabled: false,
        });
        await invites();
      },
    ),
  );
  document.querySelectorAll("[data-cancel]").forEach(
    (el) =>
      (el.onclick = () =>
        confirm(
          "Отменить приглашение?",
          "Эта ссылка больше не позволит зарегистрироваться.",
          "Отменить",
          async () => {
            await api(
              `/api/enrollment/invites/${el.dataset.cancel}/cancel`,
              "POST",
              {},
            );
            await invites();
          },
        )),
  );
}
const phases = {
  prepare: "Подготовка",
  creating: "Проверяем создание VPS",
  install: "Установка Ultra",
  verify: "Проверка туннеля",
  publish: "Публикация локации",
  apply: "Применение маршрута на bridge",
  replace_old: "Удаление прежнего VPS",
  ready: "Готов",
  unpublish: "Отключение маршрута",
  delete: "Удаление VPS",
  cleanup: "Очистка ресурсов",
  cancel_cleanup: "Очистка ресурсов после отмены",
};
function operationCardHTML(o, capacity) {
  return `<div class="card" data-op-card="${esc(o.id)}"><div class="row"><h2>${esc(o.offer.region.city)}</h2><span class="badge ${o.state === "ready" ? "good" : o.state === "failed" || o.state === "unknown" ? "bad" : "wait"}" data-op-status>${esc(serverStateLabel(o, capacity))}</span></div><p>${esc(o.offer.plan.id)} · $${o.offer.price.monthly_cost}/месяц</p><div data-op-details>${cloudOperationDetailsHTML(o)}</div><button class="btn secondary" data-events="${esc(o.id)}">Журнал операции</button></div>`;
}
function cloudOperationsHTML(ops, unavailable, capacity) {
  return `${unavailable ? '<div class="card" data-cloud-unavailable><h2>Vultr пока не настроен</h2><p>Для автоматизации нужны серверный API-ключ, SSH-ключ и настройки исполнителя.</p></div>' : '<button class="btn" id="create-server">Создать exit</button>'}${ops
    .filter((o) => o.state !== "deleted" && o.state !== "cancelled")
    .map((o) => operationCardHTML(o, capacity))
    .join("")}`;
}
function reconcileCloudOperations(container, ops, unavailable, capacity) {
  const existing = new Map(
    [...container.querySelectorAll("[data-op-card]")].map((card) => [
      card.dataset.opCard,
      card,
    ]),
  );
  const active = new Set(
    ops
      .filter((o) => o.state !== "deleted" && o.state !== "cancelled")
      .map((o) => o.id),
  );
  if (!unavailable) {
    for (const [id, card] of existing) if (!active.has(id)) card.remove();

    for (const op of ops) {
      if (!active.has(op.id)) continue;
      const card = existing.get(op.id);
      if (!card) {
        container.insertAdjacentHTML("beforeend", operationCardHTML(op, capacity));
        continue;
      }
      card.hidden = false;
      const status = card.querySelector("[data-op-status]");
      if (status) {
        const className = `badge ${op.state === "ready" ? "good" : op.state === "failed" || op.state === "unknown" ? "bad" : "wait"}`;
        const text = serverStateLabel(op, capacity);
        if (status.className !== className) status.className = className;
        if (status.textContent !== text) status.textContent = text;
      }
      const details = card.querySelector("[data-op-details]");
      if (details) {
        const html = cloudOperationDetailsHTML(op);
        if (details.innerHTML !== html) details.innerHTML = html;
      }
    }
  }

  const unavailableNotice = container.querySelector("[data-cloud-unavailable]");
  const createButton = container.querySelector("#create-server");
  if (unavailable) {
    if (createButton) createButton.remove();
    if (!unavailableNotice)
      container.insertAdjacentHTML(
        "afterbegin",
        '<div class="card" data-cloud-unavailable><h2>Vultr пока не настроен</h2><p>Для автоматизации нужны серверный API-ключ, SSH-ключ и настройки исполнителя.</p></div>',
      );
  } else {
    if (unavailableNotice) unavailableNotice.remove();
    if (!createButton)
      container.insertAdjacentHTML(
        "afterbegin",
        '<button class="btn" id="create-server">Создать exit</button>',
      );
  }
}
let replicaRefreshTimer;
function bridgeReplicasHTML(replicas) {
  const labels = { streaming: "Копия обновляется", syncing: "Первичная синхронизация", lagging: "Копия отстаёт", disconnected: "Нет потока репликации", unknown: "Состояние копии неизвестно" };
  return replicas.map((r) => `<div class="card"><strong>${esc(r.name)}</strong><p>${esc(labels[r.state] || labels.unknown)}</p><small>Наблюдение с primary${r.replay_lag_bytes != null ? ` · отставание WAL: ${esc(r.replay_lag_bytes)} байт` : ""}${r.checked_at ? ` · проверено: ${esc(r.checked_at)}` : ""}</small></div>`).join("") || '<p class="muted">Состояние копии временно недоступно</p>';
}
function scheduleReplicaRefresh(version) {
  clearTimeout(replicaRefreshTimer);
  replicaRefreshTimer = setTimeout(async () => {
    if (version !== viewVersion) return;
    let replicas = [];
    try { replicas = await api("/api/cloud/replicas"); } catch {}
    if (version !== viewVersion) return;
    const section = app.querySelector("#bridge-replicas");
    if (section) section.innerHTML = bridgeReplicasHTML(replicas);
    scheduleReplicaRefresh(version);
  }, 10000);
}
async function service(preserveOperations = false) {
  clearTimeout(replicaRefreshTimer);
  clearTimeout(locationRefreshTimer);
  const version = ++viewVersion;
  clearTimeout(refreshTimer);
  let ops = [],
    unavailable = false;
  try {
    ops = await api("/api/cloud/operations");
  } catch (e) {
    if (e.status === 401 || e.status === 403) throw e;
    unavailable = true;
  }
  let capacity = null;
  try {
    capacity = await api("/api/cloud/quotas");
  } catch {}
  capacity = filterDeletedCloudExits(ops, capacity);
  let replicas = [];
  try {
    replicas = await api("/api/cloud/replicas");
  } catch {}
  let locations = null;
  try {
    locations = await api("/api/cloud/locations");
  } catch {}
  if (version !== viewVersion) return;
  const operationsHTML = cloudOperationsHTML(ops, unavailable, capacity);
  if (preserveOperations) {
    const operations = app.querySelector("#cloud-operations");
    if (!operations) return;
    reconcileCloudOperations(operations, ops, unavailable, capacity);
    const capacitySection = app.querySelector("#server-capacity");
    if (capacitySection && capacity)
      capacitySection.innerHTML = serverCapacityHTML(capacity);
    const replicaSection = app.querySelector("#bridge-replicas");
    if (replicaSection) replicaSection.innerHTML = bridgeReplicasHTML(replicas);
    renderGamingLocations(locations);
    scheduleReplicaRefresh(version);
    loadCloudAccount();
    bindCloudOperationControls();
    button("create-server", () => serverOffer(""));
    if (ops.some((o) => o.state === "pending" || o.state === "unknown"))
      refreshTimer = setTimeout(() => refreshOperationCards(version), 5000);
    return;
  }
  app.innerHTML = `<p class="eyebrow">ИНФРАСТРУКТУРА</p><h1>Сервис</h1><div class="section-tabs"><button class="active" id="servers-view">Серверы</button><button id="diagnostics-view">Диагностика</button></div><p class="muted">Управление через Vultr · не более 5 VPS</p><p class="muted">Проверка HTTPS выполняется с bridge через exit. Подключение вашего устройства проверьте в Happ: откройте сайт с включённым VPN.</p><section id="cloud-account" aria-live="polite"></section><section id="cloud-operations">${operationsHTML}</section><section id="server-capacity">${capacity ? serverCapacityHTML(capacity) : "<p>Состояние выходов временно недоступно</p>"}</section><section id="cloud-locations" aria-live="polite"></section><h2>Копии базы данных</h2><p class="muted">Основная БД на отдельном database. Физическая standby-копия на bridge, асинхронная; переключение и восстановление — вручную.</p><section id="bridge-replicas" aria-live="polite">${bridgeReplicasHTML(replicas)}</section><p class="muted">Узлы, настроенные вручную, обслуживаются через локальный установщик. Они продолжают участвовать в маршрутах.</p><button class="btn secondary" id="refresh-service">Обновить</button>`;
  renderGamingLocations(locations);
  button("diagnostics-view", diagnostics);
  loadCloudAccount();
  bindCloudOperationControls();
  button("create-server", () => serverOffer(""));
  button("refresh-service", service);
  scheduleReplicaRefresh(version);
  if (ops.some((o) => o.state === "pending" || o.state === "unknown"))
    refreshTimer = setTimeout(() => {
      refreshOperationCards(version);
    }, 5000);
}
const gamingStateLabels = {
  enabling: "Игровой профиль включается",
  enabled: "Игровой профиль включён",
  disabling: "Игровой профиль отключается",
  disabled: "Игровой профиль отключён",
  cleanup_pending: "Отключён · ожидается безопасная очистка",
  failed: "Не удалось применить изменение",
};
function gamingLocationState(g) {
  if (g?.state === "cleanup_pending") return "cleanup_pending";
  if (g?.state === "failed") return "failed";
  if (g?.applied_generation === g?.generation) return g.desired_enabled ? "enabled" : "disabled";
  return g?.desired_enabled ? "enabling" : "disabling";
}
function gamingLocationsHTML(result) {
  if (!result || !Array.isArray(result.locations))
    return '<p class="muted">Состояние игровых профилей временно недоступно</p>';
  if (!result.locations.length) return '<p class="muted">Нет доступных локаций</p>';
  return result.locations.map((loc) => {
    const gaming = loc.gaming || {};
    if (!Number.isSafeInteger(gaming.generation) || gaming.generation < 0 ||
        !Number.isSafeInteger(gaming.applied_generation) || gaming.applied_generation < 0)
      return `<article class="card"><h2>${esc(loc.name)}</h2><p class="muted">Изменение Gaming недоступно: номер версии состояния невозможно безопасно обработать в браузере. Обратитесь к администратору.</p></article>`;
    const state = gamingLocationState(gaming);
    const label = gamingStateLabels[state] || "Состояние игрового профиля уточняется";
    const active = state === "enabled" || state === "enabling";
    const stable = state === "enabled" || state === "disabled";
    const supported = loc.gaming_toggle_supported === true;
    const buttonHTML = stable && loc.ordinary_applied && supported
      ? `<button class="btn secondary" data-gaming-location="${esc(loc.location_id)}" data-gaming-next="${!active}" data-gaming-generation="${gaming.generation}">${active ? "Отключить Gaming" : "Включить Gaming"}</button>`
      : "";
    const retryHTML = (state === "failed" || state === "cleanup_pending") && supported
      ? `<button class="btn secondary" data-gaming-retry="${esc(loc.location_id)}" data-gaming-generation="${gaming.generation}" data-gaming-desired="${gaming.desired_enabled === true}">Повторить применение</button>`
      : "";
    const ordinary = loc.ordinary_applied ? "Обычный профиль применён" : "Ожидается подтверждение обычного профиля";
    const unsupported = !supported ? '<p class="muted">Изменение игрового профиля для этой локации недоступно.</p>' : "";
    return `<article class="card"><div class="row"><h2>${esc(loc.name)}</h2><span class="badge ${state === "enabled" ? "good" : state === "failed" ? "bad" : "wait"}">${esc(label)}</span></div><p class="muted">${esc(ordinary)}</p>${unsupported}${buttonHTML}${retryHTML}</article>`;
  }).join("");
}
let gamingLocationRequest = 0;
const unknownGamingLocations = new Set();
function renderGamingLocations(result) {
  const section = app.querySelector("#cloud-locations");
  if (!section) return;
  gamingLocationRequest++;
  section.innerHTML = `<h2>Игровой профиль по локациям</h2><p class="muted">Gaming можно менять только после подтверждения обычного профиля. Изменение не создаёт и не заменяет сервер.</p>${gamingLocationsHTML(result)}`;
  bindGamingLocationControls();
  if (!result || result.locations?.some((loc) => !["enabled", "disabled"].includes(gamingLocationState(loc.gaming))))
    scheduleLocationRefresh(viewVersion);
}
function scheduleLocationRefresh(version) {
  clearTimeout(locationRefreshTimer);
  locationRefreshTimer = setTimeout(async () => {
    if (version !== viewVersion || currentTab !== "service") return;
    const request = ++gamingLocationRequest;
    let result;
    try { result = await api("/api/cloud/locations"); } catch {
      if (version === viewVersion && currentTab === "service" && request === gamingLocationRequest) scheduleLocationRefresh(version);
      return;
    }
    if (version !== viewVersion || currentTab !== "service" || request !== gamingLocationRequest) return;
    renderGamingLocations(result);
  }, 5000);
}
async function updateGamingLocation(path, body, errorMessage) {
  if (unknownGamingLocations.has(path)) throw new Error("Проверьте состояние перед повтором действия.");
  const version = viewVersion;
  const section = app.querySelector("#cloud-locations");
  clearTimeout(locationRefreshTimer);
  const request = ++gamingLocationRequest;
  const current = () => version === viewVersion && currentTab === "service" &&
    section === app.querySelector("#cloud-locations") && request === gamingLocationRequest;
  try {
    await api(path, "POST", body);
  } catch (error) {
    if (current()) scheduleLocationRefresh(version);
    if (error.resultUnknown) {
      unknownGamingLocations.add(path);
      bindGamingLocationControls();
      throw error;
    }
    throw new Error(errorMessage);
  }
  if (!current()) {
    if (version === viewVersion && currentTab === "service" && section === app.querySelector("#cloud-locations"))
      scheduleLocationRefresh(version);
    return;
  }
  let result = null;
  try { result = await api("/api/cloud/locations"); } catch {}
  if (current()) renderGamingLocations(result);
}
function bindGamingLocationControls() {
  app.querySelectorAll("[data-gaming-location]").forEach((el) => {
    const path = `/api/cloud/locations/${encodeURIComponent(el.dataset.gamingLocation)}/gaming`;
    el.disabled = unknownGamingLocations.has(path);
    el.onclick = () => {
      if (unknownGamingLocations.has(path)) return;
      const enabled = el.dataset.gamingNext === "true";
      confirm(
        enabled ? "Включить Gaming?" : "Отключить Gaming?",
        enabled
          ? "Игровой профиль будет применён к этой локации после серверного подтверждения. Существующий обычный профиль останется включён."
          : "Игровой профиль будет отключён в этой локации. Обычный профиль останется включён; очистка выполняется безопасно после подтверждения."
          ,
        enabled ? "Включить Gaming" : "Отключить Gaming",
        async () => {
          await updateGamingLocation(`/api/cloud/locations/${encodeURIComponent(el.dataset.gamingLocation)}/gaming`, {
              enabled,
              expected_generation: Number(el.dataset.gamingGeneration),
            }, "Не удалось подтвердить изменение. Обновите состояние локации перед повтором.");
        },
      );
    };
  });
  app.querySelectorAll("[data-gaming-retry]").forEach((el) => {
    const path = `/api/cloud/locations/${encodeURIComponent(el.dataset.gamingRetry)}/gaming`;
    el.disabled = unknownGamingLocations.has(path);
    el.onclick = () => !unknownGamingLocations.has(path) && confirm(
      "Повторить применение Gaming?",
      "Повторим применение текущего желаемого состояния этой локации. Обычный профиль останется включён.",
      "Повторить",
      async () => {
        await updateGamingLocation(`/api/cloud/locations/${encodeURIComponent(el.dataset.gamingRetry)}/gaming`, {
            enabled: el.dataset.gamingDesired === "true",
            expected_generation: Number(el.dataset.gamingGeneration),
          }, "Не удалось подтвердить повтор. Обновите состояние локации перед новым действием.");
      },
    );
  });
}
async function serverOffer(replace, gamingEnabled = false, current = () => true) {
  const version = viewVersion, hideVersion = pageHideVersion, dialogVersion = modalVersion;
  const wasOpen = dialog.open;
  const c = await api("/api/cloud/catalog");
  if (!current() || version !== viewVersion || hideVersion !== pageHideVersion || dialogVersion !== modalVersion || (wasOpen && !dialog.open)) return;
  const gamingReady = c.gaming_ready === true;
  modal(
    `<h2>${replace ? "Сменить регион" : "Новый exit Vultr"}</h2><label for="region">Регион</label><select id="region">${c.regions.map((r) => `<option value="${esc(r.id)}" ${r.id === "fra" ? "selected" : ""}>${esc(r.city)} · ${esc(r.country)}</option>`).join("")}</select><label class="check-row"><input id="gaming-enabled" type="checkbox" ${gamingEnabled ? "checked" : ""} ${gamingReady ? "" : "disabled"}>🎮 Поддерживать игровой профиль</label><p class="muted">${gamingReady ? "Обычный профиль будет включён в любом случае. Игровой профиль использует Hysteria 2." : "Gaming пока недоступен: серверная поддержка маршрута ещё не готова."}</p><p>Тариф: 1 vCPU, 1 ГБ RAM, 25 ГБ SSD. Наличие и региональную цену проверим перед подтверждением.</p><button class="btn" id="quote">Проверить цену</button>`,
  );
  button("quote", async () => {
    const version = viewVersion, hideVersion = pageHideVersion, dialogVersion = modalVersion;
    const control = document.getElementById("quote");
    const offer = await api("/api/cloud/offers", "POST", {
      region: document.querySelector("#region").value,
      plan: "vc2-1c-1gb",
      replace_id: replace,
      gaming_enabled: document.querySelector("#gaming-enabled").checked,
    });
    if (version !== viewVersion || hideVersion !== pageHideVersion || dialogVersion !== modalVersion || !dialog.open || document.getElementById("quote") !== control) return;
    dialog.close();
    modal(
      `<h2>Подтвердите покупку</h2><p>${esc(offer.region.city)} · ${esc(offer.plan.id)}</p><p>${offer.gaming_enabled ? "🎮 Игровой профиль будет включён после проверки узла" : "Обычный профиль"}</p><p><strong>$${offer.price.monthly_cost}/месяц · $${offer.price.hourly_cost}/час</strong></p><p>Трафик тарифа: ${offer.plan.bandwidth} ГБ. Квота начисляется по правилам Vultr; налоги и перерасход оплачиваются отдельно.</p><p class="muted">Предложение действует 5 минут. ${replace ? "Новый сервер занимает дополнительный слот; старый удалим только после проверки и переключения." : ""}</p><button class="btn" id="buy">Подтвердить создание платного VPS</button>`,
    );
    button("buy", async () => {
      const version = viewVersion, hideVersion = pageHideVersion, dialogVersion = modalVersion;
      const control = document.getElementById("buy");
      await api(`/api/cloud/offers/${offer.id}/confirm`, "POST", {});
      if (version !== viewVersion || hideVersion !== pageHideVersion || dialogVersion !== modalVersion || !dialog.open || document.getElementById("buy") !== control) return;
      dialog.close();
      await service(true);
    });
  });
}
async function tab(name) {
  clearTimeout(replicaRefreshTimer);
  clearTimeout(refreshTimer);
  selectTab(name);
  viewVersion++;
  currentPerson = null;
  app.innerHTML =
    '<div class="loading-state" role="status">Загружаем данные…</div>';
  try {
    await (
      { overview, people, invites, service, settings }[name] || overview
    )();
  } catch (e) {
    if (currentTab !== name) return;
    app.innerHTML = `<h1>Не удалось загрузить</h1><p>${esc(e.message)}</p><button class="btn secondary" id="retry-tab">Повторить</button>`;
    button("retry-tab", () => tab(name));
  }
}
(async () => {
  try {
    if (selfMode) {
      await self();
    } else {
      const me = await api("/api/me");
      if (!me.is_admin) {
        location.replace("/member");
        return;
      }
      nav.hidden = false;
      nav
        .querySelectorAll("button")
        .forEach((b) => (b.onclick = () => tab(b.dataset.tab)));
      await tab(
        ["overview", "people", "invites", "service", "settings"].includes(
          location.hash.slice(1),
        )
          ? location.hash.slice(1)
          : "overview",
      );
    }
  } catch (e) {
    app.innerHTML = `<h1>Кабинет недоступен</h1><p>${esc(e.message)}</p><p class="muted">Это не означает, что ранее выданный VPN отключён.</p><button class="btn secondary" id="retry-app">Повторить</button>`;
    button("retry-app", () => location.reload());
  }
})();
dialog.addEventListener("close", () => {
  if (!dialog.open) {
    modalVersion++;
    document.querySelector("#notice").insertAdjacentElement("afterend", unknownWarning);
    dialog.innerHTML = "";
  }
});
window.addEventListener("pagehide", () => {
  pageHidden = true;
  pageHideVersion++;
  modalVersion++;
  subscription = null;
  subscriptionRequest = null;
  if (dialog.open) dialog.close();
  dialog.innerHTML = "";
});
window.addEventListener("pageshow", () => {
  pageHidden = false;
  renderUnknownActions();
});

async function operationEvents(id) {
  const events = await api(`/api/cloud/operations/${id}/events`);
  modal(
    `<h2>Журнал операции</h2><small>ID: ${esc(id)}</small>${events.map((e) => `<div class="card"><strong>${esc(phases[e.phase] || e.phase)}</strong><p>${esc({ started: "Начато", completed: "Завершено", waiting: "Ожидаем готовности VPS", failed: "Ошибка" }[e.outcome] || e.outcome)}</p><small>${esc(new Date(e.at).toLocaleString("ru"))} · ${(e.duration_ms / 1000).toFixed(1)} с ${e.http_status ? "· HTTP " + e.http_status : ""}</small>${e.code ? `<p>${esc(e.message || e.code)}</p>` : ""}</div>`).join("") || "<p>Этапы ещё не запускались.</p>"}`,
  );
}

function refreshPeopleLater() {
  refreshTimer = setTimeout(async () => {
    if (currentTab !== "people") return;
    try {
      const version = viewVersion;
      const members = await api("/api/members");
      if (
        version !== viewVersion ||
        currentTab !== "people" ||
        currentPerson !== null
      )
        return;
      memberCache = members;
      drawPeople();
      refreshPeopleLater();
    } catch (e) {
      notice(e.message);
    }
  }, 30000);
}

function groupLabel(m) {
  const g = m.group_membership || { state: "checking" };
  const text =
    {
      inside: "В закрытой группе",
      outside: "Не состоит в группе",
      checking: "Участие в группе проверяется",
      unknown: "Участие в группе неизвестно",
      not_configured: "Группа не настроена",
    }[g.state] || "Участие в группе неизвестно";
  return (
    text +
    (g.checked_at
      ? " · проверка " + new Date(g.checked_at).toLocaleString("ru")
      : "")
  );
}

function bytes(value) {
  const n = Math.max(0, Number(value) || 0),
    fmt = (v) => v.toLocaleString("ru", { maximumFractionDigits: 2 });
  if (n < 1024) return fmt(n) + " Б";
  if (n < 1048576) return fmt(n / 1024) + " КиБ";
  if (n < 1073741824) return fmt(n / 1048576) + " МиБ";
  if (n < 1099511627776) return fmt(n / 1073741824) + " ГиБ";
  return fmt(n / 1099511627776) + " ТиБ";
}

async function loadPersonTraffic(id) {
  try {
    const t = await api(`/api/members/${id}/traffic`);
    const target =
      currentPerson === id ? document.querySelector("#person-traffic") : null;
    if (target) renderTrafficChart(target, t);
  } catch {
    const target =
      currentPerson === id ? document.querySelector("#person-traffic") : null;
    if (target)
      target.textContent =
        "Статистика временно недоступна. Доступ пользователя не изменён.";
  }
}

async function loadSelfTraffic() {
  const target = document.querySelector("#self-traffic");
  button("refresh-self-traffic", loadSelfTraffic);
  try {
    const t = await api("/api/self/traffic");
    renderTrafficChart(target, t);
    button("refresh-self-traffic", loadSelfTraffic);
  } catch {
    target.innerHTML =
      '<p>Статистика временно недоступна. Это не означает, что VPN отключён.</p><button class="btn secondary" id="retry-self-traffic">Повторить</button>';
    button("retry-self-traffic", loadSelfTraffic);
  }
}

function serverCapacityHTML(c) {
  return (
    "<h2>Выходные узлы</h2>" +
    c.nodes
      .map(
        (n) =>
          `<div class="card"><h3>${esc(n.name)}${n.primary ? " · основной" : ""}</h3><p>${!n.enabled ? "Выключен" : n.ready ? "Серверная проверка HTTPS прошла" : "Серверная проверка HTTPS не прошла или выполняется"}</p>${(() => {
            const b = c.budgets.find((b) => b.exit_id === n.id);
            return b
              ? `<p>${b.source === "vultr" ? "Начисленный пул Vultr (справочно)" : "Бюджет хостинга"}: ${bytes(b.monthly_bytes)}/мес.</p>${b.source === "vultr" ? "<p class=\"muted\">Начисленный пул и остаток общие для всех выходов Vultr; это не отдельный лимит узла.</p>" : ""}<small>Защитный запас 20%. ${b.source === "vultr" ? (b.error ? "Не удалось обновить данные Vultr" : b.observed_at ? "Данные Vultr: " + esc(new Date(b.observed_at).toLocaleString("ru")) : "Ожидаем данные Vultr") : "Бюджет задан администратором."}</small>`
              : "<small>Бюджет трафика не настроен</small>";
          })()}</div>`,
      )
      .join("")
  );
}

function filterDeletedCloudExits(ops, capacity) {
  if (!capacity || !Array.isArray(capacity.nodes)) return capacity;
  const deletedExits = new Set(
    ops.filter((o) => o.state === "deleted").map((o) => o.exit_id).filter(Boolean),
  );
  return { ...capacity, nodes: capacity.nodes.filter((node) => !deletedExits.has(node.id)) };
}

function personTrafficData(t, period, tag = "") {
  const points = (period === "day" ? t.hours : t.day_routes) || [];
  const routes = (t.routes || [])
    .filter((r) => r.tag && r.tag !== "block")
    .sort((a, b) => a.tag.localeCompare(b.tag));
  const tags = new Set(routes.map((r) => r.tag));
  const selected = points.filter((p) => tags.has(p.tag) && (!tag || p.tag === tag));
  const today = t.today || new Date().toISOString().slice(0, 10),
    month = t.month || today.slice(0, 7);
  const count =
    period === "day"
      ? 24
      : new Date(
          Date.UTC(Number(month.slice(0, 4)), Number(month.slice(5, 7)), 0),
        ).getUTCDate();
  const buckets = Array.from({ length: count }, (_, i) =>
    period === "day"
      ? `${today} ${String(i).padStart(2, "0")}:00`
      : `${month}-${String(i + 1).padStart(2, "0")}`,
  );
  return { routes, selected, buckets, today, month };
}
function quotaDate(value) {
  const date = new Date(value);
  return value && Number.isFinite(date.getTime())
    ? esc(date.toLocaleString("ru", { timeZone: "UTC" })) + " UTC"
    : "уточняется";
}
function quotaKindLabel(item) {
  return (
    { shared: "Общая квота", separate: "Отдельная квота", direct: "Напрямую" }[
      item?.quota_kind || (item?.pool_scope === "vultr" ? "shared" : "")
    ] || ""
  );
}
function trafficQuotasHTML(t) {
  const pool = (t.quota_pools || []).find(
    (p) => p.quota_kind === "shared" || p.scope === "vultr",
  );
  const poolHTML = pool
    ? `<div class="card compact-limits" data-quota-kind="shared"><div class="row"><h2>Общая квота выходов</h2><span class="badge">Общая квота</span></div><small>${esc(pool.period)} · UTC</small><p class="muted">Один личный лимит для отмеченных стран. Личный предел — 25% от безопасного общего пула Vultr после 20% резерва. Смена страны не обновляет остаток.</p><div class="route-row"><span>Личный лимит</span><strong>${bytes(pool.personal_limit_bytes)}</strong></div><div class="route-row"><span>Использовано за месяц</span><strong>${bytes(pool.used_bytes)}</strong></div><div class="route-row"><span>Осталось</span><strong>${pool.state === "unknown" ? "Уточняется" : bytes(pool.remaining_bytes)}</strong></div><p class="${pool.state === "exhausted" ? "bad" : "muted"}">${({ available: "Трафик доступен", exhausted: "Общая квота исчерпана", unknown: "Нет подтверждённого остатка", emergency: "Используется аварийный запас: данные провайдера временно недоступны" })[pool.state] || "Доступность уточняется"}</p><small>${pool.observed_at ? "Последние подтверждённые данные: " + quotaDate(pool.observed_at) : "Ожидаем подтверждённые данные"}<br>Сброс: ${quotaDate(pool.resets_at)}</small></div>`
    : "";
  const limitsHTML = (t.limits || []).map((l) => `<div class="card compact-limits"><h2>${esc(l.name)}</h2><div class="route-row"><span>${l.is_fallback ? "Ручной резерв · общий остаток узла" : "Доступный трафик"}</span><strong>${l.state === "unknown" ? "Уточняется" : bytes(l.remaining_bytes)}</strong></div>${!l.is_fallback && l.period === "month" ? `<p class="muted">Использовано за месяц: ${bytes(l.used_bytes)} · Личный лимит: ${bytes(l.personal_limit_bytes)}<br>Сброс: ${quotaDate(l.resets_at)}. Доступность также ограничена общим остатком узла.</p>` : ""}${l.pending ? '<p class="wait">Применяется переключение</p>' : l.state === "exhausted" ? `<p class="bad">${l.is_fallback ? "Бюджет исчерпан" : "Лимит исчерпан"}</p>` : ""}</div>`).join("");
  return poolHTML + limitsHTML;
}

function renderTrafficChart(target, t, period = "month", tag = "") {
  const colors = [
    "#59bbaa",
    "#94a9f0",
    "#daa862",
    "#d185a7",
    "#98b873",
    "#9d8ecd",
  ];
  const d = personTrafficData(t, period, tag),
    sum = (points) =>
      points.reduce(
        (n, p) =>
          n + (Number(p.uplink_bytes) || 0) + (Number(p.downlink_bytes) || 0),
        0,
      );
  const groups = d.buckets.map((b) => d.selected.filter((p) => p.bucket === b)),
    peak = Math.max(1, ...groups.map(sum));
  const unknown = d.routes.find((r) => r.tag === "unknown");
  const unknownPoints = d.selected.filter((p) => p.tag === "unknown");
  const undated = (direction) => period === "month" && unknown && (!tag || tag === "unknown")
    ? Math.max(0, (Number(unknown[direction]) || 0) - unknownPoints.reduce((n, p) => n + (Number(p[direction]) || 0), 0))
    : 0;
  const undatedUp = undated("uplink_bytes"), undatedDown = undated("downlink_bytes");
  const total = sum(d.selected) + undatedUp + undatedDown;
  const down = undatedDown + d.selected.reduce(
    (n, p) => n + (Number(p.downlink_bytes) || 0),
    0,
  );
  const nameCount = new Map();
  for (const r of d.routes) nameCount.set(r.name, (nameCount.get(r.name) || 0) + 1);
  const routeName = (r) => {
    if (r.tag === "direct") return "Напрямую с bridge";
    return (nameCount.get(r.name) > 1 && r.tag.startsWith("to-exit-"))
      ? `${r.name} · ${r.tag.slice(8, 16)}`
      : r.name;
  };
  const routeOption = (r) => {
    const status = r.kind === "deleted" ? "Удалён" : r.enabled === false ? "Выключен" : quotaKindLabel(r);
    return routeName(r) + (status ? " · " + status : "");
  };
  const summaryRows = (routes) => routes.filter((r) => !tag || r.tag === tag).map((r) => {
    const color = colors[d.routes.indexOf(r) % colors.length];
    const points = d.selected.filter((p) => p.tag === r.tag);
    const received = points.reduce((n, p) => n + (Number(p.downlink_bytes) || 0), 0) + (r.tag === "unknown" ? undatedDown : 0);
    const legacy = r.tag === "unknown" ? undatedUp + undatedDown : 0;
    const value = sum(points) + legacy;
    const shared = r.quota_kind === "shared" || r.pool_scope === "vultr";
    const separate = r.quota_kind === "separate" || (t.limits || []).some(
      (l) => l.exit_id && (r.tag === `to-exit-${l.exit_id}` || r.tag === l.exit_id),
    );
    const quota = !shared && separate && r.monthly_bytes > 0
      ? ` · Квота хостинга ${bytes(r.monthly_bytes)}/мес.`
      : shared ? " · Общая квота" : "";
    return `<div class="route-row"><span><i style="background:${color}"></i>${esc(routeOption(r))}</span><strong>${bytes(value)}</strong><small>↓ ${bytes(received)} · ↑ ${bytes(value - received)}${quota}${legacy ? ` · Без даты: ${bytes(legacy)}` : ""}</small></div>`;
  }).join("");
  const activeRows = summaryRows(d.routes.filter((r) => r.kind !== "deleted"));
  const deletedRows = summaryRows(d.routes.filter((r) => r.kind === "deleted"));
  target.innerHTML = `<div class="card usage-panel"><div class="row"><h2>Трафик по направлениям</h2><div class="period-switch" role="group" aria-label="Период"><button data-period="day" aria-pressed="${period === "day"}">День</button><button data-period="month" aria-pressed="${period === "month"}">Месяц</button></div></div><small>${esc(period === "day" ? d.today : d.month)} · UTC</small><div class="usage-total">${bytes(total)}</div><div class="usage-directions"><span>↓ ${bytes(down)} получено</span><span>↑ ${bytes(total - down)} отправлено</span></div><label>Направление<select id="traffic-route"><option value="">Все направления</option>${d.routes.map((r) => `<option value="${esc(r.tag)}" ${tag === r.tag ? "selected" : ""}>${esc(routeOption(r))}</option>`).join("")}</select></label><div class="chart-scale"><span>${bytes(peak === 1 && total === 0 ? 0 : peak)}</span><span>0</span></div><div class="usage-chart" aria-label="${period === "day" ? "Потребление по часам" : "Потребление по дням"}">${groups
    .map(
      (points, i) =>
        `<button class="chart-column" data-bucket="${i}" aria-label="${esc(d.buckets[i])}: ${bytes(sum(points))}" title="${esc(d.buckets[i])}: ${bytes(sum(points))}">${d.routes
          .map((r, j) => {
            const value = sum(points.filter((p) => p.tag === r.tag));
            return value
              ? `<span style="height:${(value / peak) * 100}%;background:${colors[j % colors.length]}"></span>`
              : "";
          })
          .join("")}</button>`,
    )
    .join(
      "",
    )}</div><div class="chart-axis"><span>${period === "day" ? "00:00" : "1"}</span><span>${period === "day" ? "12:00" : "15"}</span><span>${period === "day" ? "23:00" : d.buckets.length}</span></div><p class="chart-selection" id="chart-selection">${total ? "Выберите столбец для подробностей" : "Трафика за этот период пока нет"}</p><div class="route-summary">${activeRows}${deletedRows ? `<h3>Удалённые серверы</h3>${deletedRows}` : ""}</div></div>${trafficQuotasHTML(t)}`;
  target
    .querySelectorAll("[data-period]")
    .forEach(
      (el) =>
        (el.onclick = () =>
          renderTrafficChart(target, t, el.dataset.period, tag)),
    );
  target.querySelector("#traffic-route").onchange = (e) =>
    renderTrafficChart(target, t, period, e.target.value);
  target.querySelectorAll("[data-bucket]").forEach(
    (el) =>
      (el.onclick = () => {
        const i = Number(el.dataset.bucket),
          points = groups[i];
        target.querySelector("#chart-selection").textContent =
          d.buckets[i] +
          " · " +
          bytes(sum(points)) +
          " · " +
          d.routes
            .filter((r) => sum(points.filter((p) => p.tag === r.tag)) > 0)
            .map(
              (r) =>
                routeName(r) +
                ": " +
                bytes(sum(points.filter((p) => p.tag === r.tag))),
            )
            .join(" · ");
      }),
  );
}

async function loadCloudAccount() {
  const target = document.querySelector("#cloud-account");
  if (!target) return;
  try {
    const a = await api("/api/cloud/account");
    if (document.querySelector("#cloud-account") !== target) return;
    const money = (n) =>
      Number(n).toLocaleString("ru", { style: "currency", currency: "USD" });
    target.innerHTML = `<div class="card"><h2>Баланс Vultr</h2><div class="usage-total">${esc(money(a.balance))}</div><p>Начислено за месяц: <strong>${esc(money(a.pending_charges))}</strong></p><small>Данные аккаунта · ${esc(new Date(a.observed_at).toLocaleString("ru"))}</small><a class="link" href="https://my.vultr.com/billing/" target="_blank" rel="noopener noreferrer">Открыть биллинг Vultr ↗</a></div>`;
  } catch {
    if (document.querySelector("#cloud-account") === target)
      target.innerHTML =
        '<p class="muted">Баланс Vultr временно недоступен</p>';
  }
}

function applicationLabel(a) {
  return (
    {
      applied: "Применено на сервере",
      applying: "Применяется на сервере",
      error: "Ошибка применения · повторяем автоматически",
    }[a?.state] || "Маршрут ещё не подтверждён"
  );
}
function routeReasonLabel(reason) {
  return (
    {
      monthly_user_limit_exhausted: "Личный лимит этого выхода исчерпан",
      exit_budget_exhausted: "Общий бюджет узла исчерпан",
      provider_unavailable: "Нет подтверждённого остатка трафика провайдера",
      provider_emergency_exhausted: "Аварийный запас трафика исчерпан",
      runtime_authorization_expired: "Срок автономной работы истёк",
      quota_pending: "Ожидаем расчёт лимита",
      exit_unavailable: "Выбранный выход недоступен или восстанавливается",
      no_available_exit: "Нет допустимого выхода · VPN-трафик заблокирован",
    }[reason] || "Выбранный маршрут временно недоступен"
  );
}
function serverBillingLabel(o) {
  return o.charged
    ? "Оплата продолжается"
    : o.state === "unknown"
      ? "Наличие оплачиваемого ресурса уточняется"
      : "Слот зарезервирован; покупка ещё не выполнена";
}
function serverStateLabel(o, capacity) {
  if (o.state === "unknown") return "Результат создания проверяется";
  if (o.state === "failed") return "Ошибка · требуется действие";
  if (o.state === "ready") {
    const node = capacity?.nodes?.find((n) => n.id === o.exit_id);
    return !node
      ? "Сервер создан · статус туннеля уточняется"
      : node.ready
        ? "Серверная проверка HTTPS прошла"
        : "Сервер создан · туннель недоступен";
  }
  return phases[o.phase] || "Создание сервера";
}
function cloudOperationDetailsHTML(o) {
  return `<p class="muted">${esc(serverBillingLabel(o))}</p>${o.error ? `<p class="bad">${esc(o.error_message || o.error)}</p>` : ""}${o.state === "ready" && !o.serves_subscription_ingress ? `<button class="btn secondary" data-replace="${esc(o.id)}" data-exit-id="${esc(o.exit_id || "")}">Сменить регион</button>` : ""}${o.state === "failed" && o.phase === "verify" && o.exit_id === o.id && !o.serves_subscription_ingress ? `<button class="btn secondary" data-action="reinstall" data-op="${esc(o.id)}">Переустановить на этом VPS</button>` : ""}${o.state === "failed" ? `<button class="btn secondary" data-action="retry" data-op="${esc(o.id)}">Продолжить этап</button>` : ""}${o.serves_subscription_ingress ? "<p>Обслуживает подписки · перед удалением или заменой перенесите HTTPS-вход</p>" : o.instance_id ? `<button class="btn danger" data-action="delete" data-op="${esc(o.id)}">Удалить сервер</button>` : o.phase === "prepare" ? `<button class="btn secondary" data-action="cancel" data-op="${esc(o.id)}">Отменить создание</button>` : ""}`;
}

let replacementRequest = 0;
async function replaceServer(id, exitID) {
  const version = viewVersion;
  const request = ++replacementRequest;
  const current = () => version === viewVersion && currentTab === "service" && request === replacementRequest;
  const result = await api("/api/cloud/locations");
  if (!current()) return;
  const matches = result?.locations?.filter((loc) => loc.exit_id === exitID) || [];
  if (!exitID || matches.length !== 1 || typeof matches[0].gaming?.desired_enabled !== "boolean" || !Number.isSafeInteger(matches[0].gaming?.generation) || matches[0].gaming.generation < 0)
    throw new Error("Не удалось определить актуальное состояние Gaming");
  await serverOffer(id, matches[0].gaming.desired_enabled, current);
}

function bindCloudOperationControls() {
  document
    .querySelectorAll("[data-events]")
    .forEach(
      (el) =>
        (el.onclick = () =>
          operationEvents(el.dataset.events).catch((e) => notice(e.message))),
    );
  document.querySelectorAll("[data-replace]").forEach(
    (el) =>
      (el.onclick = () =>
        replaceServer(el.dataset.replace, el.dataset.exitId).catch((e) => notice(e.message))),
  );
  document.querySelectorAll("[data-op]").forEach(
    (el) =>
      (el.onclick = () => {
        const action = el.dataset.action;
        confirm(
          action === "delete"
            ? "Удалить платный сервер?"
            : "Продолжить операцию?",
          action === "delete"
            ? "Сначала отключим маршрут. Удаление VPS необратимо; настройки локации сохранятся для резервного маршрута."
            : action === "reinstall"
              ? "Повторно установим Ultra на том же неопубликованном VPS с проверкой SSH и сертификата. Новый сервер не покупается; перед публикацией проверим туннель."
              : "Повтор продолжит сохранённую операцию. При неизвестном результате покупка не повторяется.",
          action === "delete" ? "Удалить" : "Продолжить",
          async () => {
            await api(`/api/cloud/operations/${el.dataset.op}/action`, "POST", {
              action,
            });
            await service(true);
          },
        );
      }),
  );
}

async function refreshOperationCards(version) {
  if (version !== viewVersion || currentTab !== "service") return;
  try {
    const [ops, capacity] = await Promise.all([
      api("/api/cloud/operations"),
      api("/api/cloud/quotas").catch(() => null),
    ]);
    if (version !== viewVersion || currentTab !== "service") return;
    const operations = app.querySelector("#cloud-operations");
    if (!operations) return;
    reconcileCloudOperations(operations, ops, false, capacity);
    button("create-server", () => serverOffer(""));
    if (capacity) {
      const capacitySection = app.querySelector("#server-capacity");
      if (capacitySection)
        capacitySection.innerHTML = serverCapacityHTML(
          filterDeletedCloudExits(ops, capacity),
        );
    }
    bindCloudOperationControls();
    if (ops.some((o) => o.state === "pending" || o.state === "unknown"))
      refreshTimer = setTimeout(() => refreshOperationCards(version), 5000);
  } catch {
    if (version === viewVersion && currentTab === "service")
      refreshTimer = setTimeout(() => refreshOperationCards(version), 5000);
  }
}
