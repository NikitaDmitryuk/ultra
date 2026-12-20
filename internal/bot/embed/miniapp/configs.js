"use strict";

function editConfigName(user) {
  modal(
    `<h2>${user ? "Переименовать конфиг" : "Новый ручной доступ"}</h2><label for="config-name">Имя</label><input id="config-name" maxlength="200" value="${esc(user?.name || "")}" autocomplete="off"><p class="muted">${user ? "Название помогает найти нужный ключ." : "Создаётся VLESS-конфиг без привязки к Telegram. Для личного кабинета используйте приглашение."}</p><button class="btn" id="save-config">${user ? "Сохранить" : "Создать"}</button>`,
  );
  button("save-config", async () => {
    const name = document.querySelector("#config-name").value.trim();
    if (!name) throw new Error("Введите имя");
    const result = await api(
      user ? `/api/users/${encodeURIComponent(user.uuid)}` : "/api/users",
      user ? "PATCH" : "POST",
      user ? { name } : { name, kind: "vless" },
    );
    dialog.close();
    if (user) await configDetail({ ...user, name });
    else await configDetail(result.user || result.User || result);
  });
}
function configControls(user) {
  const vless = (user.kind || "vless") === "vless";
  const manualSubscription = user.enrolled
    ? '<button class="btn secondary" id="open-access-member">Управление подпиской участника</button>'
    : '<button class="btn secondary" id="issue-config-sub">Выдать / заменить ссылку Happ</button><button class="btn secondary" id="show-config-sub">Текущая подписка</button><button class="btn danger" id="reissue-config-sub">Аварийно перевыпустить подписку</button><button class="btn secondary" id="revoke-config-sub">Отозвать подписку</button>';
  return `<div class="card"><div class="row wrap"><h2>Управление конфигом</h2><span id="config-access-status" class="badge ${user.is_active ? "good" : "bad"}">${user.is_active ? "Доступ разрешён" : "Доступ отключён"}</span></div><button class="btn secondary" id="rename-config">Переименовать</button>${vless && user.is_active ? `<button class="btn" id="export-config">Конфигурация и QR-код</button>${manualSubscription}` : ""}<details><summary>Изменить доступ</summary>${user.is_active ? `${vless ? '<button class="btn secondary" id="rotate-config">Перевыпустить ключ</button>' : ""}<button class="btn danger" id="disable-config">Отключить конфиг</button>` : `${vless ? '<button class="btn" id="enable-config">Включить конфиг</button>' : "<p>Архивный тип доступа. Доступно только чтение истории и удаление.</p>"}<button class="btn danger" id="purge-config">Удалить навсегда</button>`}</details><p id="config-reissue-status" role="status" hidden></p></div>`;
}
function bindConfigControls(user) {
  const path = "/api/users/" + encodeURIComponent(user.uuid);
  const reissuePath = path + "/subscription/reissue";
  button("show-config-sub", () => watchConfigReissue(reissuePath, true));
  button("open-access-member", async () => {
    const version = viewVersion;
    const members = await api("/api/members");
    if (version !== viewVersion) return;
    const member = members.find((m) => m.uuid === user.uuid);
    if (!member) throw new Error("Состояние изменилось. Откройте список участников.");
    person(member);
  });
  button("reissue-config-sub", () =>
    confirm(
      "Аварийно перевыпустить подписку?",
      "Старая ссылка будет отозвана. Xray отключит доступ по скачанным профилям после применения. Пользователю понадобится новая ссылка.",
      "Перевыпустить и отозвать доступ",
      async () => {
        const version = viewVersion;
        const result = await api(reissuePath, "POST");
        if (version !== viewVersion) return;
        if (!result.uuid) throw new Error("Сервер не вернул новый ключ");
        void configDetail({ ...user, uuid: result.uuid }, true);
      },
    ),
  );
  button("rename-config", () => editConfigName(user));
  button("export-config", () => exportConfig(user));
  button("disable-config", async () => {
    await api(path, "DELETE");
    await configDetail({ ...user, is_active: false });
  });
  button("enable-config", async () => {
    await api(path + "/enable", "POST");
    await configDetail({ ...user, is_active: true });
  });
  button("rotate-config", () =>
    confirm(
      "Перевыпустить ключ?",
      "Старый ключ перестанет работать. Все устройства потребуется настроить заново.",
      "Перевыпустить",
      async () => {
        const version = viewVersion;
        const result = await api(path + "/rotate", "POST");
        if (version !== viewVersion) return;
        const uuid = result.uuid || result.UUID;
        if (!uuid) throw new Error("Сервер не вернул новый ключ");
        void configDetail({ ...user, uuid });
        notice("Ключ заменён. Импортируйте новый конфиг на устройствах.");
      },
    ),
  );
  button("purge-config", () => {
    modal(
      `<h2>Удалить конфиг навсегда?</h2><p>История доступа и наблюдений будет удалена. Общий расход серверов сохранится и не вернёт потраченную квоту. Для подтверждения введите «УДАЛИТЬ».</p><label for="purge-word">Подтверждение</label><input id="purge-word" autocomplete="off"><button class="btn danger" id="purge-confirm">Удалить навсегда</button>`,
    );
    button("purge-confirm", async () => {
      if (document.querySelector("#purge-word").value !== "УДАЛИТЬ")
        throw new Error("Введите УДАЛИТЬ для подтверждения");
      await api(path + "/purge", "DELETE");
      dialog.close();
      await manualUsers();
    });
  });
  button("issue-config-sub", () =>
    confirm(
      "Выдать новую подписку?",
      "Прежняя ссылка подписки перестанет обновляться. Уже скачанные VLESS-профили сохранятся.",
      "Выдать подписку",
      async () => {
        const result = await api(path + "/subscription", "POST");
        showConfigSubscription(result.url);
      },
    ),
  );
  button("revoke-config-sub", () =>
    confirm(
      "Отозвать подписку?",
      "Ссылка перестанет работать. Скачанные конфиги останутся действительными; для их блокировки отключите доступ.",
      "Отозвать",
      async () => {
        await api(path + "/subscription", "DELETE");
        notice("Подписка отозвана");
      },
    ),
  );
}
function showConfigSubscription(url) {
  const importURL = subscriptionImportURL(url);
  modal(
    `<h2>Подписка Happ</h2><p class="muted">Передайте ссылку только владельцу доступа.</p><button class="btn" id="open-config-happ">Открыть в Happ</button><button class="btn secondary" id="copy-config-sub">Скопировать подписку</button><p class="secret">${esc(url)}</p>`,
  );
  button("open-config-happ", () => openExternal(importURL));
  button("copy-config-sub", () => copy(url));
}
async function watchConfigReissue(path, show, awaitingApply = false) {
  const version = viewVersion;
  const status = document.getElementById("config-reissue-status");
  const badge = document.getElementById("config-access-status");
  const controls = ["reissue-config-sub", "issue-config-sub", "revoke-config-sub", "rotate-config", "export-config"]
    .map((id) => document.getElementById(id))
    .filter(Boolean);
  clearTimeout(refreshTimer);
  function pending(value) {
    for (const control of controls) control.disabled = value;
    badge.className = value ? "badge wait" : "badge good";
    badge.textContent = value ? "Ожидаем Xray" : "Доступ разрешён";
    status.hidden = !value;
    if (value) status.textContent = "Ждём подтверждения от Xray. Новая ссылка появится после применения.";
  }
  let waiting = awaitingApply;
  for (const control of controls) control.disabled = true;
  if (waiting) pending(true);
  else {
    badge.className = "badge wait";
    badge.textContent = "Проверяем доступ";
  }
  const poll = async () => {
    if (version !== viewVersion) return;
    try {
      const result = await api(show ? path + "?link=1" : path);
      if (version !== viewVersion) return;
      waiting = result.pending;
      pending(waiting);
      if (waiting) {
        refreshTimer = setTimeout(poll, 5000);
      } else if (result.url && show) {
        if (dialog.open) {
          status.hidden = false;
          status.textContent = "Подписка готова. Откройте «Текущая подписка», чтобы скопировать ссылку.";
        } else {
          showConfigSubscription(result.url);
        }
      } else if (show) {
        notice("Сохранённая ссылка отсутствует. Выдайте ссылку Happ.");
      }
    } catch {
      if (version !== viewVersion) return;
      refreshTimer = setTimeout(poll, 5000);
      if (!waiting) badge.textContent = "Статус подписки недоступен";
      status.hidden = false;
      status.textContent = "Статус подписки недоступен. Проверьте его через «Текущая подписка».";
    }
  };
  await poll();
}
function subscriptionImportURL(raw) {
  const subscription = new URL(raw);
  if (
    subscription.protocol !== "https:" ||
    !/^\/sub\/[A-Za-z0-9_-]{43}$/.test(subscription.pathname)
  )
    throw new Error("Некорректная ссылка подписки");
  const result = new URL("/happ", subscription.origin);
  result.hash = subscription.pathname.split("/").pop();
  return result.href;
}
async function exportConfig(user) {
  const version = viewVersion;
  const data = await api(
    "/api/users/" + encodeURIComponent(user.uuid) + "/config",
  );
  if (version !== viewVersion) return;
  const profiles = data.profiles?.length
    ? data.profiles
    : [{ name: "Основной", vless_uri: data.vless_uri || data.VLESSURI }];
  modal(
    `<h2>Конфигурация VPN</h2><label for="export-profile">Профиль</label><select id="export-profile">${profiles.map((p, i) => `<option value="${i}">${esc(p.name || p.id || "Профиль")}</option>`).join("")}</select><div id="config-qr" class="qr-code"></div><p id="config-uri" class="secret"></p><button class="btn" id="copy-config-uri">Скопировать ссылку</button>`,
  );
  function render() {
    const profile =
      profiles[Number(document.querySelector("#export-profile").value) || 0];
    const uri = profile?.hysteria_uri || profile?.vless_uri || "";
    document.querySelector("#config-uri").textContent =
      uri || "Профиль недоступен";
    const target = document.querySelector("#config-qr");
    target.innerHTML = "";
    if (uri) {
      try {
        const qr = qrcode(0, "M");
        qr.addData(uri);
        qr.make();
        target.innerHTML = qr.createImgTag(4, 16, "QR-код конфигурации VPN");
      } catch {
        target.textContent = "QR-код недоступен. Скопируйте ссылку ниже.";
      }
    }
    const copyButton = document.querySelector("#copy-config-uri");
    copyButton.disabled = !uri;
    button("copy-config-uri", () => copy(uri));
  }
  document.querySelector("#export-profile").onchange = render;
  render();
}
async function loadConfigMonth(user, version) {
  const target = document.querySelector("#config-monthly"),
    month = document.querySelector("#config-month").value;
  if (!/^\d{4}-\d{2}$/.test(month)) return;
  target.textContent = "Загружаем статистику…";
  try {
    const d = await api(
      `/api/users/${encodeURIComponent(user.uuid)}/traffic?month=${month}`,
    );
    if (
      version !== viewVersion ||
      document.querySelector("#config-month").value !== month
    )
      return;
    const up = Number(d.UplinkBytes ?? d.uplink_bytes) || 0,
      down = Number(d.DownlinkBytes ?? d.downlink_bytes) || 0;
    target.innerHTML = barsHTML(
      [
        { label: "Отправлено", value: up },
        { label: "Получено", value: down },
        { label: "Всего", value: up + down },
      ],
      "Отправленный и полученный трафик за месяц",
    );
    bindBars(target);
  } catch {
    if (version !== viewVersion) return;
    target.innerHTML = panelError("Трафик за месяц", "retry-config-month");
    button("retry-config-month", () => loadConfigMonth(user, version));
  }
}
function renderActivityCard(data) {
  const signals = data.signals || [];
  return `<div class="card"><h2>Активность VPN-доступа</h2><p class="muted">Число устройств определить нельзя: один человек может менять IP, а несколько устройств — использовать один IP. Периоды считаются отдельно.</p><div class="metrics">${metric("Разные IP за 1 минуту", data.concurrent_ips, `Порог: более ${data.concurrent_threshold ?? 5}`)}${metric("Разные IP за 24 часа", data.unique_ips_24h, `Порог: более ${data.unique_ips_24h_threshold ?? 10}`)}</div>${data.suspicious ? '<p class="badge wait">Порог активности превышен</p>' : '<p class="badge good">Порог активности не превышен</p>'}${signals.map((s) => `<div class="event"><strong>${esc(s.Kind || s.kind)}</strong><span> · Оценка ${esc(s.Score ?? s.score ?? "—")}</span><small> · ${esc(dateLabel(s.CreatedAt || s.created_at))}</small></div>`).join("") || '<p class="muted">Сигналов нет.</p>'}</div>`;
}
async function loadConfigSignals(user, version) {
  const target = document.querySelector("#config-signals");
  if (!user.uuid) {
    target.innerHTML = '<div class="card empty-state"><h2>Активность VPN-доступа</h2><p>Для этого конфига не найден идентификатор доступа.</p></div>';
    return;
  }
  try {
    const data = await api(`/api/users/${encodeURIComponent(user.uuid)}/leak`);
    if (version !== viewVersion) return;
    target.innerHTML = renderActivityCard(data);
  } catch {
    if (version !== viewVersion) return;
    target.innerHTML = panelError(
      "Наблюдения активности",
      "retry-config-signals",
    );
    button("retry-config-signals", () => loadConfigSignals(user, version));
  }
}
