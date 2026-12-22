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
  return `<div class="card"><div class="row wrap"><h2>Управление конфигом</h2><span id="config-access-status" class="badge ${user.is_active ? "good" : "bad"}">${user.is_active ? "Доступ разрешён" : "Доступ отключён"}</span></div><button class="btn secondary" id="copy-config-uuid">Скопировать UUID</button><button class="btn secondary" id="rename-config">Переименовать</button>${vless && user.is_active ? `<button class="btn" id="export-config">Конфигурация и QR-код</button>${manualSubscription}` : ""}<details><summary>Изменить доступ</summary>${user.is_active ? `${vless ? '<button class="btn secondary" id="rotate-config">Перевыпустить ключ</button>' : ""}<button class="btn danger" id="disable-config">Отключить конфиг</button>` : `${vless ? '<button class="btn" id="enable-config">Включить конфиг</button>' : "<p>Архивный тип доступа. Доступно только чтение истории и удаление.</p>"}<button class="btn danger" id="purge-config">Удалить навсегда</button>`}</details><p id="config-reissue-status" role="status" hidden></p></div>`;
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
        const version = viewVersion, hideVersion = pageHideVersion;
        const result = await api(reissuePath, "POST");
        if (version !== viewVersion) return;
        if (!result.uuid) throw new Error("Сервер не вернул новый ключ");
        void configDetail({ ...user, uuid: result.uuid }, hideVersion === pageHideVersion);
      },
    ),
  );
  button("rename-config", () => editConfigName(user));
  button("copy-config-uuid", async () => {
    const version = viewVersion, dialogVersion = modalVersion;
    const current = () => version === viewVersion && dialogVersion === modalVersion && !dialog.open;
    try {
      await navigator.clipboard.writeText(user.uuid);
      if (current()) notice("Скопировано. Передавайте данные только доверенному получателю.");
    } catch {
      if (current()) notice("Не удалось скопировать. Проверьте доступ к буферу обмена.");
    }
  }, () => document.getElementById("copy-config-uuid")?.dataset.reissueBlocked === "true");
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
        const version = viewVersion, hideVersion = pageHideVersion, dialogVersion = modalVersion;
        const result = await api(path + "/subscription", "POST");
        if (version !== viewVersion || hideVersion !== pageHideVersion || dialogVersion !== modalVersion || !dialog.open) return;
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
let configReissueGeneration = 0;
async function watchConfigReissue(path, show, awaitingApply = false) {
  const version = viewVersion;
  const generation = ++configReissueGeneration;
  const current = () => version === viewVersion && generation === configReissueGeneration;
  const hideVersion = pageHideVersion;
  const status = document.getElementById("config-reissue-status");
  const badge = document.getElementById("config-access-status");
  const controls = ["reissue-config-sub", "issue-config-sub", "revoke-config-sub", "rotate-config", "export-config", "copy-config-uuid"]
    .map((id) => document.getElementById(id))
    .filter(Boolean);
  clearTimeout(refreshTimer);
  function pending(value) {
    for (const control of controls) {
      control.dataset.reissueBlocked = String(value);
      control.disabled = value;
    }
    badge.className = value ? "badge wait" : "badge good";
    badge.textContent = value ? "Ожидаем Xray" : "Доступ разрешён";
    status.hidden = !value;
    if (value) status.textContent = "Ждём подтверждения от Xray. Новая ссылка появится после применения.";
  }
  let waiting = awaitingApply;
  for (const control of controls) {
    control.dataset.reissueBlocked = "true";
    control.disabled = true;
  }
  if (waiting) pending(true);
  else {
    badge.className = "badge wait";
    badge.textContent = "Проверяем доступ";
  }
  const poll = async () => {
    if (!current()) return;
    try {
      const result = await api(show ? path + "?link=1" : path);
      if (!current()) return;
      waiting = result.pending;
      pending(waiting);
      if (waiting) {
        refreshTimer = setTimeout(poll, 5000);
      } else if (result.url && show) {
        if (dialog.open || hideVersion !== pageHideVersion) {
          status.hidden = false;
          status.textContent = "Подписка готова. Откройте «Текущая подписка», чтобы скопировать ссылку.";
        } else {
          showConfigSubscription(result.url);
        }
      } else if (show) {
        notice("Сохранённая ссылка отсутствует. Выдайте ссылку Happ.");
      }
    } catch {
      if (!current()) return;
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
async function copyConfigSecret(value, isCurrent) {
  if (!value) throw new Error("Данные недоступны");
  const status = document.querySelector("#config-copy-status");
  const error = document.querySelector("#dialog-error");
  status.hidden = true;
  error.hidden = true;
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    if (isCurrent()) showActionError(new Error("Не удалось скопировать. Проверьте доступ к буферу обмена."), error);
    return;
  }
  if (isCurrent()) {
    status.textContent = "Скопировано. Передавайте данные только доверенному получателю.";
    status.hidden = false;
  }
}

async function exportConfig(user) {
  const version = viewVersion;
  const dialogVersion = modalVersion;
  let data;
  try {
    data = await api(
      "/api/users/" + encodeURIComponent(user.uuid) + "/config",
    );
  } catch (error) {
    if (version !== viewVersion || dialogVersion !== modalVersion) return;
    throw error;
  }
  if (version !== viewVersion || dialogVersion !== modalVersion) return;
  const profiles = Array.isArray(data.profiles) ? [...data.profiles] : [];
  if (data.vless_uri || data.xray_client_json || data.full_xray_config_base64)
    profiles.push({ ...data, name: "Основной · совместимость" });
  if (!profiles.length) throw new Error("Профили недоступны");
  modal(
    `<h2>Конфигурация VPN</h2><p>Данные содержат ключ доступа. Передавайте их только доверенному получателю.</p><p id="config-copy-status" role="status" hidden></p><label for="export-profile">Профиль</label><select id="export-profile">${profiles.map((p, i) => `<option value="${i}">${esc(p.name || p.id || "Профиль")}</option>`).join("")}</select><div id="config-qr" class="qr-code"></div><p id="config-uri" class="secret"></p><button class="btn" id="copy-config-uri">Скопировать ссылку</button><button class="btn secondary" id="copy-config-outbound">Скопировать Xray outbound JSON</button><button class="btn secondary" id="copy-config-base64">Скопировать полный профиль base64</button>`,
  );
  const exportDialogVersion = modalVersion;
  const isCurrent = () => version === viewVersion && exportDialogVersion === modalVersion && dialog.open;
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
    button("copy-config-uri", () => copyConfigSecret(uri, isCurrent), () => !isCurrent() || !selectedValue("uri"));
    const outbound = profile?.xray_client_json;
    const outboundJSON = outbound && typeof outbound === "object" && !Array.isArray(outbound) && Object.keys(outbound).length ? JSON.stringify(outbound) : "";
    const base64 = typeof profile?.full_xray_config_base64 === "string" ? profile.full_xray_config_base64 : "";
    document.querySelector("#copy-config-outbound").disabled = !outboundJSON;
    document.querySelector("#copy-config-base64").disabled = !base64;
    button("copy-config-outbound", () => copyConfigSecret(outboundJSON, isCurrent), () => !isCurrent() || !selectedValue("outbound"));
    button("copy-config-base64", () => copyConfigSecret(base64, isCurrent), () => !isCurrent() || !selectedValue("base64"));
  }
  function selectedValue(kind) {
    const profile = profiles[Number(document.querySelector("#export-profile").value) || 0];
    if (kind === "uri") return profile?.hysteria_uri || profile?.vless_uri;
    if (kind === "base64") return typeof profile?.full_xray_config_base64 === "string" && profile.full_xray_config_base64;
    const outbound = profile?.xray_client_json;
    return outbound && typeof outbound === "object" && !Array.isArray(outbound) && Object.keys(outbound).length;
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
