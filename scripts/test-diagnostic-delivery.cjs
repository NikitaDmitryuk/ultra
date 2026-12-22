const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

test('diagnostic send reports ambiguous proxy failures', async () => {
  let response;
  const context = vm.createContext({
    tg: null,
    fetch: async () => {
      if (response instanceof Error) throw response;
      return response;
    },
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../internal/bot/embed/miniapp/dashboard.js'), 'utf8'), context);
  for (const status of [502, 503, 504]) {
    response = { ok: false, status, json: async () => ({}) };
    await assert.rejects(context.relayProfilerRequest('/captures/id/send', { method: 'POST', send: true }), /доставка могла состояться/);
  }
  response = { ok: false, status: 429, json: async () => ({ error: 'send_in_progress' }) };
  await assert.rejects(context.relayProfilerRequest('/captures/id/send', { method: 'POST', send: true }), /Отправка уже выполняется/);
});
