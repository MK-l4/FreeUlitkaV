const SCHEMES = /^(vless|vmess|trojan|ss|hysteria|hysteria2|hy2|tuic):\/\/\S+$/i;
const NAME = /^[A-Za-z0-9_-]{3,40}$/;

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "");
    if (path === "/sub") return subscription(req, env, url);
    if (path === "/admin" || path.startsWith("/admin/")) {
      if (path === "/admin") return new Response(PAGE, { headers: { "content-type": "text/html; charset=utf-8" } });
      return adminApi(req, env, url, path);
    }
    return new Response("Not found", { status: 404 });
  },
};

const b64 = (s) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));

async function sha(s) {
  const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map((x) => x.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

async function listKeys(env, prefix) {
  let cursor, keys = [];
  do {
    const page = await env.KV.list({ prefix, cursor });
    keys.push(...page.keys);
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return keys;
}

async function subscription(req, env, url) {
  const name = url.searchParams.get("api") || "";
  const sub = NAME.test(name) && (await env.KV.get(`sub:${name}`, "json"));
  if (!sub) return new Response("Подписка не найдена", { status: 404 });

  // Срок действует до конца указанного дня (UTC)
  const expire = sub.expire ? Math.floor(Date.parse(`${sub.expire}T23:59:59Z`) / 1000) : 0;
  if (expire && expire < Date.now() / 1000) return new Response("Срок подписки истёк", { status: 403 });
  if (sub.total && sub.used >= sub.total) return new Response("Трафик закончился", { status: 403 });

  if (sub.devices) {
    const hwid = req.headers.get("x-hwid");
    if (!hwid) return new Response("Приложение не передаёт ID устройства", { status: 403 });
    const key = `dev:${name}:${await sha(hwid)}`;
    if (!(await env.KV.get(key))) {
      const used = (await listKeys(env, `dev:${name}:`)).length;
      if (used >= sub.devices) return new Response("Достигнут лимит устройств", { status: 403 });
      await env.KV.put(key, "1");
    }
  }

  const GB = 1024 ** 3;
  const headers = {
    "content-type": "text/plain; charset=utf-8",
    "cache-control": "no-store",
    "profile-title": `base64:${b64(sub.title || name)}`,
    "profile-update-interval": "12",
    "subscription-userinfo": `upload=0; download=${Math.round(sub.used * GB)}; total=${Math.round(sub.total * GB)}; expire=${expire}`,
  };
  if (sub.description) headers.announce = `base64:${b64(sub.description)}`;
  return new Response(b64(sub.configs.join("\n")), { headers });
}

async function adminApi(req, env, url, path) {
  if (req.method !== "GET" && req.headers.get("Origin") !== url.origin) {
    return new Response("forbidden", { status: 403 });
  }
  const name = url.searchParams.get("name") || "";

  if (path === "/admin/list") {
    return Response.json((await listKeys(env, "sub:")).map((k) => k.name.slice(4)));
  }
  if (!NAME.test(name)) return new Response("Имя: 3–40 символов, латиница, цифры, _ и -", { status: 400 });

  if (path === "/admin/item" && req.method === "GET") {
    const sub = await env.KV.get(`sub:${name}`, "json");
    return sub ? Response.json(sub) : new Response("Не найдено", { status: 404 });
  }
  if (path === "/admin/item" && req.method === "POST") {
    const old = url.searchParams.get("old") || "";
    if (old !== name && (await env.KV.get(`sub:${name}`))) {
      return new Response("Такое имя уже занято", { status: 409 });
    }
    const d = await req.json();
    const configs = (d.configs || []).map((s) => String(s).trim()).filter((s) => SCHEMES.test(s));
    if (!configs.length) return new Response("Добавьте хотя бы один конфиг", { status: 400 });
    const num = (v) => Math.max(0, Number(v) || 0);
    await env.KV.put(`sub:${name}`, JSON.stringify({
      title: String(d.title || "").slice(0, 60),
      description: String(d.description || "").slice(0, 200),
      total: num(d.total),
      used: num(d.used),
      devices: Math.floor(num(d.devices)),
      expire: /^\d{4}-\d{2}-\d{2}$/.test(d.expire) ? d.expire : "",
      configs,
    }));
    // Переименование: переносим устройства и убираем старое имя
    if (old !== name && NAME.test(old)) {
      for (const k of await listKeys(env, `dev:${old}:`)) {
        await env.KV.put(`dev:${name}:${k.name.split(":")[2]}`, "1");
        await env.KV.delete(k.name);
      }
      await env.KV.delete(`sub:${old}`);
    }
    return new Response("ok");
  }
  if (path === "/admin/item" && req.method === "DELETE") {
    await env.KV.delete(`sub:${name}`);
  }
  if ((path === "/admin/item" && req.method === "DELETE") || (path === "/admin/reset" && req.method === "POST")) {
    for (const k of await listKeys(env, `dev:${name}:`)) await env.KV.delete(k.name);
    return new Response("ok");
  }
  return new Response("Not found", { status: 404 });
}

const PAGE = `<!doctype html>
<html lang="ru"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Админка подписок</title>
<style>
:root{color-scheme:light dark}
body{padding-bottom:80px!important;font:16px system-ui,sans-serif;max-width:560px;margin:0 auto;padding:16px}
input,textarea,button,select{font:inherit;box-sizing:border-box;width:100%;padding:11px;margin:4px 0 10px;border-radius:8px;border:1px solid #8886}
button{background:#1f7a4d;color:#fff;border:0;cursor:pointer}
li{word-break:break-all;margin-bottom:8px}
li button{width:auto;padding:4px 10px;margin-left:8px;background:#a33}
.red{background:#a33}
#msg{position:fixed;left:12px;right:12px;bottom:12px;margin:0;padding:12px;border-radius:8px;background:#222;color:#fff;text-align:center}
#msg:empty{display:none}
#preview{word-break:break-all;opacity:.7;margin:0 0 12px;font-size:14px}
</style>
<h2>Подписки</h2>
<select id="list"></select>
<label>Имя в ссылке (латиница)<input id="name" placeholder="FreeUlitka" autocapitalize="off" autocorrect="off" spellcheck="false"></label>
<p id="preview"></p>
<label>Название<input id="title"></label>
<label>Описание<textarea id="description" maxlength="200"></textarea></label>
<label>Трафик, ГБ (0 = без лимита)<input id="total" type="number" min="0"></label>
<label>Использовано, ГБ<input id="used" type="number" min="0"></label>
<label>Лимит устройств (0 = без лимита)<input id="devices" type="number" min="0"></label>
<label>Действует до<input id="expire" type="date"></label>
<label>Конфиг (vless, vmess, trojan, ss, hy2, tuic)<textarea id="config"></textarea></label>
<button id="add">Добавить конфиг</button>
<ol id="configs"></ol>
<button id="save">Сохранить и получить ссылку</button>
<div id="result" hidden><input id="link" readonly><button id="copy">Скопировать ссылку</button>
<button id="reset">Сбросить устройства</button><button id="del" class="red">Удалить подписку</button></div>
<p id="msg"></p>
<script>
const $ = (id) => document.getElementById(id);
const fields = ["title","description","total","used","devices","expire"];
let configs = [], current = "";

const say = (t) => { $("msg").textContent = t; };
async function call(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) { say(await r.text()); throw new Error(r.status); }
  return r;
}
function draw() {
  $("configs").replaceChildren(...configs.map((c, i) => {
    const li = document.createElement("li");
    const b = document.createElement("button");
    b.textContent = "✕";
    b.onclick = () => { configs.splice(i, 1); draw(); };
    li.append(c.length > 70 ? c.slice(0, 70) + "…" : c, b);
    return li;
  }));
}
function preview() {
  const n = $("name").value.trim();
  $("preview").textContent = n ? "Ссылка будет: " + location.origin + "/sub/?api=" + n : "";
}
$("name").oninput = preview;
function showLink() {
  preview();
  $("result").hidden = !current;
  if (current) $("link").value = location.origin + "/sub/?api=" + current;
}
async function loadList() {
  const names = await (await call("/admin/list")).json();
  $("list").replaceChildren(new Option("➕ Новая подписка", ""), ...names.map((n) => new Option(n, n)));
  $("list").value = current;
}
$("list").onchange = async () => {
  const n = $("list").value;
  const d = n ? await (await call("/admin/item?name=" + n)).json() : {};
  current = n;
  $("name").value = n;
  fields.forEach((f) => { $(f).value = d[f] ?? ""; });
  configs = d.configs || [];
  draw(); showLink(); say("");
};
$("add").onclick = () => {
  const lines = $("config").value.split(/\\s*\\n\\s*/).map((s) => s.trim()).filter(Boolean);
  const good = lines.filter((s) => /^(vless|vmess|trojan|ss|hysteria|hysteria2|hy2|tuic):\\/\\/\\S+$/i.test(s));
  if (!good.length || good.length !== lines.length) return say("Проверьте конфиг: неизвестный формат или пробелы");
  configs.push(...good);
  $("config").value = "";
  draw(); say("Добавлено. Не забудьте сохранить.");
};
$("save").onclick = async () => {
  if ($("config").value.trim()) {
    $("add").onclick();
    if ($("config").value.trim()) return;
  }
  const name = $("name").value.trim();
  const body = { configs };
  fields.forEach((f) => { body[f] = $(f).value; });
  await call("/admin/item?name=" + encodeURIComponent(name) + "&old=" + encodeURIComponent(current),
    { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  current = name;
  showLink();
  const list = $("list");
  const names = [...list.options].map((o) => o.value).filter((v) => v && v !== list.value && v !== name);
  list.replaceChildren(new Option("➕ Новая подписка", ""), ...[...names, name].map((n) => new Option(n, n)));
  list.value = name;
  try { await navigator.clipboard.writeText($("link").value); say("Сохранено ✅ Ссылка скопирована"); }
  catch { say("Сохранено ✅"); }
};
$("copy").onclick = async () => { await navigator.clipboard.writeText($("link").value); say("Скопировано"); };
$("reset").onclick = async () => { await call("/admin/reset?name=" + current, { method: "POST" }); say("Устройства сброшены"); };
let armed = false;
$("del").onclick = async () => {
  if (!armed) { armed = true; say("Нажмите «Удалить» ещё раз для подтверждения"); setTimeout(() => armed = false, 4000); return; }
  await call("/admin/item?name=" + current, { method: "DELETE" });
  location.reload();
};
loadList();
</script></html>`;
