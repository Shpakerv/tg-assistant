export default {
  async fetch(request, env, ctx) {
    if (request.method === "GET") return Response.json({ ok: true, service: "Dialog Assistant", status: "running" });
    if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });
    if (!env.WEBHOOK_SECRET || request.headers.get("X-Telegram-Bot-Api-Secret-Token") !== env.WEBHOOK_SECRET) return new Response("Unauthorized", { status: 401 });
    let update;
    try {
      update = await request.json();
    } catch (error) {
      console.error("Invalid Telegram update JSON:", error);
      return new Response("Bad Request", { status: 400 });
    }
    ctx.waitUntil(handleUpdate(update, env).catch(error => {
      console.error("Background update failed:", error);
    }));
    return Response.json({ ok: true });
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(sendSubscriptionReminders(env));
  }
};

async function hmacSha256(keyBytes, message) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}
function hexOf(bytes) { return Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join(""); }

const EXTRA_ADMIN_IDS = ["8700268154"];
function isAdmin(userId, env) {
  const ids = [env.ADMIN_ID, ...EXTRA_ADMIN_IDS, ...(env.ADMIN_IDS || "").split(",")]
    .map(value => String(value || "").trim()).filter(Boolean);
  return ids.includes(String(userId));
}
async function authorizeMiniApp(request, env) {
  const initData = request.headers.get("X-Telegram-Init-Data") || "";
  if (!initData || !env.BOT_TOKEN || !env.ADMIN_ID) throw Object.assign(new Error("Открой приложение через Telegram-бота."), { status: 401 });
  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash) throw Object.assign(new Error("Не удалось проверить вход Telegram."), { status: 401 });
  const entries = [];
  for (const [key, value] of params.entries()) if (key !== "hash") entries.push([key, value]);
  entries.sort((a,b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
  const checkString = entries.map(([k,v]) => k + "=" + v).join("\n");
  const secret = await hmacSha256(new TextEncoder().encode("WebAppData"), env.BOT_TOKEN);
  const expected = hexOf(await hmacSha256(secret, checkString));
  if (expected.length !== hash.length || !crypto.subtle) throw Object.assign(new Error("Проверка Telegram не пройдена."), { status: 401 });
  let diff = 0;
  for (let i=0;i<hash.length;i++) diff |= hash.charCodeAt(i) ^ expected.charCodeAt(i);
  if (diff !== 0) throw Object.assign(new Error("Недействительные данные Telegram."), { status: 401 });
  const authDate = Number(params.get("auth_date") || 0);
  if (!authDate || Math.floor(Date.now()/1000)-authDate > 86400) throw Object.assign(new Error("Сеанс устарел. Закрой и снова открой приложение."), { status: 401 });
  let user;
  try { user = JSON.parse(params.get("user") || "{}"); } catch { user = {}; }
  if (!isAdmin(user.id, env)) throw Object.assign(new Error("Доступ разрешён только администратору."), { status: 403 });
  return user;
}
async function miniAppAction(url, request, env, user) {
  const path = url.pathname;
  if (path === "/api/backup") {
    const result = await createBackup(env);
    return { message: "Резервная копия отправлена в Telegram.", rows: result.rows, sizeMb: result.sizeMb };
  }
  if (path === "/api/export") {
    const body = await request.json().catch(() => ({}));
    const chatId = String(body.chat_id || "");
    if (!chatId) throw new Error("Не выбран чат для экспорта.");
    const rows = await env.DB.prepare(`
      SELECT m.sender_name,m.text,m.caption,m.media_type,m.is_deleted,m.message_date,m.message_id,
        c.title,c.username
      FROM messages m
      LEFT JOIN chats c ON c.chat_id=m.chat_id
      WHERE m.chat_id=?
      ORDER BY m.message_date ASC LIMIT 10000
    `).bind(chatId).all();
    const items = rows.results || [];
    if (!items.length) throw new Error("В этом чате пока нет сохранённых сообщений.");
    const title = items[0].title || (items[0].username ? "@" + items[0].username : chatId);
    const lines = ["Dialog Assistant — экспорт переписки","Чат: " + title,"ID чата: " + chatId,
      "Сообщений в файле: " + items.length,"","========================================",""];
    for (const m of items) {
      const stamp = new Date(Number(m.message_date) * 1000).toLocaleString("ru-RU", { timeZone: "UTC" });
      lines.push((m.is_deleted ? "[УДАЛЕНО] " : "") + stamp);
      lines.push("Автор: " + (m.sender_name || "Неизвестен"));
      lines.push("ID сообщения: " + m.message_id);
      lines.push(m.text || m.caption || (m.media_type ? "[" + m.media_type + "]" : "[без текста]"));
      lines.push("----------------------------------------","");
    }
    return { filename: "tg-assistant-chat-" + chatId.replace(/[^0-9-]/g,"") + ".txt",
      title, count: items.length, content: "\uFEFF" + lines.join("\n") };
  }
  throw Object.assign(new Error("Действие не найдено."), { status: 404 });
}

async function miniAppApi(url, env, user) {
  const path = url.pathname;
  if (path === "/api/stats") {
    const stats = await env.DB.prepare(`SELECT
      (SELECT COUNT(*) FROM messages) AS messages,
      (SELECT COUNT(*) FROM message_versions) AS versions,
      (SELECT COUNT(*) FROM events WHERE event_type='deleted') AS deletions,
      (SELECT COUNT(*) FROM chats) AS chats,
      (SELECT COUNT(*) FROM business_connections WHERE is_enabled=1) AS connections
    `).first();
    if (!stats) throw new Error("Не удалось получить статистику из базы данных.");
    return { messages: stats.messages || 0, versions: stats.versions || 0, deletions: stats.deletions || 0, chats: stats.chats || 0, connections: stats.connections || 0 };
  }
  if (path === "/api/chats") {
    const rows = await env.DB.prepare(`SELECT c.chat_id, c.title, c.username, c.last_seen_at, COUNT(m.message_id) AS message_count,
      SUM(CASE WHEN m.is_deleted=1 THEN 1 ELSE 0 END) AS deleted_count,
      SUM(CASE WHEN EXISTS (SELECT 1 FROM message_versions v WHERE v.business_connection_id=m.business_connection_id AND v.chat_id=m.chat_id AND v.message_id=m.message_id) THEN 1 ELSE 0 END) AS edited_count
      FROM chats c LEFT JOIN messages m ON m.business_connection_id=c.business_connection_id AND m.chat_id=c.chat_id
      GROUP BY c.business_connection_id,c.chat_id ORDER BY c.last_seen_at DESC LIMIT 100`).all();
    return rows.results || [];
  }
  if (path === "/api/recent") {
    const rows = await env.DB.prepare(`SELECT m.chat_id,m.message_id,m.sender_name,m.text,m.caption,m.media_type,m.is_deleted,m.message_date,c.title,c.username
      FROM messages m LEFT JOIN chats c ON c.business_connection_id=m.business_connection_id AND c.chat_id=m.chat_id
      ORDER BY m.created_at DESC LIMIT 50`).all();
    return rows.results || [];
  }
  if (path === "/api/search") {
    const q = (url.searchParams.get("q") || "").trim().slice(0,100);
    if (!q) return [];
    const p = "%" + q + "%";
    const rows = await env.DB.prepare(`SELECT m.chat_id,m.message_id,m.sender_name,m.text,m.caption,m.media_type,m.is_deleted,m.message_date,c.title,c.username
      FROM messages m LEFT JOIN chats c ON c.business_connection_id=m.business_connection_id AND c.chat_id=m.chat_id
      WHERE m.text LIKE ? OR m.caption LIKE ? OR m.sender_name LIKE ? OR c.title LIKE ? OR c.username LIKE ?
      ORDER BY m.message_date DESC LIMIT 50`).bind(p,p,p,p,p).all();
    return rows.results || [];
  }
  if (path === "/api/conversation") {
    const chatId = url.searchParams.get("chat_id");
    const offset = Math.max(0, Math.min(100000, Number(url.searchParams.get("offset") || 0)));
    if (!chatId) throw new Error("Не указан чат.");
    const mode = url.searchParams.get("mode") === "all" ? "all" : "events";
    const filter = mode === "all" ? "" : " AND (m.is_deleted=1 OR EXISTS (SELECT 1 FROM message_versions v WHERE v.business_connection_id=m.business_connection_id AND v.chat_id=m.chat_id AND v.message_id=m.message_id))";
    const total = await env.DB.prepare("SELECT COUNT(*) AS n FROM messages m WHERE m.chat_id=?" + filter).bind(chatId).first();
    const rows = await env.DB.prepare(`SELECT m.chat_id,m.message_id,m.sender_id,m.sender_name,m.text,m.caption,m.media_type,m.is_deleted,m.message_date,
      CASE WHEN m.sender_id=bc.owner_user_id THEN 1 ELSE 0 END AS is_outgoing,
      CASE WHEN EXISTS (SELECT 1 FROM message_versions v WHERE v.business_connection_id=m.business_connection_id AND v.chat_id=m.chat_id AND v.message_id=m.message_id) THEN 1 ELSE 0 END AS is_edited
      FROM messages m LEFT JOIN business_connections bc ON bc.id=m.business_connection_id WHERE m.chat_id=?` + filter + " ORDER BY m.message_date DESC LIMIT 30 OFFSET ?").bind(chatId,offset).all();
    return { total: total?.n || 0, offset, mode, messages: rows.results || [] };
  }
  if (path === "/api/history") {
    const chatId=url.searchParams.get("chat_id"), messageId=url.searchParams.get("message_id");
    if (!chatId || !messageId) throw new Error("Не указано сообщение.");
    const current=await env.DB.prepare("SELECT sender_name,text,caption,media_type,is_deleted,message_date FROM messages WHERE chat_id=? AND message_id=? ORDER BY updated_at DESC LIMIT 1").bind(chatId,messageId).first();
    const versions=await env.DB.prepare("SELECT text,caption,version_date FROM message_versions WHERE chat_id=? AND message_id=? ORDER BY version_date ASC").bind(chatId,messageId).all();
    return { current: current || null, versions: versions.results || [] };
  }
  if (path === "/api/events") {
    const rows=await env.DB.prepare(`SELECT event_type,event_date,details,chat_id,message_id FROM events ORDER BY event_date DESC LIMIT 100`).all();
    return rows.results || [];
  }
  throw Object.assign(new Error("Раздел не найден."), { status: 404 });
}

async function createBackup(env) {
  const tableNames = ["business_connections", "chats", "messages", "message_versions", "events"];
  const backup = {
    service: "TG Assistant",
    format_version: 1,
    created_at: new Date().toISOString(),
    tables: {}
  };
  for (const table of tableNames) {
    const result = await env.DB.prepare("SELECT * FROM " + table).all();
    backup.tables[table] = result.results || [];
  }
  const json = JSON.stringify(backup, null, 2);
  const bytes = new TextEncoder().encode(json);
  const sizeMb = bytes.length / (1024 * 1024);
  if (sizeMb > 45) throw new Error("Резервная копия больше 45 МБ (" + sizeMb.toFixed(1) + " МБ).");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const form = new FormData();
  form.append("chat_id", String(env.ADMIN_ID));
  form.append("caption", "🛡 Резервная копия Dialog Assistant\nСоздана: " + backup.created_at +
    "\nРазмер: " + sizeMb.toFixed(2) + " МБ");
  form.append("document", new Blob([bytes], { type: "application/json" }), "tg-assistant-backup-" + stamp + ".json");
  const response = await fetch("https://api.telegram.org/bot" + env.BOT_TOKEN + "/sendDocument", {
    method: "POST",
    body: form
  });
  const result = await response.json();
  if (!result.ok) throw new Error(result.description || "Не удалось отправить резервную копию");
  return { rows: Object.fromEntries(tableNames.map(name => [name, backup.tables[name].length])), sizeMb };
}

const BACKUP_TABLES = ["business_connections", "chats", "messages", "message_versions", "events"];
const RESTORE_DELETE_ORDER = ["events", "message_versions", "messages", "chats", "business_connections"];

async function readBackupDocument(message, env) {
  const doc = message.reply_to_message?.document;
  if (!doc?.file_id) throw new Error("Ответь командой /restore на сообщение с JSON-файлом резервной копии.");
  if (doc.file_size && doc.file_size > 19 * 1024 * 1024) throw new Error("Файл слишком большой для безопасной загрузки через Telegram.");
  const fileInfo = await tg("getFile", { file_id: doc.file_id }, env);
  if (!fileInfo.file_path) throw new Error("Telegram не вернул путь к файлу.");
  const response = await fetch("https://api.telegram.org/file/bot" + env.BOT_TOKEN + "/" + fileInfo.file_path);
  if (!response.ok) throw new Error("Не удалось скачать резервную копию из Telegram.");
  const raw = await response.text();
  let backup;
  try { backup = JSON.parse(raw); } catch { throw new Error("Файл не является корректным JSON."); }
  if (backup?.service !== "TG Assistant" || backup?.format_version !== 1 || !backup.tables) {
    throw new Error("Это не поддерживаемая резервная копия Dialog Assistant.");
  }
  for (const table of BACKUP_TABLES) {
    if (!Array.isArray(backup.tables[table])) throw new Error("В копии отсутствует таблица " + table + ".");
  }
  return backup;
}

async function validateBackupForRestore(backup, env) {
  const schemas = {};
  let rowCount = 0;
  for (const table of BACKUP_TABLES) {
    const info = await env.DB.prepare("PRAGMA table_info(" + table + ")").all();
    const columns = (info.results || []).map(x => x.name);
    if (!columns.length) throw new Error("Не удалось проверить структуру таблицы " + table + ".");
    schemas[table] = columns;
    const rows = backup.tables[table];
    rowCount += rows.length;
    for (const row of rows) {
      if (!row || typeof row !== "object" || Array.isArray(row)) throw new Error("Некорректная запись в таблице " + table + ".");
      const keys = Object.keys(row);
      if (keys.length !== columns.length || columns.some(c => !Object.prototype.hasOwnProperty.call(row, c)) ||
          keys.some(k => !columns.includes(k))) {
        throw new Error("Структура записей таблицы " + table + " не совпадает с текущей базой. Восстановление отменено.");
      }
    }
  }
  if (rowCount > 500) throw new Error("В копии " + rowCount + " записей. Пока безопасно восстанавливаются копии до 500 записей за один запуск.");
  return { schemas, rowCount };
}

async function restoreBackupFromMessage(message, env, confirmed) {
  const backup = await readBackupDocument(message, env);
  const { schemas, rowCount } = await validateBackupForRestore(backup, env);
  const counts = BACKUP_TABLES.map(t => t + ": " + backup.tables[t].length).join("\n");
  if (!confirmed) {
    await tg("sendMessage", {
      chat_id: message.chat.id,
      text: "🔍 Резервная копия проверена.\nДата создания: " + (backup.created_at || "не указана") +
        "\nВсего записей: " + rowCount + "\n\n" + counts +
        "\n\n⚠️ Подтверждение заменит текущие данные во всех пяти таблицах. " +
        "Перед заменой будет отправлена дополнительная резервная копия.\n\n" +
        "Если всё верно, ответь на ТОТ ЖЕ JSON-файл командой /restore CONFIRM. До подтверждения база не меняется."
    }, env);
    return;
  }
  await createBackup(env);
  const statements = [];
  for (const table of RESTORE_DELETE_ORDER) {
    statements.push(env.DB.prepare("DELETE FROM " + table));
  }
  for (const table of BACKUP_TABLES) {
    const columns = schemas[table];
    const quoted = columns.map(c => '"' + c.replace(/"/g, '""') + '"').join(", ");
    const placeholders = columns.map(() => "?").join(", ");
    for (const row of backup.tables[table]) {
      statements.push(env.DB.prepare("INSERT INTO " + table + " (" + quoted + ") VALUES (" + placeholders + ")")
        .bind(...columns.map(c => row[c])));
    }
  }
  await env.DB.batch(statements);
  await tg("sendMessage", {
    chat_id: message.chat.id,
    text: "✅ Восстановление завершено.\n" + counts +
      "\n\nТекущие данные заменены содержимым резервной копии от " + (backup.created_at || "неизвестной даты") + "."
  }, env);
}

async function tg(method, payload, env) {
  const r = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  const j = await r.json();
  if (!j.ok) throw new Error(j.description || `Telegram ${method} failed`);
  return j.result;
}

async function notify(text, env, chatId = env.ADMIN_ID) {
  if (!chatId) return;
  await tg("sendMessage", {
    chat_id: chatId, text: text.slice(0, 4000), disable_web_page_preview: true
  }, env);
}

async function notifyBusiness(text, businessConnectionId, env) {
  if (!businessConnectionId) return;
  const connection = await env.DB.prepare(
    "SELECT user_chat_id FROM business_connections WHERE id=? AND is_enabled=1"
  ).bind(businessConnectionId).first();
  if (connection?.user_chat_id) {
    await notify(text, env, connection.user_chat_id);
  }
}

function menuKeyboard() {
  return { inline_keyboard: [
    [{ text: "🚀 Открыть Dialog Assistant", web_app: { url: "https://tg-assistant.loltop231234.workers.dev/app" } }],
    [{ text: "💬 Архив чатов", callback_data: "menu:chats" }, { text: "🕘 Последние сообщения", callback_data: "menu:recent" }],
    [{ text: "📊 Статистика архива", callback_data: "menu:stats" }, { text: "ℹ️ Как пользоваться", callback_data: "menu:help" }],
    [{ text: "🔎 Найти сообщение", callback_data: "menu:search" }],
    [{ text: "🛠 Админ-панель", callback_data: "menu:admin" }]
  ] };
}

async function showMenu(chatId, env, messageId) {
  const payload = {
    chat_id: chatId,
    text: "🗂 Главное меню Dialog Assistant\n\nУправляй архивом переписок: открывай чаты, просматривай последние сообщения, ищи по истории и проверяй статистику.",
    reply_markup: menuKeyboard()
  };
  if (messageId) {
    payload.message_id = messageId;
    await tg("editMessageText", payload, env);
  } else {
    await tg("sendMessage", payload, env);
  }
}

async function editPanel(chatId, messageId, text, env) {
  const payload = {
    chat_id: chatId, text: text.slice(0, 3900),
    reply_markup: { inline_keyboard: [[{ text: "⬅️ Главное меню", callback_data: "menu:home" }]] }
  };
  if (messageId) {
    payload.message_id = messageId;
    await tg("editMessageText", payload, env);
  } else {
    await tg("sendMessage", payload, env);
  }
}

async function showChats(chatId, env, messageId) {
  const rows = await env.DB.prepare(`
    SELECT c.chat_id, c.title, c.username, c.last_seen_at,
      COUNT(m.message_id) AS message_count
    FROM chats c
    LEFT JOIN messages m
      ON m.business_connection_id=c.business_connection_id AND m.chat_id=c.chat_id
    GROUP BY c.business_connection_id, c.chat_id
    ORDER BY c.last_seen_at DESC
    LIMIT 10
  `).all();
  const items = rows.results || [];
  const keyboard = items.map(c => [{
    text: (c.title || (c.username ? "@" + c.username : String(c.chat_id))).slice(0, 40) +
      " · " + c.message_count + " сообщ.",
    callback_data: "chat:" + c.chat_id
  }]);
  keyboard.push([{ text: "⬅️ В меню", callback_data: "menu:home" }]);
  const payload = {
    chat_id: chatId,
    text: items.length ? "💬 Выбери чат, чтобы открыть переписку:" : "Пока нет сохранённых чатов.",
    reply_markup: { inline_keyboard: keyboard }
  };
  if (messageId) {
    payload.message_id = messageId;
    await tg("editMessageText", payload, env);
  } else {
    await tg("sendMessage", payload, env);
  }
}

async function showConversation(chatId, targetChatId, env, messageId, offset = 0, filter = null) {
  const pageSize = 10;
  let where = "m.chat_id=?";
  const binds = [targetChatId];
  let heading = "";
  if (filter?.type === "search") {
    where += " AND (m.text LIKE ? OR m.caption LIKE ? OR m.sender_name LIKE ?)";
    const p = "%" + filter.value + "%";
    binds.push(p, p, p);
    heading = "\nФильтр: " + filter.value;
  } else if (filter?.type === "date") {
    where += " AND m.message_date>=? AND m.message_date<?";
    binds.push(filter.start, filter.end);
    heading = "\nДата: " + filter.label;
  }
  const total = await env.DB.prepare("SELECT COUNT(*) AS n FROM messages m WHERE " + where)
    .bind(...binds).first();
  const rows = await env.DB.prepare(`
    SELECT m.chat_id, m.message_id, m.sender_name, m.text, m.caption, m.media_type,
      m.is_deleted, m.message_date, c.title, c.username,
      CASE WHEN EXISTS (SELECT 1 FROM message_versions v WHERE v.business_connection_id=m.business_connection_id AND v.chat_id=m.chat_id AND v.message_id=m.message_id) THEN 1 ELSE 0 END AS is_edited
    FROM messages m
    LEFT JOIN chats c ON c.business_connection_id=m.business_connection_id AND c.chat_id=m.chat_id
    WHERE ` + where + `
    ORDER BY m.message_date DESC LIMIT ? OFFSET ?
  `).bind(...binds, pageSize, offset).all();
  const items = rows.results || [];
  const title = items[0]?.title || items[0]?.username && "@" + items[0].username || targetChatId;
  const body = items.length ? items.map(m => {
    const value = (m.text || m.caption || (m.media_type ? "[" + m.media_type + "]" : "[без текста]"))
      .replace(/\\s+/g, " ").slice(0, 160);
    const stamp = new Date(Number(m.message_date) * 1000).toLocaleString("ru-RU", { timeZone: "UTC" });
    return (m.is_deleted ? "🗑 УДАЛЕНО · " : (m.is_edited ? "✏️ ИЗМЕНЕНО · " : "")) +
      (m.sender_name || "Неизвестен") + " · " + stamp +
      "\n" + value + "\nID: " + m.message_id;
  }).join("\n\n") : "Сообщений по этому запросу не найдено.";
  const keyboard = items.slice().reverse().slice(0, 8).map(m => [{
    text: "🕘 История " + m.message_id,
    callback_data: "hist:" + m.chat_id + ":" + m.message_id
  }]);
  const nav = [];
  if (offset > 0) nav.push({ text: "⬅️ Предыдущие", callback_data: "chatpage:" + targetChatId + ":" + Math.max(0, offset - pageSize) });
  if (offset + pageSize < (total?.n || 0)) nav.push({ text: "Следующие ➡️", callback_data: "chatpage:" + targetChatId + ":" + (offset + pageSize) });
  if (nav.length) keyboard.push(nav);
  keyboard.push([{ text: "🔎 Поиск в чате", callback_data: "chatsearchhelp:" + targetChatId },
    { text: "📅 По дате", callback_data: "chatdatehelp:" + targetChatId }]);
  keyboard.push([{ text: "📄 Экспорт TXT", callback_data: "export:" + targetChatId }]);
  keyboard.push([{ text: "⬅️ К чатам", callback_data: "menu:chats" }]);
  const payload = {
    chat_id: chatId,
    text: ("💬 Архив чата: " + title + heading + "\nСтраница " + (Math.floor(offset / pageSize) + 1) +
      " · Всего: " + (total?.n || 0) + "\n\n" + body).slice(0, 3900),
    reply_markup: { inline_keyboard: keyboard }
  };
  if (messageId) {
    payload.message_id = messageId;
    await tg("editMessageText", payload, env);
  } else {
    await tg("sendMessage", payload, env);
  }
}


async function exportConversation(chatId, targetChatId, env) {
  const rows = await env.DB.prepare(`
    SELECT m.sender_name, m.text, m.caption, m.media_type, m.is_deleted, m.message_date,
      m.message_id, c.title, c.username
    FROM messages m
    LEFT JOIN chats c ON c.business_connection_id=m.business_connection_id AND c.chat_id=m.chat_id
    WHERE m.chat_id=?
    ORDER BY m.message_date ASC
    LIMIT 10000
  `).bind(targetChatId).all();
  const items = rows.results || [];
  if (!items.length) return notify("В этом чате пока нет сохранённых сообщений.", env);
  const title = items[0].title || (items[0].username ? "@" + items[0].username : String(targetChatId));
  const lines = [
    "Dialog Assistant — экспорт переписки",
    "Чат: " + title,
    "ID чата: " + targetChatId,
    "Сообщений в файле: " + items.length,
    "",
    "========================================",
    ""
  ];
  for (const m of items) {
    const stamp = new Date(Number(m.message_date) * 1000).toLocaleString("ru-RU", { timeZone: "UTC" });
    const content = m.text || m.caption || (m.media_type ? "[" + m.media_type + "]" : "[без текста]");
    lines.push((m.is_deleted ? "[УДАЛЕНО] " : "") + stamp);
    lines.push("Автор: " + (m.sender_name || "Неизвестен"));
    lines.push("ID сообщения: " + m.message_id);
    lines.push(content);
    lines.push("----------------------------------------");
    lines.push("");
  }
  const blob = new Blob(["\uFEFF" + lines.join("\n")], { type: "text/plain;charset=utf-8" });
  const form = new FormData();
  form.append("chat_id", String(chatId));
  form.append("caption", "📄 Архив переписки: " + title + "\nСообщений: " + items.length +
    (items.length === 10000 ? "\nДостигнут лимит одного экспорта — 10 000 сообщений." : ""));
  form.append("document", blob, "chat-" + String(targetChatId).replace(/[^0-9-]/g, "") + ".txt");
  const response = await fetch("https://api.telegram.org/bot" + env.BOT_TOKEN + "/sendDocument", {
    method: "POST",
    body: form
  });
  const result = await response.json();
  if (!result.ok) throw new Error(result.description || "Не удалось отправить TXT-файл");
}

async function showMessageHistory(chatId, targetChatId, messageIdToFind, env, panelMessageId) {
  const current = await env.DB.prepare(`
    SELECT business_connection_id, sender_name, text, caption, media_type, is_deleted, message_date
    FROM messages WHERE chat_id=? AND message_id=?
    ORDER BY updated_at DESC LIMIT 1
  `).bind(targetChatId, messageIdToFind).first();
  const versions = await env.DB.prepare(`
    SELECT text, caption, version_date FROM message_versions
    WHERE chat_id=? AND message_id=? ORDER BY version_date ASC
  `).bind(targetChatId, messageIdToFind).all();
  const old = versions.results || [];
  if (!current && !old.length) return editPanel(chatId, panelMessageId, "История этого сообщения не найдена.", env);
  const lines = old.map((v, i) => {
    const stamp = new Date(Number(v.version_date)).toLocaleString("ru-RU", { timeZone: "UTC" });
    return (i + 1) + ". Предыдущая версия · " + stamp + "\n" + (v.text || v.caption || "[медиа без текста]");
  });
  if (current) {
    const stamp = new Date(Number(current.message_date) * 1000).toLocaleString("ru-RU", { timeZone: "UTC" });
    lines.push("Текущая сохранённая версия · " + stamp + (current.is_deleted ? " · удалено" : "") +
      "\n" + (current.text || current.caption || (current.media_type ? "[" + current.media_type + "]" : "[без текста]")));
  }
  await editPanel(chatId, panelMessageId,
    "🕘 История сообщения " + messageIdToFind + "\nАвтор: " + (current?.sender_name || "неизвестен") +
    "\n\n" + lines.join("\n\n"), env);
}

async function showRecent(chatId, env, messageId) {
  const rows = await env.DB.prepare(`
    SELECT m.sender_name, m.text, m.caption, m.media_type, m.is_deleted,
      m.message_date, c.title, c.username, m.chat_id
    FROM messages m
    LEFT JOIN chats c ON c.chat_id=m.chat_id
    ORDER BY m.created_at DESC
    LIMIT 8
  `).all();
  const items = rows.results || [];
  const body = items.length ? items.map((m, i) => {
    const chat = m.title || (m.username ? "@" + m.username : m.chat_id);
    const value = (m.text || m.caption || (m.media_type ? "[" + m.media_type + "]" : "[без текста]")).replace(/\\s+/g, " ").slice(0, 240);
    const stamp = new Date(Number(m.message_date) * 1000).toLocaleString("ru-RU", { timeZone: "UTC" });
    return (i + 1) + ". " + (m.is_deleted ? "🗑 " : "") + chat +
      "\n   " + (m.sender_name || "Неизвестен") + " · " + stamp + "\n   " + value;
  }).join("\n\n") : "Архив пока пуст.";
  await editPanel(chatId, messageId, "🕘 Последние сообщения\n\n" + body, env);
}

async function searchArchive(chatId, query, env, messageId) {
  const q = query.trim().slice(0, 100);
  if (!q) return editPanel(chatId, messageId,
    "🔎 Поиск по архиву\n\nИспользуй команду:\n/search слово или фраза\n\nПоиск проверяет текст, подписи, имя автора и название/username чата.", env);
  const pattern = "%" + q + "%";
  const rows = await env.DB.prepare(`
    SELECT m.sender_name, m.text, m.caption, m.media_type, m.is_deleted,
      m.message_date, m.chat_id, m.message_id, c.title, c.username
    FROM messages m
    LEFT JOIN chats c
      ON c.business_connection_id=m.business_connection_id AND c.chat_id=m.chat_id
    WHERE m.text LIKE ?
       OR m.caption LIKE ?
       OR m.sender_name LIKE ?
       OR c.title LIKE ?
       OR c.username LIKE ?
    ORDER BY m.message_date DESC
    LIMIT 10
  `).bind(pattern, pattern, pattern, pattern, pattern).all();
  const items = rows.results || [];
  const body = items.length ? items.map((m, i) => {
    const chat = m.title || (m.username ? "@" + m.username : m.chat_id);
    const value = (m.text || m.caption || (m.media_type ? "[" + m.media_type + "]" : "[без текста]"))
      .replace(/\\s+/g, " ").slice(0, 220);
    const stamp = new Date(Number(m.message_date) * 1000).toLocaleString("ru-RU", { timeZone: "UTC" });
    return (i + 1) + ". " + (m.is_deleted ? "🗑 " : "") + chat +
      "\n   " + (m.sender_name || "Неизвестен") + " · " + stamp +
      "\n   " + value + "\n   ID сообщения: " + m.message_id;
  }).join("\n\n") : "Совпадений не найдено.";
  await editPanel(chatId, messageId, "🔎 Результаты поиска: «" + q + "»\n\n" + body, env);
}

async function showStats(chatId, env, messageId) {
  const [messages, versions, deletions, chats, connections] = await Promise.all([
    env.DB.prepare("SELECT COUNT(*) AS n FROM messages").first(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM message_versions").first(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM events WHERE event_type='deleted'").first(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM chats").first(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM business_connections WHERE is_enabled=1").first()
  ]);
  const body = "📊 Статистика архива\n\nЧатов: " + (chats?.n || 0) +
    "\nСообщений: " + (messages?.n || 0) +
    "\nИсторий редактирования: " + (versions?.n || 0) +
    "\nСобытий удаления: " + (deletions?.n || 0) +
    "\nАктивных Business-подключений: " + (connections?.n || 0);
  await editPanel(chatId, messageId, body, env);
}

async function handleCallback(q, env) {
  const chatId = q.message?.chat?.id;
  const callbackData = q.data || "";
  const callerId = String(q.from?.id || "");
  if (!isAdmin(callerId, env) && await isUserBlocked(callerId,env)) {
    await tg("answerCallbackQuery",{callback_query_id:q.id,text:"Доступ заблокирован администратором."},env);
    return;
  }
  if (callbackData === "user:account" || callbackData === "user:referrals" || callbackData === "subscription:renew") {
    const userId = String(q.from?.id || "");
    if (!chatId || String(chatId) !== userId) {
      await tg("answerCallbackQuery", { callback_query_id: q.id, text: "Нет доступа." }, env);
      return;
    }
    await tg("answerCallbackQuery", { callback_query_id: q.id }, env);
    if (callbackData === "user:account") return showPersonalCabinet(chatId, userId, env, q.message.message_id);
    if (callbackData === "user:referrals") return showReferral(chatId, userId, env, q.message.message_id);
    return showSubscription(chatId, userId, env);
  }
  if (callbackData.startsWith("subscription:buy:") || callbackData === "subscription:buy30") {
    await tg("answerCallbackQuery", { callback_query_id: q.id }, env);
    const userId = String(q.from?.id || "");
    if (!chatId || String(chatId) !== userId) return;
    const days = callbackData === "subscription:buy30" ? 30 : Number(callbackData.split(":")[2]);
    await sendSubscriptionInvoice(chatId, userId, days, env);
    return;
  }
  if (callbackData.startsWith("lockedshow:")) {
    const parts = callbackData.split(":");
    const sourceChatId = parts[1];
    const sourceMessageId = parts[2];
    const ownerId = String(q.from?.id || "");
    const connection = await env.DB.prepare(
      "SELECT id FROM business_connections WHERE owner_user_id=? AND user_chat_id=? AND is_enabled=1 LIMIT 1"
    ).bind(ownerId, String(chatId)).first();
    if (!chatId || !ownerId || !connection || !sourceChatId || !sourceMessageId) {
      await tg("answerCallbackQuery", { callback_query_id: q.id, text: "Нет доступа к этому сообщению." }, env);
      return;
    }
    await tg("answerCallbackQuery", { callback_query_id: q.id }, env);
    const status = await subscriptionStatus(ownerId, env);
    if (!status.active) {
      await tg("sendMessage", { chat_id: chatId, text: "🔒 Для просмотра удалённых сообщений нужна активная подписка Dialog Assistant.\n\nС подпиской ты получаешь:\n• уведомления об удалённых и изменённых сообщениях;\n• просмотр сохранённого текста удалённых сообщений;\n• историю изменений сообщений;\n• архив переписок и поиск по нему;\n• доступ к сохранённым обычным фото и видео, если Telegram разрешил их повторную отправку.\n\n🎁 Пробный период завершён. Продли подписку, чтобы восстановить полный доступ.\n\nПроверить статус: /subscription", reply_markup: { inline_keyboard: [[{ text: "⭐ Продлить подписку", callback_data: "subscription:renew" }]] } }, env);
      return;
    }
    const row = await env.DB.prepare(
      "SELECT m.sender_name,m.text,m.caption,m.media_type,m.file_id,m.is_deleted,c.title,c.username FROM messages m JOIN business_connections bc ON bc.id=m.business_connection_id LEFT JOIN chats c ON c.business_connection_id=m.business_connection_id AND c.chat_id=m.chat_id WHERE bc.owner_user_id=? AND m.chat_id=? AND m.message_id=? LIMIT 1"
    ).bind(ownerId, sourceChatId, sourceMessageId).first();
    if (!row) {
      await notify("Не удалось найти сохранённую копию этого сообщения.", env, chatId);
      return;
    }
    const editedVersion = !row.is_deleted && Boolean(await env.DB.prepare("SELECT 1 AS found FROM message_versions WHERE chat_id=? AND message_id=? LIMIT 1").bind(sourceChatId, sourceMessageId).first());
    const eventLabel = row.is_deleted ? "🗑 Удалённое сообщение" : (editedVersion ? "✏️ Изменённое сообщение" : "📩 Сохранённое сообщение");
    await notify(eventLabel + "\n\n💬 Чат: " + (row.title || (row.username ? "@" + row.username : sourceChatId)) + "\n👤 Автор: " + (row.sender_name || "Неизвестен") + "\n\n📝 Содержимое:\n" + (row.text || row.caption || (row.media_type ? "[" + row.media_type + "]" : "Текстовая копия недоступна.")), env, chatId);
    if (row.file_id && row.media_type) {
      try { await sendArchivedMedia(chatId, row.media_type, row.file_id, row.caption, env); }
      catch (error) { console.error("Locked message media resend failed:", error); }
    }
    return;
  }
  if (q.data === "user:home") {
    await tg("answerCallbackQuery", { callback_query_id: q.id }, env);
    if (chatId && String(chatId) === callerId) return showWelcomeScreen(chatId,callerId,env,q.message.message_id);
    return;
  }
  if (q.data === "user:help") {
    await tg("answerCallbackQuery", { callback_query_id: q.id }, env);
    if (chatId && String(chatId) === callerId) {
      const helpText = `📖 КАК ПОЛЬЗОВАТЬСЯ DIALOG ASSISTANT

1. ПОДКЛЮЧЕНИЕ

Открой Telegram:
Настройки → Изменить профиль → Автоматизация чатов.

Выбери @dialoggassistantbot, отметь нужные чаты и предоставь доступные разрешения.

2. АВТОМАТИЧЕСКАЯ РАБОТА

После подключения просто пользуйся Telegram как обычно.

Dialog Assistant будет сохранять сообщения, которые Telegram передаёт боту, и уведомлять об изменениях и удалениях.

3. ПОДПИСКА И ДОСТУП

На главном экране можно проверить подключение, статус подписки и оставшееся время доступа.

ВАЖНО

Работа бота зависит от разрешений Telegram Business и данных, которые Telegram передаёт через Bot API. Защищённые и одноразовые медиа бот не обходит.`;
      await tg("editMessageText", { chat_id: chatId, message_id: q.message.message_id, text: helpText,
        reply_markup: { inline_keyboard: [[{ text: "⬅️ Назад", callback_data: "user:home" }]] } }, env);
    }
    return;
  }
  if (!chatId || !isAdmin(chatId, env)) {
    await tg("answerCallbackQuery", { callback_query_id: q.id, text: "Нет доступа" }, env);
    return;
  }
  await tg("answerCallbackQuery", { callback_query_id: q.id }, env);
  const messageId = q.message.message_id;
  if (q.data === "menu:admin") return showAdminPanel(chatId,env,messageId);
  if (q.data.startsWith("archive:users:")) return showArchiveUsers(chatId,env,messageId,Number(q.data.split(":")[2])||0);
  if (q.data.startsWith("archive:user:")) return showArchiveUser(chatId,q.data.split(":")[2],env,messageId);
  if (q.data.startsWith("ar:c:")) {const p=q.data.split(":");return showArchiveChats(chatId,p[2],env,messageId,Number(p[3])||0);}
  if (q.data.startsWith("ar:m:")) {const p=q.data.split(":");return showArchiveConversation(chatId,p[2],p[3],env,messageId,Number(p[4])||0);}
  if (q.data.startsWith("ar:v:")) {const p=q.data.split(":");return showArchiveMessage(chatId,p[2],p[3],p[4],env,messageId);}
  if (q.data.startsWith("admin:users:")) return showAdminUsers(chatId,env,messageId,Number(q.data.split(":")[2])||0);
  if (q.data.startsWith("admin:payments:")) return showAdminPayments(chatId,env,messageId,Number(q.data.split(":")[2])||0);
  if (q.data === "admin:stats") return showAdminStats(chatId,env,messageId);
  if (q.data === "admin:marketing") return showMarketingStats(chatId,env,messageId);
  if (q.data.startsWith("admin:user:")) return showAdminUser(chatId,q.data.split(":")[2],env,messageId);
  if (q.data.startsWith("admin:grant:")) {const p=q.data.split(":");return adminGrantDays(chatId,p[2],Number(p[3]),env,messageId);}
  if (q.data.startsWith("admin:take:")) {const p=q.data.split(":");return adminTakeDays(chatId,p[2],Number(p[3]),env,messageId);}
  if (q.data.startsWith("admin:permanent:")) {const p=q.data.split(":");return adminSetPermanent(chatId,p[2],p[3]==="on",env,messageId);}
  if (q.data.startsWith("admin:block:")) return setUserBlocked(chatId,q.data.split(":")[2],true,env,messageId);
  if (q.data.startsWith("admin:unblock:")) return setUserBlocked(chatId,q.data.split(":")[2],false,env,messageId);
  if (q.data === "menu:home") return showMenu(chatId, env, messageId);
  if (q.data === "menu:chats") return showChats(chatId, env, messageId);
  if (q.data.startsWith("chatpage:")) {
    const p = q.data.split(":");
    return showConversation(chatId, p[1], env, messageId, Number(p[2]) || 0);
  }
  if (q.data.startsWith("chatsearchhelp:")) return editPanel(chatId, messageId,
    "🔎 Поиск внутри чата\n\nОтправь команду:\n/chatsearch ID_ЧАТ слово или фраза\nПример: /chatsearch -1001234567890 привет\n\nID чата можно посмотреть в списке переписок/архиве.", env);
  if (q.data.startsWith("chatdatehelp:")) return editPanel(chatId, messageId,
    "📅 Фильтр по дате\n\nОтправь команду:\n/chatdate ID_ЧАТ ГГГГ-ММ-ДД\nПример: /chatdate -1001234567890 2026-12-22\n\nПоказывает сообщения за указанную дату.", env);
  if (q.data.startsWith("export:")) return exportConversation(chatId, q.data.slice(7), env);
  if (q.data.startsWith("chat:")) return showConversation(chatId, q.data.slice(5), env, messageId);
  if (q.data.startsWith("hist:")) {
    const parts = q.data.split(":");
    return showMessageHistory(chatId, parts[1], parts[2], env, messageId);
  }
  if (q.data === "menu:recent") return showRecent(chatId, env, messageId);
  if (q.data === "menu:stats") return showStats(chatId, env, messageId);
  if (q.data === "menu:search") return editPanel(chatId, messageId,
    "🔎 Поиск по архиву\n\nОтправь команду в чат с ботом:\n/search слово или фраза\n\nИщу по тексту сообщений, подписям, имени автора и названию/username чата. Показываю до 10 совпадений.", env);
  if (q.data === "menu:help") return editPanel(chatId, messageId,
    "ℹ️ Как работает Dialog Assistant\n\n• Сохраняет сообщения из подключённых чатов Telegram Business, доступные через Telegram Bot API.\n• Уведомляет об изменении и удалении сообщений.\n• Хранит предыдущие версии текста и позволяет просматривать историю.\n• Помогает искать сообщения и просматривать архив.\n\nВажно: состав сохраняемых данных зависит от разрешений Telegram Business. Защищённые и одноразовые медиа бот не обходит.", env);
}


const TRIAL_MS = 3 * 24 * 60 * 60 * 1000;

async function ensurePermanentAccessColumn(env) {
  const cols=await env.DB.prepare("PRAGMA table_info(user_subscriptions)").all();
  if(!(cols.results||[]).some(c=>c.name==="permanent_access")) {
    try { await env.DB.prepare("ALTER TABLE user_subscriptions ADD COLUMN permanent_access INTEGER NOT NULL DEFAULT 0").run(); }
    catch(e) { const check=await env.DB.prepare("PRAGMA table_info(user_subscriptions)").all(); if(!(check.results||[]).some(c=>c.name==="permanent_access")) throw e; }
  }
}
async function ensureSubscription(userId, env) {
  const now = Date.now();
  await ensurePermanentAccessColumn(env);
  await ensureReminderColumns(env);
  await env.DB.prepare("INSERT OR IGNORE INTO user_subscriptions (telegram_user_id, trial_started_at, trial_until, manual_until, created_at, updated_at) VALUES (?, ?, ?, NULL, ?, ?)")
    .bind(String(userId), now, now + TRIAL_MS, now, now).run();
  return env.DB.prepare("SELECT * FROM user_subscriptions WHERE telegram_user_id=?").bind(String(userId)).first();
}
function subscriptionUntil(row) {
  return Math.max(Number(row?.trial_until || 0), Number(row?.manual_until || 0));
}
async function subscriptionStatus(userId, env) {
  const row=await ensureSubscription(userId,env), until=subscriptionUntil(row), permanent=Number(row?.permanent_access||0)===1;
  return {row,until,permanent,active:permanent||until>Date.now()};
}
async function gateBusinessUpdate(update, env) {
  const connectionId = update.business_message?.business_connection_id || update.edited_business_message?.business_connection_id || update.deleted_business_messages?.business_connection_id;
  if (!connectionId) return true;
  const connection = await env.DB.prepare("SELECT owner_user_id FROM business_connections WHERE id=? AND is_enabled=1").bind(connectionId).first();
  if (!connection) return true;
  if (!isAdmin(connection.owner_user_id, env) && await isUserBlocked(connection.owner_user_id,env)) return false;
  if (isAdmin(connection.owner_user_id, env)) return true;
  const status = await subscriptionStatus(connection.owner_user_id, env);
  if (status.active) return true;
  // Continue archiving Business messages for expired users. Subscription
  // controls access to notifications and viewing, not preservation of the archive.
  return true;
}
async function showWelcomeScreen(chatId,userId,env,messageId) {
  const status=await subscriptionStatus(userId,env);
  const remaining=Math.max(0,status.until-Date.now());
  const days=Math.floor(remaining/86400000);
  const hours=Math.floor(remaining%86400000/3600000);
  const minutes=Math.floor(remaining%3600000/60000);
  const connection=await env.DB.prepare(
    "SELECT 1 AS connected FROM business_connections WHERE owner_user_id=? AND is_enabled=1 LIMIT 1"
  ).bind(String(userId)).first();
  let accessText;
  if(status.permanent) accessText="♾ Бессрочный доступ активен";
  else if(status.active) accessText="✅ Подписка активна\nОсталось: "+days+" дн. "+hours+" ч. "+minutes+" мин.\nДействует до: "+new Date(status.until).toLocaleString("ru-RU",{timeZone:"UTC"});
  else accessText="⌛ Подписка не активна. Оформи её, чтобы пользоваться всеми функциями бота.";
  const connectionText=connection?.connected
    ? "✅ Dialog Assistant успешно подключён к Telegram Business!\n\nБот получает разрешённые сообщения и события. Управлять подключением и разрешениями можно в настройках Telegram."
    : "📲 Как подключить Dialog Assistant:\n"+
      "1. Открой настройки своего профиля Telegram.\n"+
      "2. Перейди в «Изменить» → «Автоматизация чатов».\n"+
      "3. Выбери @dialoggassistantbot, настрой доступные чаты и разрешения, затем подтверди подключение.";
  const text="👋 Добро пожаловать в Dialog Assistant!\n\n"+
    "Dialog Assistant сохраняет доступную историю переписок и уведомляет об изменении или удалении сообщений.\n\n"+
    accessText+"\n\n"+connectionText+"\n\n"+
    "🔐 Конфиденциальность: администратор сервиса может просматривать сохранённые архивы, включая сообщения и историю изменений. Подключай Telegram Business только если согласен с этим; отключить доступ можно в настройках Telegram Business.\n\n"+
    "Подпиской и реферальной программой можно управлять с помощью кнопок ниже.";
  const payload={chat_id:chatId,text,reply_markup:{inline_keyboard:[
    [{text:"📖 Как пользоваться?",callback_data:"user:help"}],
    [{text:"👤 Личный кабинет",callback_data:"user:account"}],
    [{text:"👥 Рефералы",callback_data:"user:referrals"}],
    [{text:"🔄 Продлить подписку",callback_data:"subscription:renew"}]
  ]}};
  if(messageId){payload.message_id=messageId;await tg("editMessageText",payload,env);}
  else await tg("sendMessage",payload,env);
}
async function showSubscription(chatId, userId, env) {
  const status = await subscriptionStatus(userId, env);
  const remainingMs = Math.max(0, status.until - Date.now());
  const days = Math.floor(remainingMs / 86400000);
  const hours = Math.floor((remainingMs % 86400000) / 3600000);
  const minutes = Math.floor((remainingMs % 3600000) / 60000);
  const text = status.active
    ? (status.permanent ? "♾ Бессрочная подписка Dialog Assistant активна.\nСрок действия: без ограничений." : "✅ Доступ к Dialog Assistant активен.\nОсталось: " + days + " дн. " + hours + " ч. " + minutes + " мин.\nОкончание: " + new Date(status.until).toLocaleString("ru-RU", { timeZone: "UTC" }) + (Number(status.row.manual_until || 0) >= status.until ? "\nТип: оплаченная/администраторская подписка" : "\nТип: пробный период"))
    : "⏳ Подписка не активна.\n\nОплати доступ, чтобы пользоваться всеми функциями Dialog Assistant.";
  await tg("sendMessage", { chat_id: chatId, text: (status.active && !status.permanent ? "🔄 Продлить подписку можно заранее — новый срок добавится к текущему.\n\n" : "") + text,
    reply_markup: { inline_keyboard: [
      [{ text: "🔄 Продлить подписку", callback_data: "subscription:renew" }],
      [{ text: "⭐ 7 дней — 25 Stars", callback_data: "subscription:buy:7" }],
      [{ text: "⭐ 15 дней — 50 Stars", callback_data: "subscription:buy:15" }],
      [{ text: "⭐ 30 дней — 100 Stars", callback_data: "subscription:buy:30" }]
    ] } }, env);
}

async function ensureReminderColumns(env) {
  const cols=await env.DB.prepare("PRAGMA table_info(user_subscriptions)").all();
  const names=new Set((cols.results||[]).map(c=>c.name));
  if(!names.has("reminder_3d_sent_at")) await env.DB.prepare("ALTER TABLE user_subscriptions ADD COLUMN reminder_3d_sent_at INTEGER").run();
  if(!names.has("reminder_1d_sent_at")) await env.DB.prepare("ALTER TABLE user_subscriptions ADD COLUMN reminder_1d_sent_at INTEGER").run();
}
async function sendSubscriptionReminders(env) {
  await ensureReminderColumns(env);
  const now=Date.now();
  const rows=await env.DB.prepare(`SELECT s.telegram_user_id,u.private_chat_id,
    CASE WHEN COALESCE(s.manual_until,0)>COALESCE(s.trial_until,0) THEN s.manual_until ELSE s.trial_until END AS ends_at
    FROM user_subscriptions s JOIN bot_users u ON u.telegram_user_id=s.telegram_user_id
    WHERE COALESCE(s.permanent_access,0)=0 AND u.private_chat_id IS NOT NULL
      AND MAX(COALESCE(s.trial_until,0),COALESCE(s.manual_until,0))>? 
      AND MAX(COALESCE(s.trial_until,0),COALESCE(s.manual_until,0))<=?`).bind(now,now+3*86400000+3600000).all();
  for(const row of rows.results||[]) {
    const left=Number(row.ends_at)-now;
    const column=left<=86400000?"reminder_1d_sent_at":"reminder_3d_sent_at";
    const threshold=column==="reminder_1d_sent_at"?86400000:3*86400000;
    if(left>threshold+3600000) continue;
    const sent=await env.DB.prepare("SELECT "+column+" AS sent FROM user_subscriptions WHERE telegram_user_id=?").bind(row.telegram_user_id).first();
    if(sent?.sent) continue;
    await notify("⏰ Напоминание о подписке Dialog Assistant\n\nДо окончания осталось примерно "+(column==="reminder_1d_sent_at"?"1 день":"3 дня")+".\nПродли подписку командой /subscription.",env,row.private_chat_id);
    await env.DB.prepare("UPDATE user_subscriptions SET "+column+"=?,updated_at=? WHERE telegram_user_id=?").bind(now,now,row.telegram_user_id).run();
  }
}
async function ensureReferralTables(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS referrals (invited_user_id TEXT PRIMARY KEY, inviter_user_id TEXT NOT NULL, created_at INTEGER NOT NULL, rewarded_at INTEGER)").run();
}
async function ensureMarketingTables(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS marketing_attribution (telegram_user_id TEXT PRIMARY KEY, first_source TEXT NOT NULL, last_source TEXT NOT NULL, first_seen_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, start_count INTEGER NOT NULL DEFAULT 1)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_marketing_attribution_first_source ON marketing_attribution(first_source)").run();
}
function marketingSourceFromStartArg(startArg) {
  const value = String(startArg || "");
  if (value.startsWith("ref_")) return "referral";
  const match = /^src_([a-z0-9_-]{1,32})$/i.exec(value);
  return match ? match[1].toLowerCase() : null;
}
async function recordMarketingStart(userId, startArg, now, env) {
  await ensureMarketingTables(env);
  const source = marketingSourceFromStartArg(startArg);
  const initialSource = source || "direct";
  await env.DB.prepare(`
    INSERT INTO marketing_attribution (telegram_user_id, first_source, last_source, first_seen_at, last_seen_at, start_count)
    VALUES (?, ?, ?, ?, ?, 1)
    ON CONFLICT(telegram_user_id) DO UPDATE SET
      last_source=CASE WHEN ? IS NOT NULL THEN excluded.last_source ELSE marketing_attribution.last_source END,
      last_seen_at=excluded.last_seen_at,
      start_count=marketing_attribution.start_count+1
  `).bind(String(userId), initialSource, initialSource, now, now, source).run();
}
async function referralLink(userId,env) {
  const me=await tg("getMe",{},env);
  return "https://t.me/"+me.username+"?start=ref_"+encodeURIComponent(String(userId));
}
async function showReferral(chatId,userId,env,messageId) {
  await ensureReferralTables(env);
  const link=await referralLink(userId,env);
  const stats=await env.DB.prepare("SELECT COUNT(*) total,SUM(CASE WHEN rewarded_at IS NOT NULL THEN 1 ELSE 0 END) rewarded FROM referrals WHERE inviter_user_id=?").bind(String(userId)).first();
  const payload={chat_id:chatId,text:"🎁 Реферальная программа Dialog Assistant\n\nПриглашай друзей. После первой успешной оплаты приглашённым другом ты получишь +3 дня бесплатно.\n\nТвоя ссылка:\n"+link+"\n\nПриглашено: "+(stats?.total||0)+"\nБонус получен: "+(stats?.rewarded||0),reply_markup:{inline_keyboard:[
    [{text:"👤 Личный кабинет",callback_data:"user:account"}],
    [{text:"🔄 Продлить подписку",callback_data:"subscription:renew"}],
    [{text:"⬅️ Главное меню",callback_data:"user:home"}]
  ]}};
  if(messageId){payload.message_id=messageId;await tg("editMessageText",payload,env);}else await tg("sendMessage",payload,env);
}
async function showPersonalCabinet(chatId,userId,env,messageId) {
  const status=await subscriptionStatus(userId,env);
  await ensurePaymentsTable(env);
  await ensureReferralTables(env);
  const [payments,spent,referrals]=await Promise.all([
    env.DB.prepare("SELECT COUNT(*) n FROM subscription_payments WHERE telegram_user_id=?").bind(String(userId)).first(),
    env.DB.prepare("SELECT COALESCE(SUM(total_amount),0) n FROM subscription_payments WHERE telegram_user_id=? AND currency='XTR'").bind(String(userId)).first(),
    env.DB.prepare("SELECT COUNT(*) n FROM referrals WHERE inviter_user_id=?").bind(String(userId)).first()
  ]);
  const left=Math.max(0,status.until-Date.now());
  const duration=status.permanent?"без ограничений":status.active?(Math.floor(left/86400000)+" дн. "+Math.floor(left%86400000/3600000)+" ч. "+Math.floor(left%3600000/60000)+" мин."):"доступ завершён";
  const ending=status.permanent?"без ограничений":status.until?new Date(status.until).toLocaleString("ru-RU",{timeZone:"UTC"}):"не оформлялась";
  const text="👤 Личный кабинет\n\nСтатус: "+(status.active?"✅ активна":"⌛ не активна")+"\nОсталось: "+duration+"\nОкончание: "+ending+"\n\n💳 Платежей: "+(payments?.n||0)+"\n⭐ Потрачено: "+(spent?.n||0)+" Stars\n👥 Приглашено друзей: "+(referrals?.n||0);
  const payload={chat_id:chatId,text,reply_markup:{inline_keyboard:[
    [{text:"🔄 Продлить подписку",callback_data:"subscription:renew"}],
    [{text:"👥 Реферальная программа",callback_data:"user:referrals"}],
    [{text:"⬅️ Главное меню",callback_data:"user:home"}]
  ]}};
  if(messageId){payload.message_id=messageId;await tg("editMessageText",payload,env);}else await tg("sendMessage",payload,env);
}

async function ensurePaymentsTable(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS subscription_payments (telegram_payment_charge_id TEXT PRIMARY KEY, telegram_user_id TEXT NOT NULL, provider_payment_charge_id TEXT, currency TEXT NOT NULL, total_amount INTEGER NOT NULL, payload TEXT NOT NULL, created_at INTEGER NOT NULL)").run();
}

function subscriptionPlan(days) {
  const plans = { 7: 25, 15: 50, 30: 100 };
  return plans[Number(days)] ? { days: Number(days), amount: plans[Number(days)] } : null;
}

async function sendSubscriptionInvoice(chatId, userId, days, env) {
  const plan = subscriptionPlan(days);
  if (!plan) return;
  const payload = "tgsa:" + plan.days + ":" + userId + ":" + crypto.randomUUID();
  await tg("sendInvoice", {
    chat_id: chatId,
    title: "Dialog Assistant — " + plan.days + " дней",
    description: "Доступ к архиву и уведомлениям Dialog Assistant на " + plan.days + " дней.",
    payload,
    provider_token: "",
    currency: "XTR",
    prices: [{ label: "Подписка на " + plan.days + " дней", amount: plan.amount }]
  }, env);
}

async function handlePreCheckoutQuery(q, env) {
  const parts = String(q.invoice_payload || "").split(":");
  const plan = parts.length === 4 && parts[0] === "tgsa" ? subscriptionPlan(parts[1]) : null;
  const valid = Boolean(plan) && parts[2] === String(q.from?.id || "") &&
    q.currency === "XTR" && Number(q.total_amount) === plan.amount;
  await tg("answerPreCheckoutQuery", {
    pre_checkout_query_id: q.id,
    ok: valid,
    ...(valid ? {} : { error_message: "Счёт недействителен. Открой /subscription и создай новый." })
  }, env);
}

async function handleSuccessfulPayment(message, env) {
  const payment = message.successful_payment;
  const userId = String(message.from?.id || "");
  const parts = String(payment.invoice_payload || "").split(":");
  const plan = parts.length === 4 && parts[0] === "tgsa" ? subscriptionPlan(parts[1]) : null;
  if (!plan || parts[2] !== userId || payment.currency !== "XTR" || Number(payment.total_amount) !== plan.amount) {
    console.error("Rejected unexpected subscription payment payload", payment.invoice_payload);
    await notify("⚠️ Платёж получен, но данные счёта не совпали. Напиши администратору.", env, message.chat.id);
    return;
  }
  await ensurePaymentsTable(env);
  const now = Date.now();
  const inserted = await env.DB.prepare("INSERT OR IGNORE INTO subscription_payments (telegram_payment_charge_id, telegram_user_id, provider_payment_charge_id, currency, total_amount, payload, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(payment.telegram_payment_charge_id, userId, payment.provider_payment_charge_id || null,
      payment.currency, payment.total_amount, payment.invoice_payload, now).run();
  if (Number(inserted.meta?.changes || 0) > 0) {
    const current = await ensureSubscription(userId, env);
    const until = Math.max(now, subscriptionUntil(current)) + plan.days * 86400000;
    await env.DB.prepare("UPDATE user_subscriptions SET manual_until=?, expired_notice_sent_at=NULL, reminder_3d_sent_at=NULL, reminder_1d_sent_at=NULL, updated_at=? WHERE telegram_user_id=?")
      .bind(until, now, userId).run();
    await ensureReferralTables(env);
    const referral=await env.DB.prepare("SELECT inviter_user_id,rewarded_at FROM referrals WHERE invited_user_id=?").bind(userId).first();
    if(referral && !referral.rewarded_at && referral.inviter_user_id!==userId) {
      const inviter=await ensureSubscription(referral.inviter_user_id,env);
      const bonusUntil=Math.max(now,subscriptionUntil(inviter))+3*86400000;
      await env.DB.prepare("UPDATE user_subscriptions SET manual_until=?,expired_notice_sent_at=NULL,reminder_3d_sent_at=NULL,reminder_1d_sent_at=NULL,updated_at=? WHERE telegram_user_id=?").bind(bonusUntil,now,referral.inviter_user_id).run();
      await env.DB.prepare("UPDATE referrals SET rewarded_at=? WHERE invited_user_id=? AND rewarded_at IS NULL").bind(now,userId).run();
      const inviterUser=await env.DB.prepare("SELECT private_chat_id FROM bot_users WHERE telegram_user_id=?").bind(referral.inviter_user_id).first();
      if(inviterUser?.private_chat_id) await notify("🎉 Твой друг впервые оплатил Dialog Assistant!\nТебе начислено +3 дня подписки.",env,inviterUser.private_chat_id);
    }
    await notify("🎉 Оплата прошла успешно!\n\nПодписка Dialog Assistant активирована на " + plan.days + " дней.\nОкончание: " +
      new Date(until).toLocaleString("ru-RU", { timeZone: "UTC" }) + "\n\nПроверить статус: /subscription", env, message.chat.id);
  } else {
    await notify("✅ Этот платёж уже был учтён. Проверить подписку: /subscription", env, message.chat.id);
  }
}
async function findUserByUsername(username, env) {
  const clean = String(username || "").trim().replace(/^@/, "").toLowerCase();
  if (!/^[a-z0-9_]{5,32}$/.test(clean)) return null;
  return await env.DB.prepare(
    "SELECT telegram_user_id, username, first_name, private_chat_id FROM bot_users WHERE LOWER(username)=? LIMIT 1"
  ).bind(clean).first();
}


async function ensureAdminTables(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS blocked_users (telegram_user_id TEXT PRIMARY KEY, blocked_at INTEGER NOT NULL, reason TEXT, blocked_by TEXT NOT NULL)").run();
}
async function isUserBlocked(id,env) {
  await ensureAdminTables(env);
  return Boolean(await env.DB.prepare("SELECT 1 FROM blocked_users WHERE telegram_user_id=?").bind(String(id)).first());
}
async function showAdminPanel(chatId,env,messageId) {
  await ensureAdminTables(env);
  await ensurePaymentsTable(env);
  await ensurePermanentAccessColumn(env);
  await ensureMarketingTables(env);
  const [u,a,b,r,p,d,m]=await Promise.all([
    env.DB.prepare("SELECT COUNT(*) n FROM bot_users").first(),
    env.DB.prepare("SELECT COUNT(*) n FROM user_subscriptions WHERE permanent_access=1 OR MAX(COALESCE(trial_until,0),COALESCE(manual_until,0))>?").bind(Date.now()).first(),
    env.DB.prepare("SELECT COUNT(*) n FROM blocked_users").first(),
    env.DB.prepare("SELECT COALESCE(SUM(total_amount),0) n FROM subscription_payments WHERE currency='XTR'").first(),
    env.DB.prepare("SELECT COUNT(*) n FROM subscription_payments").first(),
    env.DB.prepare("SELECT COUNT(*) n FROM bot_users WHERE created_at>=?").bind(Date.now()-86400000).first(),
    env.DB.prepare("SELECT COUNT(*) n FROM bot_users WHERE created_at>=?").bind(Date.now()-2592000000).first()
  ]);
  const text="🛠 Панель администратора\n\n👥 Пользователей: "+(u?.n||0)+"\n✅ Активных подписок: "+(a?.n||0)+"\n⛔ Заблокировано: "+(b?.n||0)+"\n⭐ Выручка: "+(r?.n||0)+" Stars\n💳 Платежей: "+(p?.n||0)+"\n🆕 Новых за сутки: "+(d?.n||0)+"\n📅 Новых за месяц: "+(m?.n||0);
  const payload={chat_id:chatId,text,reply_markup:{inline_keyboard:[
    [{text:"🗂 Архив пользователей",callback_data:"archive:users:0"}],
    [{text:"👥 Все пользователи",callback_data:"admin:users:0"}],
    [{text:"💳 История платежей",callback_data:"admin:payments:0"}],
    [{text:"📈 Выручка и подписки",callback_data:"admin:stats"}],
    [{text:"📣 Реклама и источники",callback_data:"admin:marketing"}],
    [{text:"⬅️ В меню",callback_data:"menu:home"}]
  ]}};
  if(messageId){payload.message_id=messageId;await tg("editMessageText",payload,env);}else await tg("sendMessage",payload,env);
}
async function showArchiveUsers(chatId,env,messageId,page=0) {
  const pageSize=8, offset=Math.max(0,page)*pageSize;
  const total=await env.DB.prepare("SELECT COUNT(DISTINCT owner_user_id) AS n FROM business_connections").first();
  const rows=await env.DB.prepare(`
    SELECT bc.owner_user_id,
      bu.username, bu.first_name,
      COUNT(DISTINCT bc.id) AS connection_count,
      COUNT(DISTINCT c.chat_id || ':' || bc.id) AS chat_count,
      COUNT(m.message_id) AS message_count,
      MAX(c.last_seen_at) AS last_seen_at
    FROM business_connections bc
    LEFT JOIN bot_users bu ON bu.telegram_user_id=CAST(bc.owner_user_id AS TEXT)
    LEFT JOIN chats c ON c.business_connection_id=bc.id
    LEFT JOIN messages m ON m.business_connection_id=bc.id AND m.chat_id=c.chat_id
    GROUP BY bc.owner_user_id
    ORDER BY last_seen_at DESC
    LIMIT ? OFFSET ?
  `).bind(pageSize,offset).all();
  const items=rows.results||[];
  const keyboard=items.map(u=>{
    const label=(u.first_name||"Пользователь")+(u.username?" · @"+u.username:"")+" · "+u.chat_count+" чатов";
    return [{text:label.slice(0,60),callback_data:"archive:user:"+u.owner_user_id}];
  });
  const nav=[];
  if(page>0) nav.push({text:"⬅️ Назад",callback_data:"archive:users:"+(page-1)});
  if(offset+pageSize<(total?.n||0)) nav.push({text:"Далее ➡️",callback_data:"archive:users:"+(page+1)});
  if(nav.length) keyboard.push(nav);
  keyboard.push([{text:"⬅️ Админ-панель",callback_data:"menu:admin"}]);
  const payload={chat_id:chatId,text:"🗂 Пользователи с подключённым архивом\n\nВсего: "+(total?.n||0)+"\nСтраница: "+(page+1)+"\n\nВыбери пользователя, чтобы посмотреть сводку его архива:",reply_markup:{inline_keyboard:keyboard}};
  if(messageId){payload.message_id=messageId;await tg("editMessageText",payload,env);}else await tg("sendMessage",payload,env);
}
async function showArchiveUser(chatId,ownerId,env,messageId) {
  if(!/^\d{1,20}$/.test(String(ownerId))) return editPanel(chatId,messageId,"Некорректный ID пользователя.",env);
  const owner=await env.DB.prepare(`
    SELECT bc.owner_user_id,bu.username,bu.first_name,
      COUNT(DISTINCT bc.id) AS connection_count,
      COUNT(DISTINCT c.chat_id || ':' || bc.id) AS chat_count,
      COUNT(m.message_id) AS message_count,
      SUM(CASE WHEN m.is_deleted=1 THEN 1 ELSE 0 END) AS deleted_count
    FROM business_connections bc
    LEFT JOIN bot_users bu ON bu.telegram_user_id=CAST(bc.owner_user_id AS TEXT)
    LEFT JOIN chats c ON c.business_connection_id=bc.id
    LEFT JOIN messages m ON m.business_connection_id=bc.id AND m.chat_id=c.chat_id
    WHERE bc.owner_user_id=?
    GROUP BY bc.owner_user_id
  `).bind(String(ownerId)).first();
  if(!owner) return editPanel(chatId,messageId,"Пользователь или его архив не найден.",env);
  const label=(owner.first_name||"Пользователь")+(owner.username?" (@"+owner.username+")":"");
  const text="👤 Архив пользователя\n\n"+label+"\nTelegram ID: "+owner.owner_user_id+
    "\nПодключений: "+owner.connection_count+"\nЧатов: "+owner.chat_count+
    "\nСообщений: "+owner.message_count+"\nУдалённых: "+(owner.deleted_count||0)+
    "\n\nВыбери чат, чтобы открыть сохранённые сообщения.";
  const keyboard=[[{text:"💬 Открыть чаты",callback_data:"ar:c:"+ownerId+":0"}],
    [{text:"⬅️ К списку пользователей",callback_data:"archive:users:0"}],
    [{text:"⬅️ Админ-панель",callback_data:"menu:admin"}]];
  const payload={chat_id:chatId,text:text.slice(0,3900),reply_markup:{inline_keyboard:keyboard}};
  if(messageId){payload.message_id=messageId;await tg("editMessageText",payload,env);}else await tg("sendMessage",payload,env);
}
async function showArchiveChats(chatId,ownerId,env,messageId,page=0) {
  if(!/^\d{1,20}$/.test(String(ownerId))) return editPanel(chatId,messageId,"Некорректный ID пользователя.",env);
  const pageSize=8,offset=Math.max(0,page)*pageSize;
  const rows=await env.DB.prepare(`
    SELECT c.chat_id,c.title,c.username,MAX(c.last_seen_at) AS last_seen_at,
      COUNT(m.message_id) AS message_count,
      SUM(CASE WHEN m.is_deleted=1 THEN 1 ELSE 0 END) AS deleted_count
    FROM business_connections bc JOIN chats c ON c.business_connection_id=bc.id
    LEFT JOIN messages m ON m.business_connection_id=bc.id AND m.chat_id=c.chat_id
    WHERE bc.owner_user_id=?
    GROUP BY c.chat_id,c.title,c.username
    ORDER BY last_seen_at DESC LIMIT ? OFFSET ?
  `).bind(String(ownerId),pageSize,offset).all();
  const total=await env.DB.prepare("SELECT COUNT(DISTINCT c.chat_id) AS n FROM business_connections bc JOIN chats c ON c.business_connection_id=bc.id WHERE bc.owner_user_id=?").bind(String(ownerId)).first();
  const items=rows.results||[];
  const keyboard=items.map(c=>{
    const name=(c.title||(c.username?"@"+c.username:String(c.chat_id))).slice(0,35);
    return [{text:"💬 "+name+" · "+c.message_count,callback_data:"ar:m:"+ownerId+":"+c.chat_id+":0"}];
  });
  const nav=[];
  if(page>0) nav.push({text:"⬅️ Назад",callback_data:"ar:c:"+ownerId+":"+(page-1)});
  if(offset+pageSize<(total?.n||0)) nav.push({text:"Далее ➡️",callback_data:"ar:c:"+ownerId+":"+(page+1)});
  if(nav.length) keyboard.push(nav);
  keyboard.push([{text:"⬅️ К пользователю",callback_data:"archive:user:"+ownerId}]);
  const payload={chat_id:chatId,text:"💬 Чаты пользователя · "+(total?.n||0)+"\nВыбери чат для просмотра сообщений:",reply_markup:{inline_keyboard:keyboard}};
  if(messageId){payload.message_id=messageId;await tg("editMessageText",payload,env);}else await tg("sendMessage",payload,env);
}
async function showArchiveConversation(chatId,ownerId,targetChatId,env,messageId,offset=0) {
  if(!/^\d{1,20}$/.test(String(ownerId))) return editPanel(chatId,messageId,"Некорректный ID пользователя.",env);
  const pageSize=8;
  const scope="EXISTS (SELECT 1 FROM business_connections bc WHERE bc.id=m.business_connection_id AND bc.owner_user_id=?) AND m.chat_id=?";
  const total=await env.DB.prepare("SELECT COUNT(*) AS n FROM messages m WHERE "+scope).bind(String(ownerId),String(targetChatId)).first();
  const rows=await env.DB.prepare(`
    SELECT m.message_id,m.sender_name,m.text,m.caption,m.media_type,m.is_deleted,m.message_date,
      CASE WHEN EXISTS (SELECT 1 FROM message_versions v WHERE v.business_connection_id=m.business_connection_id AND v.chat_id=m.chat_id AND v.message_id=m.message_id) THEN 1 ELSE 0 END AS is_edited
    FROM messages m WHERE `+scope+`
    ORDER BY m.message_date DESC LIMIT ? OFFSET ?
  `).bind(String(ownerId),String(targetChatId),pageSize,offset).all();
  const items=rows.results||[];
  const titleRow=await env.DB.prepare(`
    SELECT c.title,c.username FROM chats c JOIN business_connections bc ON bc.id=c.business_connection_id
    WHERE bc.owner_user_id=? AND c.chat_id=? LIMIT 1
  `).bind(String(ownerId),String(targetChatId)).first();
  if(!titleRow) return editPanel(chatId,messageId,"Чат не найден в архиве этого пользователя.",env);
  const body=items.map(m=>{
    const stamp=new Date(Number(m.message_date)*1000).toLocaleString("ru-RU",{timeZone:"UTC"});
    const mediaLabel=({photo:"📷 Фото",video:"🎬 Видео",video_note:"⭕ Видеосообщение",voice:"🎤 Голосовое",audio:"🎵 Аудио",document:"📎 Файл",animation:"🎞 GIF",sticker:"🎨 Стикер"})[m.media_type]|| (m.media_type?"📎 Медиа":"[без текста]");
    const preview=(m.text||m.caption||mediaLabel).replace(/\s+/g," ").slice(0,75);
    return (m.is_deleted?"🗑 ":"")+(m.is_edited?"✏️ ":"")+(m.sender_name||"Неизвестен")+" · "+stamp+"\n"+preview;
  }).join("\n\n");
  const keyboard=items.map(m=>[{
    text:((m.is_deleted?"🗑 ":"")+(m.is_edited?"✏️ ":"")+"Открыть #"+m.message_id).slice(0,60),
    callback_data:"ar:v:"+ownerId+":"+targetChatId+":"+m.message_id
  }]);
  const nav=[];
  if(offset>0) nav.push({text:"⬅️ Новее",callback_data:"ar:m:"+ownerId+":"+targetChatId+":"+Math.max(0,offset-pageSize)});
  if(offset+pageSize<(total?.n||0)) nav.push({text:"Старее ➡️",callback_data:"ar:m:"+ownerId+":"+targetChatId+":"+(offset+pageSize)});
  if(nav.length) keyboard.push(nav);
  keyboard.push([{text:"⬅️ К чатам",callback_data:"ar:c:"+ownerId+":0"}]);
  const title=titleRow.title||(titleRow.username?"@"+titleRow.username:String(targetChatId));
  const payload={chat_id:chatId,text:("📚 Архив: "+title+"\nСообщений: "+(total?.n||0)+" · Показано: "+items.length+"\n\n"+(body||"Сообщений пока нет.")).slice(0,3900),reply_markup:{inline_keyboard:keyboard}};
  if(messageId){payload.message_id=messageId;await tg("editMessageText",payload,env);}else await tg("sendMessage",payload,env);
}
async function showArchiveMessage(chatId,ownerId,targetChatId,messageIdToFind,env,panelMessageId) {
  const current=await env.DB.prepare(`
    SELECT m.business_connection_id,m.sender_name,m.text,m.caption,m.media_type,m.file_id,m.is_deleted,m.message_date
    FROM messages m JOIN business_connections bc ON bc.id=m.business_connection_id
    WHERE bc.owner_user_id=? AND m.chat_id=? AND m.message_id=? LIMIT 1
  `).bind(String(ownerId),String(targetChatId),String(messageIdToFind)).first();
  if(!current) return editPanel(chatId,panelMessageId,"Сообщение не найдено в архиве выбранного пользователя.",env);
  const versions=await env.DB.prepare(`
    SELECT v.text,v.caption,v.version_date FROM message_versions v
    JOIN business_connections bc ON bc.id=v.business_connection_id
    WHERE bc.owner_user_id=? AND v.chat_id=? AND v.message_id=? AND v.business_connection_id=?
    ORDER BY v.version_date ASC
  `).bind(String(ownerId),String(targetChatId),String(messageIdToFind),current.business_connection_id).all();
  const stamp=new Date(Number(current.message_date)*1000).toLocaleString("ru-RU",{timeZone:"UTC"});
  const lines=(versions.results||[]).map((v,i)=>(i+1)+". Предыдущая версия · "+new Date(Number(v.version_date)).toLocaleString("ru-RU",{timeZone:"UTC"})+"\n"+(v.text||v.caption||"[медиа без текста]"));
  lines.push("Текущая сохранённая версия · "+stamp+(current.is_deleted?" · УДАЛЕНО":"")+"\n"+(current.text||current.caption||(current.media_type?"["+current.media_type+"]":"[без текста]")));
  const payload={chat_id:chatId,text:("📝 Сообщение #"+messageIdToFind+"\nАвтор: "+(current.sender_name||"Неизвестен")+"\n\n"+lines.join("\n\n")).slice(0,3900),
    reply_markup:{inline_keyboard:[[{text:"⬅️ К сообщениям",callback_data:"ar:m:"+ownerId+":"+targetChatId+":0"}]]}};
  if(panelMessageId){payload.message_id=panelMessageId;await tg("editMessageText",payload,env);}else await tg("sendMessage",payload,env);
  if(current.file_id && current.media_type) {
    try {
      const mediaCaption = "📚 Архив Dialog Assistant · сообщение #" + messageIdToFind +
        (current.is_deleted ? " · удалено" : "") +
        (current.caption ? "\n" + current.caption : "");
      await sendArchivedMedia(chatId,current.media_type,current.file_id,mediaCaption,env);
    } catch(error) {
      console.error("Admin archive media resend failed:",error);
      await notify("⚠️ Не удалось показать медиа. Telegram мог сделать файл недоступным для повторной отправки.",env,chatId);
    }
  } else if(current.media_type) {
    await notify("⚠️ Для этого сообщения тип медиа сохранён, но file_id отсутствует. Повторно показать файл не получится.",env,chatId);
  }
}
async function showMarketingStats(chatId,env,messageId) {
  await ensureMarketingTables(env);
  await ensurePaymentsTable(env);
  const [rows,total,me]=await Promise.all([
    env.DB.prepare(`SELECT a.first_source AS source,
      COUNT(DISTINCT a.telegram_user_id) AS users,
      COUNT(DISTINCT CASE WHEN p.telegram_user_id IS NOT NULL THEN a.telegram_user_id END) AS payers,
      COALESCE(SUM(CASE WHEN p.currency='XTR' THEN p.total_amount ELSE 0 END),0) AS revenue
      FROM marketing_attribution a
      LEFT JOIN subscription_payments p ON p.telegram_user_id=a.telegram_user_id
      GROUP BY a.first_source ORDER BY users DESC`).all(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM marketing_attribution").first(),
    tg("getMe",{},env)
  ]);
  const items=rows.results||[];
  const lines=items.map(x=>{
    const conversion=Number(x.users)>0?(100*Number(x.payers||0)/Number(x.users)).toFixed(1):"0.0";
    return "• "+x.source+": "+x.users+" запусков\n  Платили: "+x.payers+" ("+conversion+"%) · Выручка: "+x.revenue+" ⭐";
  });
  const links=[
    ["Каталоги ботов","catalog"],
    ["TikTok / Reels","shortvideo"],
    ["Telegram-сообщества","communities"],
    ["Партнёрские размещения","partners"],
    ["Личные рекомендации","wordofmouth"]
  ];
  const linkText=links.map(([label,slug])=>label+": https://t.me/"+me.username+"?start=src_"+slug).join("\n");
  const body="📣 РЕКЛАМА И ИСТОЧНИКИ\n\n"+
    "Учтено пользователей: "+(total?.n||0)+"\n\n"+
    (lines.length?lines.join("\n\n"):"Пока нет переходов с рекламными метками.")+
    "\n\n🔗 ПЕРСОНАЛЬНЫЕ ССЫЛКИ\n"+linkText+
    "\n\nОтчёт учитывает первый источник, с которого пользователь запустил бота. Повторные /start не перезаписывают первичный источник.";
  return editPanel(chatId,messageId,body,env);
}
async function showAdminUsers(chatId,env,messageId,offset=0) {
  await ensureAdminTables(env); await ensurePermanentAccessColumn(env); const limit=8;
  const total=await env.DB.prepare("SELECT COUNT(*) n FROM bot_users").first();
  const r=await env.DB.prepare(`SELECT u.telegram_user_id,u.username,u.first_name,MAX(COALESCE(s.trial_until,0),COALESCE(s.manual_until,0)) access_until,COALESCE(s.permanent_access,0) permanent_access,b.telegram_user_id blocked_id
    FROM bot_users u LEFT JOIN user_subscriptions s ON s.telegram_user_id=u.telegram_user_id
    LEFT JOIN blocked_users b ON b.telegram_user_id=u.telegram_user_id
    ORDER BY u.created_at DESC LIMIT ? OFFSET ?`).bind(limit,offset).all();
  const items=r.results||[], kb=items.map(x=>[{text:(x.blocked_id?"⛔ ":Number(x.permanent_access)===1?"♾ ":Number(x.access_until)>Date.now()?"✅ ":"⌛ ")+(x.first_name||x.username||x.telegram_user_id).toString().slice(0,30)+(x.username?" · @"+x.username:""),callback_data:"admin:user:"+x.telegram_user_id}]);
  const nav=[];if(offset>0)nav.push({text:"⬅️",callback_data:"admin:users:"+Math.max(0,offset-limit)});if(offset+limit<Number(total?.n||0))nav.push({text:"➡️",callback_data:"admin:users:"+(offset+limit)});if(nav.length)kb.push(nav);
  kb.push([{text:"⬅️ Админ-панель",callback_data:"menu:admin"}]);
  const payload={chat_id:chatId,text:"👥 Пользователи · "+(offset+1)+"–"+Math.min(offset+items.length,Number(total?.n||0))+" из "+(total?.n||0)+"\nВыбери пользователя:",reply_markup:{inline_keyboard:kb}};
  if(messageId){payload.message_id=messageId;await tg("editMessageText",payload,env);}else await tg("sendMessage",payload,env);
}
async function showAdminUser(chatId,id,env,messageId) {
  await ensureAdminTables(env);
  await ensurePaymentsTable(env);
  const u=await env.DB.prepare(`SELECT u.*,s.trial_until,s.manual_until,s.permanent_access,b.telegram_user_id blocked_id FROM bot_users u
    LEFT JOIN user_subscriptions s ON s.telegram_user_id=u.telegram_user_id
    LEFT JOIN blocked_users b ON b.telegram_user_id=u.telegram_user_id WHERE u.telegram_user_id=?`).bind(String(id)).first();
  if(!u)return editPanel(chatId,messageId,"Пользователь не найден.",env);
  const until=Math.max(Number(u.trial_until||0),Number(u.manual_until||0));
  const permanent=Number(u.permanent_access||0)===1;
  const pay=await env.DB.prepare("SELECT COUNT(*) n,COALESCE(SUM(total_amount),0) amount FROM subscription_payments WHERE telegram_user_id=? AND currency='XTR'").bind(String(id)).first();
  const name=[u.first_name,u.username?"@"+u.username:""].filter(Boolean).join(" ");
  const text="👤 ПОЛЬЗОВАТЕЛЬ\n\n"+(name||"Без имени")+"\nID: "+id+"\nРегистрация: "+new Date(Number(u.created_at||0)).toLocaleString("ru-RU",{timeZone:"UTC"})+"\nПодписка: "+(permanent?"♾ бессрочная":until>Date.now()?"✅ активна":"⌛ завершена")+"\nДоступ до: "+(permanent?"без ограничений":until?new Date(until).toLocaleString("ru-RU",{timeZone:"UTC"}):"не выдавался")+"\nОплачено: "+(pay?.amount||0)+" Stars · платежей: "+(pay?.n||0)+"\nБлокировка: "+(u.blocked_id?"⛔ да":"нет");
  const kb=[
    [{text:"+7 дней",callback_data:"admin:grant:"+id+":7"},{text:"+15 дней",callback_data:"admin:grant:"+id+":15"},{text:"+30 дней",callback_data:"admin:grant:"+id+":30"}],
    [{text:"−7 дней",callback_data:"admin:take:"+id+":7"},{text:"−15 дней",callback_data:"admin:take:"+id+":15"},{text:"−30 дней",callback_data:"admin:take:"+id+":30"}],
    [{text:permanent?"♻️ Снять бессрочную подписку":"♾ Выдать бессрочную подписку",callback_data:"admin:permanent:"+id+":"+(permanent?"off":"on")}],
    [u.blocked_id?{text:"🔓 Разблокировать",callback_data:"admin:unblock:"+id}:{text:"⛔ Заблокировать",callback_data:"admin:block:"+id}],
    [{text:"⬅️ К пользователям",callback_data:"admin:users:0"}]
  ];
  const payload={chat_id:chatId,text,reply_markup:{inline_keyboard:kb}};
  if(messageId){payload.message_id=messageId;await tg("editMessageText",payload,env);}else await tg("sendMessage",payload,env);
}
async function adminSetPermanent(chatId,id,enabled,env,messageId) {
  const u=await env.DB.prepare("SELECT private_chat_id FROM bot_users WHERE telegram_user_id=?").bind(String(id)).first();
  if(!u)return editPanel(chatId,messageId,"Пользователь не найден.",env);
  const now=Date.now(); await ensureSubscription(id,env);
  if(enabled) {
    await env.DB.prepare("UPDATE user_subscriptions SET permanent_access=1,expired_notice_sent_at=NULL,updated_at=? WHERE telegram_user_id=?").bind(now,String(id)).run();
    if(u.private_chat_id)await notify("♾ Тебе выдана бессрочная подписка Dialog Assistant. Доступ действует без ограничения срока.",env,u.private_chat_id);
  } else {
    await env.DB.prepare("UPDATE user_subscriptions SET permanent_access=0,expired_notice_sent_at=NULL,updated_at=? WHERE telegram_user_id=?").bind(now,String(id)).run();
    if(u.private_chat_id)await notify("ℹ️ Бессрочная подписка Dialog Assistant отозвана администратором.",env,u.private_chat_id);
  }
  await showAdminUser(chatId,id,env,messageId);
}
async function setUserBlocked(chatId,id,blocked,env,messageId) {
  await ensureAdminTables(env);
  const u=await env.DB.prepare("SELECT private_chat_id FROM bot_users WHERE telegram_user_id=?").bind(String(id)).first();
  if(!u)return editPanel(chatId,messageId,"Пользователь не найден.",env);
  if(blocked)await env.DB.prepare("INSERT OR REPLACE INTO blocked_users VALUES (?,?,?,?)").bind(String(id),Date.now(),"Блокировка администратором",String(env.ADMIN_ID)).run();
  else await env.DB.prepare("DELETE FROM blocked_users WHERE telegram_user_id=?").bind(String(id)).run();
  if(u.private_chat_id)await notify(blocked?"⛔ Доступ к Dialog Assistant заблокирован администратором.":"🔓 Доступ к Dialog Assistant восстановлен.",env,u.private_chat_id);
  await showAdminUser(chatId,id,env,messageId);
}
async function adminGrantDays(chatId,id,days,env,messageId) {
  const u=await env.DB.prepare("SELECT private_chat_id FROM bot_users WHERE telegram_user_id=?").bind(String(id)).first();
  if(!u)return editPanel(chatId,messageId,"Пользователь не найден.",env);
  const now=Date.now(),s=await ensureSubscription(id,env),until=Math.max(now,subscriptionUntil(s))+days*86400000;
  await env.DB.prepare("UPDATE user_subscriptions SET manual_until=?,expired_notice_sent_at=NULL,updated_at=? WHERE telegram_user_id=?").bind(until,now,String(id)).run();
  if(u.private_chat_id)await notify("🎁 Тебе выдано "+days+" дополнительных дней Dialog Assistant.\nДоступ до: "+new Date(until).toLocaleString("ru-RU",{timeZone:"UTC"}),env,u.private_chat_id);
  await showAdminUser(chatId,id,env,messageId);
}
async function adminTakeDays(chatId,id,days,env,messageId) {
  if (![7,15,30].includes(days)) return showAdminUser(chatId,id,env,messageId);
  const u=await env.DB.prepare("SELECT private_chat_id FROM bot_users WHERE telegram_user_id=?").bind(String(id)).first();
  if(!u)return editPanel(chatId,messageId,"Пользователь не найден.",env);
  const now=Date.now();
  const sub=await ensureSubscription(id,env);
  if(Number(sub.permanent_access||0)===1) {
    await editPanel(chatId,messageId,"У пользователя бессрочная подписка. Сначала отключи её, чтобы списывать дни.",env);
    return;
  }
  const current=Math.max(now,subscriptionUntil(sub));
  const until=Math.max(now,current-days*86400000);
  await env.DB.prepare("UPDATE user_subscriptions SET manual_until=?,trial_until=MIN(COALESCE(trial_until,?),?),expired_notice_sent_at=NULL,reminder_3d_sent_at=NULL,reminder_1d_sent_at=NULL,updated_at=? WHERE telegram_user_id=?")
    .bind(until,until,until,now,String(id)).run();
  const removed=Math.max(0,Math.ceil((current-until)/86400000));
  if(u.private_chat_id) await notify("ℹ️ Администратор изменил срок подписки Dialog Assistant.\nСписано: "+removed+" дн.\nДоступ до: "+new Date(until).toLocaleString("ru-RU",{timeZone:"UTC"})+(until<=now?"\n\nПодписка завершена.":""),
    env,u.private_chat_id);
  await showAdminUser(chatId,id,env,messageId);
}
async function showAdminPayments(chatId,env,messageId,offset=0) {
  await ensurePaymentsTable(env);const limit=8,total=await env.DB.prepare("SELECT COUNT(*) n FROM subscription_payments").first();
  const r=await env.DB.prepare(`SELECT p.*,u.username,u.first_name FROM subscription_payments p LEFT JOIN bot_users u ON u.telegram_user_id=p.telegram_user_id ORDER BY p.created_at DESC LIMIT ? OFFSET ?`).bind(limit,offset).all();
  const items=r.results||[],body=items.map((p,i)=>(offset+i+1)+". "+(p.first_name||"Пользователь")+(p.username?" (@"+p.username+")":"")+"\n   "+p.total_amount+" "+p.currency+" · "+new Date(Number(p.created_at)).toLocaleString("ru-RU",{timeZone:"UTC"})+"\n   ID: "+p.telegram_user_id).join("\n\n");
  const kb=[],nav=[];if(offset>0)nav.push({text:"⬅️",callback_data:"admin:payments:"+Math.max(0,offset-limit)});if(offset+limit<Number(total?.n||0))nav.push({text:"➡️",callback_data:"admin:payments:"+(offset+limit)});if(nav.length)kb.push(nav);kb.push([{text:"⬅️ Админ-панель",callback_data:"menu:admin"}]);
  const payload={chat_id:chatId,text:"💳 ИСТОРИЯ ПЛАТЕЖЕЙ · "+(total?.n||0)+"\n\n"+(body||"Платежей пока нет."),reply_markup:{inline_keyboard:kb}};
  if(messageId){payload.message_id=messageId;await tg("editMessageText",payload,env);}else await tg("sendMessage",payload,env);
}
async function showAdminStats(chatId,env,messageId) {
  await ensurePaymentsTable(env);
  await ensurePermanentAccessColumn(env);
  const [rev,users,day,month,active,expired]=await Promise.all([
    env.DB.prepare("SELECT COALESCE(SUM(total_amount),0) n FROM subscription_payments WHERE currency='XTR'").first(),
    env.DB.prepare("SELECT COUNT(*) n FROM bot_users").first(),
    env.DB.prepare("SELECT COUNT(*) n FROM bot_users WHERE created_at>=?").bind(Date.now()-86400000).first(),
    env.DB.prepare("SELECT COUNT(*) n FROM bot_users WHERE created_at>=?").bind(Date.now()-2592000000).first(),
    env.DB.prepare("SELECT COUNT(*) n FROM user_subscriptions WHERE permanent_access=1 OR MAX(COALESCE(trial_until,0),COALESCE(manual_until,0))>?").bind(Date.now()).first(),
    env.DB.prepare("SELECT COUNT(*) n FROM user_subscriptions WHERE permanent_access=0 AND MAX(COALESCE(trial_until,0),COALESCE(manual_until,0))<=?").bind(Date.now()).first()
  ]);
  return editPanel(chatId,messageId,"📈 ВЫРУЧКА И РЕГИСТРАЦИИ\n\n⭐ Выручка: "+(rev?.n||0)+" Stars\n👥 Пользователей: "+(users?.n||0)+"\n🆕 За сутки: "+(day?.n||0)+"\n📅 За 30 дней: "+(month?.n||0)+"\n\n✅ Активных подписок: "+(active?.n||0)+"\n⌛ Завершённых подписок: "+(expired?.n||0),env);
}

async function handleSubscriptionCommand(message, env, command, args) {
  const chatId = message.chat.id;
  const userId = String(message.from.id);
  if (command === "/subscription" || command === "/buy") {
    await showSubscription(chatId, userId, env);
    return true;
  }
  if (command === "/referral") {
    await showReferral(chatId,userId,env);
    return true;
  }
  if (!isAdmin(userId, env)) return false;
  if (command === "/admin") { await showAdminPanel(chatId,env); return true; }
  if (command === "/payments") { await showAdminPayments(chatId,env); return true; }
  if (command === "/revenue" || command === "/growth") { await showAdminStats(chatId,env); return true; }
  if (command === "/block" || command === "/unblock") {
    const username=args[0];
    if(!username || !/^@?[a-zA-Z0-9_]{5,32}$/.test(username)){await notify("Формат: "+command+" @username",env,chatId);return true;}
    const target=await findUserByUsername(username,env);
    if(!target){await notify("Пользователь не найден. Он должен запустить /start.",env,chatId);return true;}
    await ensureAdminTables(env);
    if(command==="/block")await env.DB.prepare("INSERT OR REPLACE INTO blocked_users VALUES (?,?,?,?)").bind(String(target.telegram_user_id),Date.now(),"Блокировка администратором",String(env.ADMIN_ID)).run();
    else await env.DB.prepare("DELETE FROM blocked_users WHERE telegram_user_id=?").bind(String(target.telegram_user_id)).run();
    if(target.private_chat_id)await notify(command==="/block"?"⛔ Доступ заблокирован администратором.":"🔓 Доступ восстановлен.",env,target.private_chat_id);
    await notify(command==="/block"?"Пользователь заблокирован.":"Пользователь разблокирован.",env,chatId);return true;
  }
  if (command === "/users") {
    const rows = await env.DB.prepare("SELECT u.telegram_user_id, u.username, u.first_name, s.trial_until, s.manual_until FROM bot_users u LEFT JOIN user_subscriptions s ON s.telegram_user_id=u.telegram_user_id ORDER BY u.created_at DESC LIMIT 50").all();
    const users = rows.results || [];
    const lines = users.map((u, i) => {
      const until = Math.max(Number(u.trial_until || 0), Number(u.manual_until || 0));
      const name = [u.first_name, u.username ? "@" + u.username : ""].filter(Boolean).join(" ");
      return (i + 1) + ". " + (name || "Без имени") + "\nID: " + u.telegram_user_id + "\n" + (until > Date.now() ? "✅ до " + new Date(until).toLocaleDateString("ru-RU") : "⏳ доступ завершён");
    });
    await notify("👥 Пользователи Dialog Assistant (" + users.length + "):\n\n" + (lines.join("\n\n") || "Пока нет пользователей.") + "\n\nКоманды: /grant @username ДНИ · /revoke @username · /sub @username", env, chatId);
    return true;
  }
  if (command === "/grant") {
    const username = args[0], days = Number(args[1]);
    if (!username || !/^@?[a-zA-Z0-9_]{5,32}$/.test(username) || !Number.isInteger(days) || days < 1 || days > 3650) {
      await notify("Формат: /grant @username ДНИ\nНапример: /grant @example 30", env, chatId);
      return true;
    }
    const user = await findUserByUsername(username, env);
    if (!user) {
      await notify("❌ Пользователь " + username + " не найден. Он должен хотя бы один раз запустить бота командой /start.", env, chatId);
      return true;
    }
    const target = String(user.telegram_user_id), now = Date.now();
    const current = await ensureSubscription(target, env);
    const until = Math.max(now, subscriptionUntil(current)) + days * 86400000;
    await env.DB.prepare("UPDATE user_subscriptions SET manual_until=?, expired_notice_sent_at=NULL, updated_at=? WHERE telegram_user_id=?").bind(until, now, target).run();
    if (user.private_chat_id) await notify("🎉 Администратор выдал тебе доступ к Dialog Assistant на " + days + " дн. До: " + new Date(until).toLocaleString("ru-RU", { timeZone: "UTC" }), env, user.private_chat_id);
    await notify("✅ Подписка выдана пользователю @" + user.username + " на " + days + " дн. До: " + new Date(until).toLocaleString("ru-RU", { timeZone: "UTC" }), env, chatId);
    return true;
  }
  if (command === "/revoke") {
    const username = args[0];
    if (!username || !/^@?[a-zA-Z0-9_]{5,32}$/.test(username)) {
      await notify("Формат: /revoke @username", env, chatId);
      return true;
    }
    const user = await findUserByUsername(username, env);
    if (!user) {
      await notify("❌ Пользователь " + username + " не найден. Проверь юзернейм и попроси его запустить /start.", env, chatId);
      return true;
    }
    const target = String(user.telegram_user_id), now = Date.now();
    await ensureSubscription(target, env);
    await env.DB.prepare("UPDATE user_subscriptions SET trial_until=?, manual_until=NULL, permanent_access=0, expired_notice_sent_at=NULL, updated_at=? WHERE telegram_user_id=?").bind(now, now, target).run();
    await notify("⛔ Доступ пользователя @" + user.username + " отключён.", env, chatId);
    if (user.private_chat_id) await notify("⛔ Доступ к Dialog Assistant приостановлен администратором.", env, user.private_chat_id);
    return true;
  }
  if (command === "/sub") {
    const username = args[0];
    if (!username || !/^@?[a-zA-Z0-9_]{5,32}$/.test(username)) {
      await notify("Формат: /sub @username", env, chatId);
      return true;
    }
    const user = await findUserByUsername(username, env);
    if (!user) {
      await notify("❌ Пользователь " + username + " не найден.", env, chatId);
      return true;
    }
    const status = await subscriptionStatus(String(user.telegram_user_id), env);
    await notify("👤 Пользователь: @" + user.username + "\nСтатус: " + (status.active ? "активна" : "не активна") + "\nДоступ до: " + new Date(status.until).toLocaleString("ru-RU", { timeZone: "UTC" }), env, chatId);
    return true;
  }
  return false;
}

async function handleUpdate(u, env) {
  if (u.pre_checkout_query) return handlePreCheckoutQuery(u.pre_checkout_query, env);
  if (u.callback_query) return handleCallback(u.callback_query, env);
  if (u.message?.chat?.type === "private") {
    const message = u.message;
    if (message.successful_payment) return handleSuccessfulPayment(message, env);
    if (!isAdmin(message.from.id, env) && await isUserBlocked(message.from.id,env)) {
      await notify("⛔ Твой доступ к Dialog Assistant заблокирован администратором.",env,message.chat.id); return;
    }
    const command = (message.text || "").trim().split(/\s+/)[0].split("@")[0];
    const args = (message.text || "").trim().split(/\s+/).slice(1);
    if (await handleSubscriptionCommand(message, env, command, args)) return;
    if (command === "/testphoto") {
      const row = await env.DB.prepare(`
        SELECT m.media_type, m.file_id, m.caption, m.message_id
        FROM messages m
        JOIN business_connections bc ON bc.id=m.business_connection_id
        WHERE bc.owner_user_id=? AND m.media_type='photo' AND m.file_id IS NOT NULL
        ORDER BY m.message_date DESC LIMIT 1
      `).bind(message.from.id).first();
      if (!row) {
        await notify("Не нашёл сохранённого фото для твоего аккаунта.", env, message.chat.id);
        return;
      }
      try {
        await sendArchivedMedia(message.chat.id, row.media_type, row.file_id,
          "Диагностическая проверка сохранённого фото · сообщение #" + row.message_id, env);
        await notify("✅ Telegram повторно отправил сохранённое фото. file_id доступен для отправки.", env, message.chat.id);
      } catch (error) {
        console.error("Test photo resend failed:", error);
        await notify("❌ Telegram не разрешил повторно отправить это фото. Ответ API: " +
          String(error?.message || error).slice(0, 700), env, message.chat.id);
      }
      return;
    }
    if (command === "/start") {
      const now = Date.now();
      await ensureReferralTables(env);
      const startArg=args[0]||"";
      await recordMarketingStart(message.from.id,startArg,now,env);
      const inviterId=startArg.startsWith("ref_")?startArg.slice(4):"";
      if(inviterId && inviterId!==String(message.from.id) && /^\\d{1,20}$/.test(inviterId)) {
        const exists=await env.DB.prepare("SELECT 1 FROM referrals WHERE invited_user_id=?").bind(String(message.from.id)).first();
        const inviterExists=await env.DB.prepare("SELECT 1 FROM bot_users WHERE telegram_user_id=?").bind(inviterId).first();
        if(!exists && inviterExists) await env.DB.prepare("INSERT OR IGNORE INTO referrals (invited_user_id,inviter_user_id,created_at) VALUES (?,?,?)").bind(String(message.from.id),inviterId,now).run();
      }
      await env.DB.prepare(`
        INSERT INTO bot_users (telegram_user_id, private_chat_id, username, first_name, is_active, created_at, updated_at)
        VALUES (?, ?, ?, ?, 1, ?, ?)
        ON CONFLICT(telegram_user_id) DO UPDATE SET
          private_chat_id=excluded.private_chat_id,
          username=excluded.username,
          first_name=excluded.first_name,
          is_active=1,
          updated_at=excluded.updated_at
      `).bind(String(message.from.id), String(message.chat.id),
        message.from.username || null, message.from.first_name || null, now, now).run();
      if (isAdmin(message.from.id, env)) {
        await showAdminPanel(message.chat.id, env);
      } else {
        await showWelcomeScreen(message.chat.id,String(message.from.id),env);
      }
    }
    return;
  }
  if (u.business_connection) {
    const c = u.business_connection;
    await env.DB.prepare(`
      INSERT INTO business_connections (id, owner_user_id, user_chat_id, is_enabled, rights_json, updated_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET owner_user_id=excluded.owner_user_id,
      user_chat_id=excluded.user_chat_id, is_enabled=excluded.is_enabled,
      rights_json=excluded.rights_json, updated_at=excluded.updated_at
    `).bind(c.id, c.user.id, c.user_chat_id, c.is_enabled ? 1 : 0,
      JSON.stringify(c.rights || {}), Date.now()).run();
    const now = Date.now();
    await ensureSubscription(c.user.id, env);
    await env.DB.prepare(`
      INSERT INTO bot_users (telegram_user_id, private_chat_id, is_active, created_at, updated_at)
      VALUES (?, ?, 1, ?, ?)
      ON CONFLICT(telegram_user_id) DO UPDATE SET
        private_chat_id=excluded.private_chat_id,
        is_active=1,
        updated_at=excluded.updated_at
    `).bind(String(c.user.id), String(c.user_chat_id), now, now).run();
    await showWelcomeScreen(String(c.user_chat_id),String(c.user.id),env);
    return;
  }
  if (u.business_message || u.edited_business_message || u.deleted_business_messages) {
    if (!(await gateBusinessUpdate(u, env))) return;
  }
  if (u.business_message) {
    await saveMessage(u.business_message, env);
    await handleSaveReply(u.business_message, env);
    return;
  }
  if (u.edited_business_message) return editMessage(u.edited_business_message, env);
  if (u.deleted_business_messages) return deleteMessages(u.deleted_business_messages, env);
}

function senderOf(m) {
  const s = m.from || m.sender_chat || {};
  return {
    id: s.id || null,
    name: [s.first_name, s.last_name].filter(Boolean).join(" ") ||
      s.title || (s.username ? `@${s.username}` : "Неизвестен")
  };
}

function mediaOf(m) {
  if (m.photo?.length) return ["photo", m.photo[m.photo.length - 1].file_id];
  for (const [field, type] of [["video","video"],["document","document"],["voice","voice"],
    ["audio","audio"],["animation","animation"],["sticker","sticker"],["video_note","video_note"]]) {
    if (m[field]?.file_id) return [type, m[field].file_id];
  }
  return [null, null];
}

async function saveMessage(m, env) {
  const s = senderOf(m), [type, fileId] = mediaOf(m), now = Date.now();
  await env.DB.prepare(`
    INSERT INTO chats (business_connection_id, chat_id, chat_type, title, username, last_seen_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(business_connection_id, chat_id) DO UPDATE SET
    chat_type=excluded.chat_type, title=excluded.title, username=excluded.username,
    last_seen_at=excluded.last_seen_at
  `).bind(m.business_connection_id, m.chat.id, m.chat.type, m.chat.title || null,
    m.chat.username || null, now).run();

  await env.DB.prepare(`
    INSERT INTO messages (business_connection_id, chat_id, message_id, sender_id, sender_name,
      message_date, text, caption, media_type, file_id, is_deleted, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
    ON CONFLICT(business_connection_id, chat_id, message_id) DO UPDATE SET
      sender_id=excluded.sender_id, sender_name=excluded.sender_name, text=excluded.text,
      caption=excluded.caption, media_type=excluded.media_type, file_id=excluded.file_id,
      is_deleted=0, updated_at=excluded.updated_at
  `).bind(m.business_connection_id, m.chat.id, m.message_id, s.id, s.name, m.date,
    m.text || null, m.caption || null, type, fileId, now, now).run();


}

async function handleSaveReply(m, env) {
  const commandText = [m.text || "", m.caption || ""].join(" ");
  if (!/(^|\s)#save(?:$|\s)/i.test(commandText)) return;

  const reply = m.reply_to_message;
  if (!reply) {
    await notifyBusiness("⚠️ Команда #save получена, но Telegram не передал исходное сообщение. Ответь #save непосредственно на фото или видео.", m.business_connection_id, env);
    return;
  }

  // Не пытаемся пересылать защищённый контент. Флаг не доказывает таймер,
  // но Telegram явно пометил сообщение как защищённое.
  if (reply.has_protected_content === true) {
    await notifyBusiness("🔒 Это защищённое медиа. Telegram передал только доступные метаданные, но не разрешил повторную отправку через обычный метод. Содержимое не скачивалось и не копировалось. Обычные фото и видео продолжают сохраняться как раньше.", m.business_connection_id, env);
    return;
  }

  const [mediaType, fileId] = mediaOf(reply);
  if (!mediaType || !fileId) {
    await notifyBusiness("⚠️ В исходном сообщении нет доступного медиафайла. Ничего не переслано.", m.business_connection_id, env);
    return;
  }

  const connection = await env.DB.prepare(
    "SELECT user_chat_id FROM business_connections WHERE id=? AND is_enabled=1"
  ).bind(m.business_connection_id).first();
  if (!connection?.user_chat_id) return;

  try {
    await sendArchivedMedia(
      connection.user_chat_id,
      mediaType,
      fileId,
      "📥 Сохранено по команде #save · исходное сообщение #" + reply.message_id,
      env
    );
    await notify("✅ Исходное медиа отправлено в твой архив по команде #save.", env, connection.user_chat_id);
  } catch (error) {
    console.error("Save-reply media delivery failed:", error);
    await notify("❌ Telegram не смог повторно отправить исходное медиа.\nПричина API: " + String(error?.message || error || "Неизвестная ошибка").slice(0, 700), env, connection.user_chat_id);
  }
}

async function editMessage(m, env) {
  const key = [m.business_connection_id, m.chat.id, m.message_id];
  const old = await env.DB.prepare(`
    SELECT sender_id, text, caption, sender_name FROM messages
    WHERE business_connection_id=? AND chat_id=? AND message_id=?
  `).bind(...key).first();
  const connection = await env.DB.prepare(
    "SELECT owner_user_id, user_chat_id FROM business_connections WHERE id=? AND is_enabled=1"
  ).bind(m.business_connection_id).first();
  const status = connection ? await subscriptionStatus(connection.owner_user_id, env) : { active: true };
  const hasKnownAuthor = old?.sender_id !== null && old?.sender_id !== undefined;
  const isOwnerMessage = hasKnownAuthor && connection?.owner_user_id !== null &&
    connection?.owner_user_id !== undefined &&
    String(old.sender_id) === String(connection.owner_user_id);

  if (old && (old.text !== (m.text || null) || old.caption !== (m.caption || null))) {
    await env.DB.prepare(`
      INSERT INTO message_versions (business_connection_id, chat_id, message_id, text, caption, version_date)
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(...key, old.text, old.caption, Date.now()).run();
  }

  if (connection?.user_chat_id && !isOwnerMessage) {
    const chat = m.chat.title || (m.chat.username ? "@" + m.chat.username : String(m.chat.id));
    if (!status.active && !isAdmin(connection.owner_user_id, env)) {
      await tg("sendMessage", {
        chat_id: connection.user_chat_id,
        text: "✏️ Сообщение было изменено.\n\nНажми «Показать сообщение», чтобы узнать о возможностях просмотра архива.",
        reply_markup: { inline_keyboard: [[{ text: "👁 Показать сообщение", callback_data: "lockedshow:" + m.chat.id + ":" + m.message_id }]] }
      }, env);
      // Preserve the edited version and its previous text in message_versions.
      await saveMessage(m, env);
      return;
    }
    if (old && (old.text !== (m.text || null) || old.caption !== (m.caption || null)) && hasKnownAuthor) {
      await notifyBusiness("✏️ ИЗМЕНЕНО СООБЩЕНИЕ\n\n💬 Чат: " + chat +
        "\n👤 Автор: " + (old.sender_name || "Неизвестен") +
        "\n\nБЫЛО:\n" + (old.text || old.caption || "Медиа или сообщение без текста") +
        "\n\nСТАЛО:\n" + (m.text || m.caption || "Медиа или сообщение без текста"), m.business_connection_id, env);
    }
  }
  if (!status.active && !isAdmin(connection?.owner_user_id, env)) return;
  await saveMessage(m, env);
}
async function sendArchivedMedia(chatId, mediaType, fileId, caption, env) {
  if (!fileId) return false;
  const methods = {
    photo: ["sendPhoto", "photo"],
    voice: ["sendVoice", "voice"],
    video_note: ["sendVideoNote", "video_note"],
    video: ["sendVideo", "video"],
    audio: ["sendAudio", "audio"],
    document: ["sendDocument", "document"],
    animation: ["sendAnimation", "animation"],
    sticker: ["sendSticker", "sticker"]
  };
  const entry = methods[mediaType];
  if (!entry) return false;
  const payload = { chat_id: chatId, [entry[1]]: fileId };
  if (mediaType !== "video_note" && mediaType !== "sticker" && caption) {
    payload.caption = caption.slice(0, 1000);
  }
  await tg(entry[0], payload, env);
  return true;
}

async function deleteMessages(d, env) {
  for (const id of d.message_ids || []) {
    const key = [d.business_connection_id, d.chat.id, id];
    const old = await env.DB.prepare(`
      SELECT sender_id, sender_name, text, caption, media_type, file_id FROM messages
      WHERE business_connection_id=? AND chat_id=? AND message_id=?
    `).bind(...key).first();

    const connection = await env.DB.prepare(
      "SELECT owner_user_id, user_chat_id FROM business_connections WHERE id=? AND is_enabled=1"
    ).bind(d.business_connection_id).first();

    // Telegram does not identify who initiated deletion. For expired users,
    // notify even when the archived copy/author is missing; active users retain
    // the existing known-author/non-owner notification rule.
    const hasKnownAuthor = old?.sender_id !== null && old?.sender_id !== undefined;
    const isOwnerMessage = hasKnownAuthor && connection?.owner_user_id !== null &&
      connection?.owner_user_id !== undefined &&
      String(old.sender_id) === String(connection.owner_user_id);
    const status = connection ? await subscriptionStatus(connection.owner_user_id, env) : { active: true };
    const lockedNotice = Boolean(connection?.user_chat_id && !status.active &&
      !isAdmin(connection.owner_user_id, env) && !isOwnerMessage);
    const shouldNotify = Boolean(connection?.user_chat_id && !isOwnerMessage &&
      (lockedNotice || hasKnownAuthor));
    const ownerChatId = shouldNotify ? connection.user_chat_id : null;

    await env.DB.prepare(`
      INSERT INTO events (business_connection_id, chat_id, message_id, event_type, event_date, details, notified)
      VALUES (?, ?, ?, 'deleted', ?, ?, ?)
    `).bind(d.business_connection_id, d.chat.id, id, Date.now(),
      JSON.stringify({
        ...(old || { archive_status: "copy_not_found" }),
        notification_skipped: !shouldNotify,
        skip_reason: isOwnerMessage ? "owner_authored" : (!hasKnownAuthor && !lockedNotice ? "author_unknown" : null)
      }), shouldNotify ? 1 : 0).run();

    await env.DB.prepare(`
      UPDATE messages SET is_deleted=1 WHERE business_connection_id=? AND chat_id=? AND message_id=?
    `).bind(...key).run();

    if (!ownerChatId) continue;

    const chat = d.chat.title || (d.chat.username ? "@" + d.chat.username : String(d.chat.id));
    const messageText = old
      ? (old.text || old.caption || "[" + (old.media_type || "вложение") + "]")
      : "Предварительная копия не найдена.";
    if (lockedNotice) {
      await tg("sendMessage", {
        chat_id: ownerChatId,
        text: "🗑 " + (old?.sender_name || "Пользователь") + " удалил сообщение.\n\nНажми «Показать сообщение», чтобы открыть сохранённое содержимое.",
        reply_markup: { inline_keyboard: [[{ text: "👁 Показать сообщение", callback_data: "lockedshow:" + d.chat.id + ":" + id }]] }
      }, env);
      continue;
    }
    await notify(
      "🗑 Удалено сообщение\n\n" +
      "💬 Чат: " + chat + "\n" +
      "👤 Автор: " + (old?.sender_name || "Неизвестен") + "\n\n" +
      "📝 Сообщение:\n" + messageText,
      env,
      ownerChatId
    );

    if (old?.file_id && old?.media_type) {
      try {
        await sendArchivedMedia(ownerChatId, old.media_type, old.file_id, old.caption, env);
      } catch (error) {
        console.error("Archived media delivery failed:", error);
        await notify("⚠️ Медиафайл сохранён, но Telegram не смог повторно отправить его. Возможно, файл недоступен или срок его хранения истёк.", env, ownerChatId);
      }
    }
  }
}