export default {
  async fetch(request, env) {
    if (request.method === "GET") {
      return Response.json({ ok: true, service: "TG Assistant", status: "running" });
    }
    if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });
    if (!env.WEBHOOK_SECRET || request.headers.get("X-Telegram-Bot-Api-Secret-Token") !== env.WEBHOOK_SECRET) {
      return new Response("Unauthorized", { status: 401 });
    }
    try {
      await handleUpdate(await request.json(), env);
      return Response.json({ ok: true });
    } catch (error) {
      console.error("Update failed:", error);
      return new Response("Internal error", { status: 500 });
    }
  }
};

async function tg(method, payload, env) {
  const r = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  const j = await r.json();
  if (!j.ok) throw new Error(j.description || `Telegram ${method} failed`);
  return j.result;
}

async function notify(text, env) {
  if (env.ADMIN_ID) await tg("sendMessage", {
    chat_id: env.ADMIN_ID, text: text.slice(0, 4000), disable_web_page_preview: true
  }, env);
}

async function handleUpdate(u, env) {
  if (u.message?.chat?.type === "private" && String(u.message.chat.id) === String(env.ADMIN_ID)) {
    if (u.message.text === "/start") await notify("TG Assistant запущен.\n/status — состояние\n/help — возможности и ограничения", env);
    if (u.message.text === "/status") await notify("TG Assistant работает. D1 подключена.", env);
    if (u.message.text === "/help") await notify("Бот архивирует доступные сообщения подключённого Business-аккаунта и сообщает об изменениях/удалениях. Используйте архив только с законным основанием и предварительным уведомлением участников. Защищённые одноразовые медиа не обходятся.", env);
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
    if (!c.is_enabled) await notify("Business-подключение отключено.", env);
    return;
  }
  if (u.business_message) return saveMessage(u.business_message, env);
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
      updated_at=excluded.updated_at
  `).bind(m.business_connection_id, m.chat.id, m.message_id, s.id, s.name, m.date,
    m.text || null, m.caption || null, type, fileId, now, now).run();
}

async function editMessage(m, env) {
  const key = [m.business_connection_id, m.chat.id, m.message_id];
  const old = await env.DB.prepare(`
    SELECT text, caption, sender_name FROM messages
    WHERE business_connection_id=? AND chat_id=? AND message_id=?
  `).bind(...key).first();

  if (old && (old.text !== (m.text || null) || old.caption !== (m.caption || null))) {
    await env.DB.prepare(`
      INSERT INTO message_versions (business_connection_id, chat_id, message_id, text, caption, version_date)
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(...key, old.text, old.caption, Date.now()).run();

    await notify(`✏️ Изменено сообщение\nЧат: ${m.chat.title || m.chat.username || m.chat.id}\nАвтор: ${old.sender_name || "неизвестен"}\n\nСтарая версия:\n${old.text || old.caption || "[медиа]"}\n\nНовая версия:\n${m.text || m.caption || "[медиа без текста]"}`, env);
  }
  await saveMessage(m, env);
}

async function deleteMessages(d, env) {
  for (const id of d.message_ids || []) {
    const key = [d.business_connection_id, d.chat.id, id];
    const old = await env.DB.prepare(`
      SELECT sender_name, text, caption, media_type FROM messages
      WHERE business_connection_id=? AND chat_id=? AND message_id=?
    `).bind(...key).first();

    await env.DB.prepare(`
      INSERT INTO events (business_connection_id, chat_id, message_id, event_type, event_date, details, notified)
      VALUES (?, ?, ?, 'deleted', ?, ?, 1)
    `).bind(d.business_connection_id, d.chat.id, id, Date.now(),
      JSON.stringify(old || { archive_status: "copy_not_found" })).run();

    await env.DB.prepare(`
      UPDATE messages SET is_deleted=1
      WHERE business_connection_id=? AND chat_id=? AND message_id=?
    `).bind(...key).run();

    const chat = d.chat.title || d.chat.username || d.chat.id;
    await notify(old
      ? `🗑 Удалено сообщение\nЧат: ${chat}\nАвтор: ${old.sender_name || "неизвестен"}\n\nРанее сохранённая копия:\n${old.text || old.caption || `[${old.media_type || "вложение"}]`}`
      : `🗑 Сообщение удалено\nЧат: ${chat}\nID: ${id}\nПредварительная копия не найдена.`, env);
  }
}
