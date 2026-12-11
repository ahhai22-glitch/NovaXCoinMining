const express = require("express");
const crypto = require("node:crypto");
const path = require("node:path");

const app = express();
const PORT = process.env.PORT || 3000;
const BOT_TOKEN = process.env.BOT_TOKEN;
const CHANNEL = "@NovaXCoinMining";
const GROUP = "@NovaXCoinMiningChat";

app.use(express.json({ limit: "20kb" }));
app.use(express.static(path.join(__dirname)));

function verifyTelegramInitData(initData) {
  if (!BOT_TOKEN || typeof initData !== "string" || !initData) return null;

  const params = new URLSearchParams(initData);
  const receivedHash = params.get("hash");
  const authDate = Number(params.get("auth_date"));
  if (!receivedHash || !Number.isFinite(authDate)) return null;

  // Reject old or future-dated Telegram login data.
  const now = Math.floor(Date.now() / 1000);
  if (authDate > now + 60 || now - authDate > 24 * 60 * 60) return null;

  params.delete("hash");
  params.delete("signature");
  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");

  const secretKey = crypto
    .createHmac("sha256", "WebAppData")
    .update(BOT_TOKEN)
    .digest();

  const calculatedHash = crypto
    .createHmac("sha256", secretKey)
    .update(dataCheckString)
    .digest();

  let received;
  try {
    received = Buffer.from(receivedHash, "hex");
  } catch {
    return null;
  }
  if (received.length !== calculatedHash.length ||
      !crypto.timingSafeEqual(received, calculatedHash)) return null;

  try {
    const user = JSON.parse(params.get("user") || "null");
    return user && Number.isInteger(user.id) ? user : null;
  } catch {
    return null;
  }
}

async function checkMembership(chatId, userId) {
  const url = `https://api.telegram.org/bot${BOT_TOKEN}/getChatMember`;
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, user_id: userId })
  });
  const result = await response.json();
  if (!response.ok || !result.ok) {
    throw new Error("Telegram membership check failed");
  }

  const member = result.result;
  return member.status === "creator" ||
    member.status === "administrator" ||
    member.status === "member" ||
    (member.status === "restricted" && member.is_member === true);
}

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, service: "NovaXCoinMining membership checker" });
});

app.post("/api/check-subscription", async (req, res) => {
  if (!BOT_TOKEN) {
    return res.status(503).json({ ok: false, error: "server_not_configured" });
  }

  const user = verifyTelegramInitData(req.body?.initData);
  if (!user) {
    return res.status(401).json({ ok: false, error: "invalid_telegram_data" });
  }

  try {
    const [channel, group] = await Promise.all([
      checkMembership(CHANNEL, user.id),
      checkMembership(GROUP, user.id)
    ]);

    return res.json({
      ok: true,
      subscribed: channel && group,
      channel,
      group
    });
  } catch (_error) {
    return res.status(502).json({
      ok: false,
      error: "telegram_check_failed",
      message: "تعذر التحقق من تيليغرام. تأكد أن البوت مشرف في القناة والمجموعة ثم حاول مجدداً."
    });
  }
});

app.get("*", (req, res, next) => {
  if (req.path.startsWith("/api/")) return next();
  res.sendFile(path.join(__dirname, "index.html"));
});

app.listen(PORT, () => {
  console.log(`NovaXCoinMining server listening on port ${PORT}`);
});
