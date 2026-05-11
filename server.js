require("dotenv").config();
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const { z } = require("zod");

async function sb(path, options = {}) {
  const url = `${process.env.SUPABASE_URL}/rest/v1/${path}`;
  const res = await fetch(url, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      apikey: process.env.SUPABASE_SERVICE_ROLE_KEY,
      Authorization: `Bearer ${process.env.SUPABASE_SERVICE_ROLE_KEY}`,
      ...(options.headers || {}),
    },
  });

  const text = await res.text();
  if (!res.ok) throw new Error(text);
  return text ? JSON.parse(text) : null;
}

const app = express();

app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "20kb" }));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  message: { error: "Te veel pogingen. Probeer later opnieuw." },
});

const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  message: { error: "Te veel accounts geprobeerd. Probeer later opnieuw." },
});

const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  message: { error: "Te veel admin pogingen. Probeer later opnieuw." },
});

app.get("/health", (req, res) => res.json({ ok: true }));

function authMiddleware(req, res, next) {
  try {
    const auth = req.headers.authorization;
    if (!auth) return res.status(401).json({ error: "No token" });

    const token = auth.split(" ")[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    req.user = decoded;
    next();
  } catch (e) {
    return res.status(401).json({ error: "Invalid token" });
  }
}

function adminMiddleware(req, res, next) {
  try {
    const auth = req.headers.authorization;
    if (!auth) return res.status(401).json({ error: "No admin token" });

    const token = auth.split(" ")[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    if (!decoded.isAdmin) {
      return res.status(403).json({ error: "Not admin" });
    }

    req.admin = decoded;
    next();
  } catch (e) {
    return res.status(401).json({ error: "Invalid admin token" });
  }
}

function startOfCurrentMonthIso() {
  const now = new Date();
  return new Date(now.getFullYear(), now.getMonth(), 1).toISOString();
}

function makeDisplayName(user, userSettings) {
  const firstName = userSettings?.first_name || "";
  const middleName = userSettings?.middle_name || "";
  const lastName = userSettings?.last_name || "";

  let displayName = user?.username || "Onbekend";

  if (firstName && lastName) {
    const first = firstName.toLowerCase();
    const initials =
      (middleName ? middleName[0].toLowerCase() : "") +
      lastName[0].toLowerCase();

    displayName = `${first}.${initials}`;
  }

  return displayName;
}

app.post("/auth/admin-login", adminLimiter, async (req, res) => {
  try {
    const schema = z.object({
      username: z.string().min(1),
      password: z.string().min(1),
    });

    const { username, password } = schema.parse(req.body);

    if (
      username !== process.env.ADMIN_USERNAME ||
      password !== process.env.ADMIN_PASSWORD
    ) {
      return res.status(401).json({ error: "Invalid admin login" });
    }

    const token = jwt.sign(
      { isAdmin: true, username },
      process.env.JWT_SECRET,
      { expiresIn: "2h" }
    );

    res.json({ token });
  } catch (e) {
    res.status(400).json({ error: "Ongeldige admin login" });
  }
});

app.post("/auth/register", registerLimiter, async (req, res) => {
  try {
    const schema = z.object({
      username: z.string().min(3).max(30),
      password: z.string().min(8).max(100),
      registration_key: z.string().min(1),
    });

    const { username, password, registration_key } = schema.parse(req.body);
    const cleanUsername = username.trim();

    if (registration_key !== process.env.REGISTRATION_KEY) {
      return res.status(403).json({ error: "Invalid registration key" });
    }

    const existing = await sb(
      `app_users?username=eq.${encodeURIComponent(cleanUsername)}&select=id`
    );

    if (existing?.[0]) {
      return res.status(409).json({ error: "Username already exists" });
    }

    const password_hash = await bcrypt.hash(password, 12);

    const created = await sb("app_users", {
      method: "POST",
      headers: { Prefer: "return=representation" },
      body: JSON.stringify([{ username: cleanUsername, password_hash }]),
    });

    res.json({ ok: true, userId: created[0].id });
  } catch (e) {
    res.status(400).json({ error: "Account aanmaken mislukt" });
  }
});

app.post("/auth/login", loginLimiter, async (req, res) => {
  try {
    const schema = z.object({
      username: z.string().min(1),
      password: z.string().min(1),
    });

    const { username, password } = schema.parse(req.body);

    const users = await sb(
      `app_users?username=eq.${encodeURIComponent(username.trim())}&select=*`
    );

    const user = users?.[0];
    if (!user) return res.status(401).json({ error: "Invalid login" });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: "Invalid login" });

    const token = jwt.sign(
      { userId: user.id, username: user.username },
      process.env.JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.json({ token });
  } catch (e) {
    res.status(400).json({ error: "Login mislukt" });
  }
});

app.get("/admin/users", adminMiddleware, async (req, res) => {
  try {
    const users = await sb("app_users?select=id,username");
    const settings = await sb(
      "user_settings?select=user_id,first_name,middle_name,last_name"
    );

    const list = users.map((user) => {
      const userSettings = settings.find(
        (s) => String(s.user_id) === String(user.id)
      );

      return {
        id: user.id,
        username: user.username,
        name: makeDisplayName(user, userSettings),
      };
    });

    res.json({ users: list });
  } catch (e) {
    res.status(400).json({ error: "Gebruikers ophalen mislukt" });
  }
});

app.delete("/admin/users/:id", adminMiddleware, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: "Invalid user id" });
    }

    await sb(`notifications?or=(recipient_user_id.eq.${id},actor_user_id.eq.${id})`, {
      method: "DELETE",
    });

    await sb(`notification_preferences?or=(user_id.eq.${id},target_user_id.eq.${id})`, {
      method: "DELETE",
    });

    await sb(`sales?user_id=eq.${id}`, { method: "DELETE" });
    await sb(`user_settings?user_id=eq.${id}`, { method: "DELETE" });
    await sb(`app_users?id=eq.${id}`, { method: "DELETE" });

    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: "Gebruiker verwijderen mislukt" });
  }
});

app.get("/stats/month", authMiddleware, async (req, res) => {
  try {
    const start = startOfCurrentMonthIso();

    const sales = await sb(
      `sales?user_id=eq.${req.user.userId}&created_at=gte.${encodeURIComponent(start)}&select=*`
    );

    res.json({
      gross: sales.length,
      ongoing: sales.filter((s) => s.status === "actief").length,
      cancelled: sales.filter((s) => s.status === "geannuleerd").length,
    });
  } catch (e) {
    res.status(400).json({ error: "Stats ophalen mislukt" });
  }
});

app.get("/leaderboard/month", authMiddleware, async (req, res) => {
  try {
    const start = startOfCurrentMonthIso();

    const sales = await sb(
      `sales?created_at=gte.${encodeURIComponent(start)}&select=*`
    );

    const users = await sb("app_users?select=id,username");
    const settings = await sb(
      "user_settings?select=user_id,first_name,middle_name,last_name"
    );

    const map = {};

    for (const sale of sales) {
      const userId = String(sale.user_id);
      map[userId] = (map[userId] || 0) + 1;
    }

    const board = Object.entries(map)
      .map(([userId, count]) => {
        const user = users.find((u) => String(u.id) === String(userId));
        const userSettings = settings.find(
          (s) => String(s.user_id) === String(userId)
        );

        return {
          agent: makeDisplayName(user, userSettings),
          count,
        };
      })
      .sort((a, b) => b.count - a.count);

    res.json({ board });
  } catch (e) {
    res.status(400).json({ error: "Leaderboard ophalen mislukt" });
  }
});

app.post("/sales", authMiddleware, async (req, res) => {
  try {
    const schema = z.object({
      offer_number: z.string().min(1).max(100),
      customer_name: z.string().min(1).max(100),
    });

    const { offer_number, customer_name } = schema.parse(req.body);

    const created = await sb("sales", {
      method: "POST",
      headers: { Prefer: "return=representation" },
      body: JSON.stringify([
        {
          user_id: req.user.userId,
          offer_number: offer_number.trim(),
          customer_name: customer_name.trim(),
          status: "actief",
        },
      ]),
    });

    const sale = created[0];

    const actorUsers = await sb(
      `app_users?id=eq.${req.user.userId}&select=id,username`
    );
    const actorSettings = await sb(
      `user_settings?user_id=eq.${req.user.userId}&select=user_id,first_name,middle_name,last_name`
    );

    const actorName = makeDisplayName(actorUsers?.[0], actorSettings?.[0]);

    const prefs = await sb(
      `notification_preferences?target_user_id=eq.${req.user.userId}&enabled=eq.true&select=user_id`
    );

    const notificationsToCreate = (prefs || [])
      .filter((p) => String(p.user_id) !== String(req.user.userId))
      .map((p) => ({
        recipient_user_id: p.user_id,
        actor_user_id: req.user.userId,
        sale_id: sale.id,
        message: `${actorName} heeft een sale toegevoegd: ${customer_name} (${offer_number})`,
        read: false,
      }));

    if (notificationsToCreate.length > 0) {
      await sb("notifications", {
        method: "POST",
        headers: { Prefer: "return=representation" },
        body: JSON.stringify(notificationsToCreate),
      });
    }

    res.json(sale);
  } catch (e) {
    res.status(400).json({ error: "Sale opslaan mislukt" });
  }
});

app.get("/sales/me", authMiddleware, async (req, res) => {
  try {
    const sales = await sb(
      `sales?user_id=eq.${req.user.userId}&order=id.desc`
    );

    res.json({ sales });
  } catch (e) {
    res.status(400).json({ error: "Sales ophalen mislukt" });
  }
});

app.patch("/sales/:id/cancel", authMiddleware, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: "Invalid sale id" });
    }

    await sb(`sales?id=eq.${id}&user_id=eq.${req.user.userId}`, {
      method: "PATCH",
      headers: { Prefer: "return=representation" },
      body: JSON.stringify({ status: "geannuleerd" }),
    });

    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: "Sale annuleren mislukt" });
  }
});

app.patch("/sales/:id", authMiddleware, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: "Invalid sale id" });
    }

    const schema = z.object({
      offer_number: z.string().min(1).max(100).optional(),
      customer_name: z.string().min(1).max(100).optional(),
      status: z.enum(["actief", "geannuleerd"]).optional(),
    });

    const data = schema.parse(req.body);

    const updated = await sb(`sales?id=eq.${id}&user_id=eq.${req.user.userId}`, {
      method: "PATCH",
      headers: { Prefer: "return=representation" },
      body: JSON.stringify(data),
    });

    res.json({ ok: true, sale: updated[0] });
  } catch (e) {
    res.status(400).json({ error: "Sale aanpassen mislukt" });
  }
});

app.delete("/sales/:id", authMiddleware, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: "Invalid sale id" });
    }

    await sb(`sales?id=eq.${id}&user_id=eq.${req.user.userId}`, {
      method: "DELETE",
    });

    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: "Sale verwijderen mislukt" });
  }
});

app.get("/settings/me", authMiddleware, async (req, res) => {
  try {
    const settings = await sb(
      `user_settings?user_id=eq.${req.user.userId}&select=*`
    );

    res.json({ settings: settings?.[0] || null });
  } catch (e) {
    res.status(400).json({ error: "Instellingen ophalen mislukt" });
  }
});

app.post("/settings/me", authMiddleware, async (req, res) => {
  try {
    const schema = z.object({
      first_name: z.string().max(100).optional(),
      middle_name: z.string().max(100).optional(),
      last_name: z.string().max(100).optional(),
      company_name: z.string().max(150).optional(),
      address: z.string().max(150).optional(),
      postal_city: z.string().max(150).optional(),
      country: z.string().max(100).optional(),
      kvk: z.string().max(50).optional(),
      btw_id: z.string().max(50).optional(),
      iban: z.string().max(50).optional(),
      email: z.string().max(150).optional(),
    });

    const data = schema.parse(req.body);

    const existing = await sb(
      `user_settings?user_id=eq.${req.user.userId}&select=id`
    );

    if (existing?.[0]) {
      const updated = await sb(`user_settings?user_id=eq.${req.user.userId}`, {
        method: "PATCH",
        headers: { Prefer: "return=representation" },
        body: JSON.stringify(data),
      });

      return res.json({ ok: true, settings: updated[0] });
    }

    const created = await sb("user_settings", {
      method: "POST",
      headers: { Prefer: "return=representation" },
      body: JSON.stringify([{ user_id: req.user.userId, ...data }]),
    });

    res.json({ ok: true, settings: created[0] });
  } catch (e) {
    res.status(400).json({ error: "Instellingen opslaan mislukt" });
  }
});

app.get("/agents", authMiddleware, async (req, res) => {
  try {
    const users = await sb("app_users?select=id,username");
    const settings = await sb(
      "user_settings?select=user_id,first_name,middle_name,last_name"
    );

    const prefs = await sb(
      `notification_preferences?user_id=eq.${req.user.userId}&select=target_user_id,enabled`
    );

    const agents = users.map((user) => {
      const userSettings = settings.find(
        (s) => String(s.user_id) === String(user.id)
      );

      const pref = prefs.find(
        (p) => String(p.target_user_id) === String(user.id)
      );

      return {
        id: user.id,
        name: makeDisplayName(user, userSettings),
        enabled: pref ? pref.enabled : true,
      };
    });

    res.json({ agents });
  } catch (e) {
    res.status(400).json({ error: "Agents ophalen mislukt" });
  }
});

app.post("/notification-preferences", authMiddleware, async (req, res) => {
  try {
    const schema = z.object({
      target_user_id: z.number().int().positive(),
      enabled: z.boolean(),
    });

    const { target_user_id, enabled } = schema.parse(req.body);

    const existing = await sb(
      `notification_preferences?user_id=eq.${req.user.userId}&target_user_id=eq.${target_user_id}&select=id`
    );

    if (existing?.[0]) {
      const updated = await sb(
        `notification_preferences?user_id=eq.${req.user.userId}&target_user_id=eq.${target_user_id}`,
        {
          method: "PATCH",
          headers: { Prefer: "return=representation" },
          body: JSON.stringify({ enabled }),
        }
      );

      return res.json({ ok: true, preference: updated[0] });
    }

    const created = await sb("notification_preferences", {
      method: "POST",
      headers: { Prefer: "return=representation" },
      body: JSON.stringify([
        {
          user_id: req.user.userId,
          target_user_id,
          enabled,
        },
      ]),
    });

    res.json({ ok: true, preference: created[0] });
  } catch (e) {
    res.status(400).json({ error: "Notificatie voorkeur opslaan mislukt" });
  }
});

app.get("/notifications/me", authMiddleware, async (req, res) => {
  try {
    const notifications = await sb(
      `notifications?recipient_user_id=eq.${req.user.userId}&order=id.desc&select=*`
    );

    res.json({ notifications });
  } catch (e) {
    res.status(400).json({ error: "Notificaties ophalen mislukt" });
  }
});

app.patch("/notifications/:id/read", authMiddleware, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: "Invalid notification id" });
    }

    const updated = await sb(
      `notifications?id=eq.${id}&recipient_user_id=eq.${req.user.userId}`,
      {
        method: "PATCH",
        headers: { Prefer: "return=representation" },
        body: JSON.stringify({ read: true }),
      }
    );

    res.json({ ok: true, notification: updated[0] });
  } catch (e) {
    res.status(400).json({ error: "Notificatie updaten mislukt" });
  }
});

app.listen(process.env.PORT || 4000, () => {
  console.log(`Backend running on http://localhost:${process.env.PORT || 4000}`);
});