export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";

    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    const json = (data, status = 200, extraHeaders = {}) =>
      new Response(JSON.stringify(data), {
        status,
        headers: {
          "Content-Type": "application/json",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "DENY",
          ...extraHeaders,
        },
      });

    const checkRateLimit = async (action, limit = 10, windowSec = 900) => {
      const key = `${action}:${ip}`;
      const now = Math.floor(Date.now() / 1000);
      const row = await env.DB.prepare("SELECT count, reset_at FROM rate_limits WHERE ip_key = ?").bind(key).first();
      if (!row || row.reset_at < now) {
        await env.DB.prepare("INSERT OR REPLACE INTO rate_limits (ip_key, count, reset_at) VALUES (?, 1, ?)")
          .bind(key, now + windowSec).run();
        return true;
      }
      if (row.count >= limit) return false;
      await env.DB.prepare("UPDATE rate_limits SET count = count + 1 WHERE ip_key = ?").bind(key).run();
      return true;
    };

    const verifyTurnstile = async (token) => {
      if (!token) return false;
      const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ secret: env.TURNSTILE_SECRET_KEY, response: token, remoteip: ip }),
      });
      const data = await res.json();
      return !!data.success;
    };

    const hashPassword = async (password) => {
      const enc = new TextEncoder();
      const keyMaterial = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
      const salt = enc.encode(env.PASSWORD_SALT || "primedrip-default-salt");
      const bits = await crypto.subtle.deriveBits(
        { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
        keyMaterial,
        256
      );
      return Array.from(new Uint8Array(bits)).map(b => b.toString(16).padStart(2, "0")).join("");
    };

    const getSession = async () => {
      const cookie = request.headers.get("Cookie") || "";
      const match = cookie.match(/pd_session=([a-f0-9-]+)/);
      if (!match) return null;
      const now = Math.floor(Date.now() / 1000);
      return await env.DB.prepare("SELECT * FROM sessions WHERE token = ? AND expires_at > ?").bind(match[1], now).first();
    };

    try {
      if (url.pathname === "/api/products" && request.method === "GET") {
        const { results } = await env.DB.prepare("SELECT * FROM products WHERE in_stock = 1 ORDER BY id ASC").all();
        return json({ products: results || [] });
      }

      if (url.pathname === "/api/auth/signup" && request.method === "POST") {
        if (!(await checkRateLimit("signup", 5, 900))) return json({ error: "Too many attempts. Try later." }, 429);
        const { name, email, password, turnstileToken } = await request.json();
        if (!(await verifyTurnstile(turnstileToken))) return json({ error: "Bot check failed" }, 400);
        if (!name || !email || !password || password.length < 6) return json({ error: "Invalid details" }, 400);

        const cleanEmail = email.trim().toLowerCase();
        const passHash = await hashPassword(password);
        try {
          await env.DB.prepare("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)")
            .bind(name.trim(), cleanEmail, passHash).run();
        } catch {
          return json({ error: "Email already registered" }, 409);
        }

        const otp = String(Math.floor(100000 + Math.random() * 900000));
        const expiresAt = Math.floor(Date.now() / 1000) + 600;
        await env.DB.prepare("INSERT INTO otps (email, code, expires_at) VALUES (?, ?, ?)").bind(cleanEmail, otp, expiresAt).run();

        await fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            from: "PrimeDRIP <onboarding@resend.dev>",
            to: [cleanEmail],
            subject: "PrimeDRIP Verification OTP",
            html: `<p>Your PrimeDRIP verification code is: <strong>${otp}</strong></p><p>Valid for 10 minutes.</p>`,
          }),
        });
        return json({ message: "OTP sent to your email" });
      }

      if (url.pathname === "/api/auth/verify-otp" && request.method === "POST") {
        const { email, code } = await request.json();
        const now = Math.floor(Date.now() / 1000);
        const row = await env.DB.prepare(
          "SELECT * FROM otps WHERE email = ? AND code = ? AND used = 0 AND expires_at > ? ORDER BY id DESC LIMIT 1"
        ).bind(email.trim().toLowerCase(), code.trim(), now).first();
        if (!row) return json({ error: "Invalid or expired OTP" }, 400);

        await env.DB.prepare("UPDATE otps SET used = 1 WHERE id = ?").bind(row.id).run();
        await env.DB.prepare("UPDATE users SET is_verified = 1 WHERE email = ?").bind(email.trim().toLowerCase()).run();
        return json({ message: "Email verified! Now you can login." });
      }

      if (url.pathname === "/api/auth/login" && request.method === "POST") {
        if (!(await checkRateLimit("login", 8, 900))) return json({ error: "Too many login attempts" }, 429);
        const { email, password, turnstileToken } = await request.json();
        if (!(await verifyTurnstile(turnstileToken))) return json({ error: "Bot check failed" }, 400);

        const user = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email.trim().toLowerCase()).first();
        if (!user || !user.is_verified) return json({ error: "Account not found or not verified" }, 401);
        if ((await hashPassword(password)) !== user.password_hash) return json({ error: "Wrong password" }, 401);

        const token = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO sessions (token, user_id, is_admin, expires_at) VALUES (?, ?, 0, ?)")
          .bind(token, user.id, Math.floor(Date.now() / 1000) + 604800).run();

        return json({ message: "Logged in", user: { name: user.name, email: user.email } }, 200, {
          "Set-Cookie": `pd_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`,
        });
      }

      if (url.pathname === "/api/orders" && request.method === "POST") {
        const session = await getSession();
        if (!session) return json({ error: "Please login first" }, 401);

        const formData = await request.formData();
        const customerName = String(formData.get("customerName") || "").trim();
        const phone = String(formData.get("phone") || "").trim();
        const address = String(formData.get("address") || "").trim();
        const productName = String(formData.get("productName") || "").trim();
        const size = String(formData.get("size") || "M").trim();
        const amount = Number(formData.get("amount") || 0);
        const utrNumber = String(formData.get("utrNumber") || "").trim();

        if (!customerName || !phone || !address || !productName || !utrNumber || amount <= 0) {
          return json({ error: "All fields including UTR are required" }, 400);
        }

        const screenshotKey = "";
        const orderId = "PD-" + Math.floor(10000 + Math.random() * 90000);
        await env.DB.prepare(
          "INSERT INTO orders (order_id, user_id, customer_name, phone, address, product_name, size, amount, utr_number, screenshot_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ).bind(orderId, session.user_id, customerName, phone, address, productName, size, amount, utrNumber, screenshotKey).run();

        return json({ message: "Order placed!", orderId });
      }

      if (url.pathname.startsWith("/api/track/") && request.method === "GET") {
        const orderId = url.pathname.replace("/api/track/", "").trim();
        const order = await env.DB.prepare(
          "SELECT order_id, product_name, size, amount, status, tracking_link, created_at FROM orders WHERE order_id = ?"
        ).bind(orderId).first();
        if (!order) return json({ error: "Order not found" }, 404);
        return json({ order });
      }

      if (url.pathname === "/api/admin/login" && request.method === "POST") {
        if (!(await checkRateLimit("admin_login", 5, 1800))) return json({ error: "IP blocked temporarily" }, 429);
        const { password, turnstileToken } = await request.json();
        if (!(await verifyTurnstile(turnstileToken))) return json({ error: "Bot check failed" }, 400);
        if (!env.ADMIN_PASSWORD || password !== env.ADMIN_PASSWORD) {
          await env.DB.prepare("INSERT INTO audit_logs (event, ip, details) VALUES (?, ?, ?)")
            .bind("ADMIN_LOGIN_FAIL", ip, "Wrong password").run();
          return json({ error: "Wrong admin password" }, 401);
        }

        const token = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO sessions (token, user_id, is_admin, expires_at) VALUES (?, NULL, 1, ?)")
          .bind(token, Math.floor(Date.now() / 1000) + 86400).run();
        await env.DB.prepare("INSERT INTO audit_logs (event, ip, details) VALUES (?, ?, ?)")
          .bind("ADMIN_LOGIN_OK", ip, "Logged in").run();

        return json({ message: "Welcome Admin" }, 200, {
          "Set-Cookie": `pd_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=86400`,
        });
      }

      if (url.pathname === "/api/admin/orders" && request.method === "GET") {
        const session = await getSession();
        if (!session || !session.is_admin) return json({ error: "Forbidden" }, 403);
        const { results: orders } = await env.DB.prepare("SELECT * FROM orders ORDER BY created_at DESC").all();
        const { results: logs } = await env.DB.prepare("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 30").all();
        return json({ orders: orders || [], logs: logs || [] });
      }

      if (url.pathname === "/api/admin/orders/update" && request.method === "POST") {
        const session = await getSession();
        if (!session || !session.is_admin) return json({ error: "Forbidden" }, 403);
        const { orderId, status, trackingLink } = await request.json();
        await env.DB.prepare("UPDATE orders SET status = ?, tracking_link = ? WHERE order_id = ?")
          .bind(status, trackingLink || "", orderId).run();
        return json({ message: "Updated" });
      }

      if (url.pathname === "/api/admin/products" && request.method === "POST") {
        const session = await getSession();
        if (!session || !session.is_admin) return json({ error: "Forbidden" }, 403);
        const { name, category, price, fabric, image_url } = await request.json();
        await env.DB.prepare("INSERT INTO products (name, category, price, fabric, image_url) VALUES (?, ?, ?, ?, ?)")
          .bind(name, category, Number(price), fabric, image_url || "/images/default.png").run();
        return json({ message: "Product added" });
      }

      return json({ error: "API route not found" }, 404);
    } catch {
      return json({ error: "Server error" }, 500);
    }
  },
};
