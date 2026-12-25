export async function onRequestPost(context) {
  const { request, env } = context;

  try {
    const { email, otp, turnstileToken } = await request.json();

    if (!email || !otp) {
      return Response.json({ error: "Email and OTP required" }, { status: 400 });
    }

    // Verify Turnstile token if TURNSTILE_SECRET is set in Pages Environment Variables
    if (env.TURNSTILE_SECRET && turnstileToken) {
      const verifyRes = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          secret: env.TURNSTILE_SECRET,
          response: turnstileToken,
        }),
      });
      const verifyData = await verifyRes.json();
      if (!verifyData.success) {
        return Response.json({ error: "Turnstile verification failed" }, { status: 403 });
      }
    }

    // Send OTP via Resend
    const resendRes = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: "PrimeDRIP <onboarding@resend.dev>",
        to: [email],
        subject: `Your PrimeDRIP Verification Code: ${otp}`,
        html: `
          <div style="font-family:sans-serif;padding:24px;border:2px solid #d4af37;border-radius:16px;max-width:420px;">
            <h2 style="margin:0 0 8px;">Prime<span style="color:#d4af37;">DRIP</span></h2>
            <p style="color:#444;font-size:14px;">Your one-time verification code is:</p>
            <div style="font-size:32px;font-weight:900;letter-spacing:6px;color:#1c1917;margin:16px 0;">${otp}</div>
            <p style="color:#777;font-size:12px;">Do not share this code with anyone.</p>
          </div>
        `,
      }),
    });

    const data = await resendRes.json();
    if (!resendRes.ok) {
      return Response.json({ error: data.message || "Email send failed" }, { status: 500 });
    }

    return Response.json({ success: true, id: data.id });
  } catch (err) {
    return Response.json({ error: err.message }, { status: 500 });
  }
}
