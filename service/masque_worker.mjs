import { connect as openSocket } from "cloudflare:sockets";

const responseHeaders = {
  "Cache-Control": "private, no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'",
};
const ticketPattern = /^[A-Za-z0-9_-]{1,212}\.[A-Za-z0-9_-]{43}$/;
const subscriptionPath = "/subscription/";
const relayPath = "/masque-relay";

const page = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MASQUE profile</title>
<h1>MASQUE</h1>
<button id="download" type="button" disabled>Download profile</button>
<a id="open-throne" hidden>Open in Throne</a>
<button id="copy-subscription" type="button" disabled>Copy Throne subscription link</button>
<p><input id="subscription" type="url" aria-label="Throne subscription link" readonly hidden size="48"></p>
<p id="status" role="status"></p>
<script src="/download.js" defer></script>
</html>`;

const downloadScript = `
const ticket = location.hash.slice(1);
const button = document.querySelector("#download");
const openThrone = document.querySelector("#open-throne");
const copy = document.querySelector("#copy-subscription");
const subscription = document.querySelector("#subscription");
const status = document.querySelector("#status");
const persian = navigator.language.startsWith("fa");
if (persian) {
  document.documentElement.lang = "fa";
  document.documentElement.dir = "rtl";
  button.textContent = "دانلود کانفیگ";
  openThrone.textContent = "باز کردن در ترون";
  copy.textContent = "کپی لینک اشتراک ترون";
  subscription.setAttribute("aria-label", "لینک اشتراک ترون");
}
const message = (en, fa) => { status.textContent = persian ? fa : en };
const subscriptionURL = location.origin + "${subscriptionPath}" + ticket;
if (${ticketPattern}.test(ticket)) {
  button.disabled = false;
  openThrone.href = "throne://addsub/" + btoa(subscriptionURL + "#MASQUE");
  openThrone.hidden = false;
  copy.disabled = false;
} else {
  message("Open the personal link sent by your provider.", "لینک اختصاصی که به شما داده شده را باز کنید.");
}
copy.addEventListener("click", async () => {
  subscription.value = subscriptionURL;
  subscription.hidden = false;
  try {
    await navigator.clipboard.writeText(subscription.value);
    message("Link copied. Add it as a subscription in Throne.", "لینک کپی شد. آن را به‌عنوان اشتراک در ترون اضافه کنید.");
  } catch {
    subscription.focus();
    subscription.select();
    message("Copy the selected link and add it as a subscription in Throne.", "لینک انتخاب‌شده را کپی کنید و به اشتراک‌های ترون اضافه کنید.");
  }
});
button.addEventListener("click", async () => {
  button.disabled = true;
  status.textContent = "";
  try {
    const response = await fetch("/profile", {
      headers: { Authorization: "Bearer " + ticket },
      cache: "no-store",
    });
    if (!response.ok) {
      if (response.status === 404) {
        message("Profile unavailable or link expired.", "کانفیگ در دسترس نیست یا لینک منقضی شده است.");
        return;
      }
      if (response.status === 502) {
        message("The Worker could not reach the panel over HTTPS.", "ورکر نتوانست از طریق HTTPS به پنل وصل شود.");
        return;
      }
      throw new Error("Download failed");
    }
    const link = document.createElement("a");
    link.href = URL.createObjectURL(await response.blob());
    link.download = "masque.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    message("Import the JSON file into Throne.", "فایل JSON را در ترون وارد کنید.");
  } catch {
    message("Download failed. Try again later.", "دانلود انجام نشد. دوباره امتحان کنید.");
  } finally {
    button.disabled = false;
  }
});
`;

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path === relayPath) return relayMASQUE(request, env);
    if (request.method === "GET" && path === "/") {
      return new Response(page, { headers: { ...responseHeaders, "Content-Type": "text/html; charset=utf-8" } });
    }
    if (request.method === "GET" && path === "/download.js") {
      return new Response(downloadScript, { headers: { ...responseHeaders, "Content-Type": "application/javascript; charset=utf-8" } });
    }
    const subscription = path.startsWith(subscriptionPath);
    const authorization = request.headers.get("Authorization") ?? "";
    const ticket = subscription ? path.slice(subscriptionPath.length) :
      authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
    if (request.method !== "GET" || (!subscription && path !== "/profile") || !ticketPattern.test(ticket)) {
      return new Response(null, { status: 404, headers: responseHeaders });
    }
    try {
      const upstream = await fetch(env.PANEL_PROFILE, {
        headers: { Authorization: "Bearer " + ticket, "X-Masque-Worker": env.PANEL_KEY },
        redirect: "manual",
        cache: "no-store",
      });
      if (upstream.ok && upstream.headers.get("Content-Type")?.startsWith("application/json")) {
        return new Response(upstream.body, {
          headers: {
            ...responseHeaders, "Content-Type": "application/json",
            ...(subscription ? {} : { "Content-Disposition": 'attachment; filename="masque.json"' }),
          },
        });
      }
      await upstream.body?.cancel();
      return new Response(null, { status: upstream.status === 404 ? 404 : 502, headers: responseHeaders });
    } catch {
      return new Response(null, { status: 502, headers: responseHeaders });
    }
  },

  async connect(socket, env) {
    let origin;
    try {
      if (!env.MASQUE_ORIGIN) return;
      origin = openSocket(env.MASQUE_ORIGIN, { allowHalfOpen: true });
      await origin.opened;
      await Promise.all([
        socket.readable.pipeTo(origin.writable),
        origin.readable.pipeTo(socket.writable),
      ]);
    } finally {
      await Promise.allSettled([socket.close(), origin?.close()]);
    }
  },
};

function decodeBase64URL(value) {
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), char => char.charCodeAt(0));
}

async function relayMASQUE(request, env) {
  if (request.method !== "GET" || request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return new Response(null, { status: 404, headers: responseHeaders });
  }
  const authorization = request.headers.get("Authorization") ?? "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  let destination;
  try {
    if (env.MASQUE_RELAY_KEY && ticketPattern.test(token)) {
      const [payload, signature] = token.split(".");
      const key = await crypto.subtle.importKey("raw", decodeBase64URL(env.MASQUE_RELAY_KEY),
        { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
      if (await crypto.subtle.verify("HMAC", key, decodeBase64URL(signature), new TextEncoder().encode("relay:" + payload))) {
        const claims = JSON.parse(new TextDecoder().decode(decodeBase64URL(payload)));
        if (Number.isSafeInteger(claims.i) && Number.isSafeInteger(claims.c) && claims.c > 0 &&
            (claims.e === 0 || (Number.isSafeInteger(claims.e) && claims.e * 1000 > Date.now()))) {
          destination = JSON.parse(env.MASQUE_RELAY_ORIGINS)[claims.i];
        }
      }
    }
  } catch {
    // Invalid tokens do not reveal which inbounds are configured.
  }
  if (typeof destination !== "string" || !destination) {
    return new Response(null, { status: 404, headers: responseHeaders });
  }

  let origin;
  try {
    origin = openSocket(destination);
  } catch {
    return new Response(null, { status: 502, headers: responseHeaders });
  }
  const { 0: client, 1: server } = new WebSocketPair();
  server.binaryType = "arraybuffer";
  server.accept();
  const writer = origin.writable.getWriter();
  const maxPending = 4 * 1024 * 1024;
  let pending = 0;
  let closed = false;
  function close(code) {
    if (closed) return;
    closed = true;
    if (server.readyState === WebSocket.OPEN) server.close(code);
    void origin.close().catch(() => {});
  }
  server.addEventListener("message", event => {
    if (closed) return;
    const data = event.data;
    if (!(data instanceof ArrayBuffer) || !data.byteLength || pending + data.byteLength > maxPending) {
      close(1009);
      return;
    }
    pending += data.byteLength;
    void writer.write(new Uint8Array(data)).then(
      () => { pending -= data.byteLength; },
      () => close(1011),
    );
  });
  server.addEventListener("close", () => close(1000));
  server.addEventListener("error", () => close(1011));
  void origin.opened.catch(() => close(1011));
  void origin.closed.catch(() => close(1011));
  void origin.readable.pipeTo(new WritableStream({
    write(data) {
      if (!closed) server.send(data);
    },
  })).then(() => close(1000), () => close(1011));
  return new Response(null, { status: 101, webSocket: client });
}
