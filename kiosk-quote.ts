// Baby Central kiosk ordering backend — Supabase Edge Function (Deno/TypeScript).
// Dec 17, 2026. NOT deployed. No secrets in code: everything comes from env.
//
// One function, POST JSON {action, ...}:
//   health | create-quote | find-quote | update-quote |
//   registry-search | registry-get | staff-confirm-purchased
// GET ?action=oauth-start / oauth-callback  (Mike authorizes Lightspeed once)
//
// Flow: customer orders on kiosk -> uncompleted Sale + Quote in Lightspeed
// R-Series under the customer -> pay at counter. Registry gifts are marked
// purchased ONLY via staff-confirm-purchased (staff PIN) after payment.
// Email via Resend. Text via Mike's existing Ikeono (note on quote +
// audit flag; Ikeono texts quotes from its Lightspeed connection — verify
// automation vs one-tap send in go-live test, README step 5).
//
// Registry reality check: registries.items is JSONB; public access is via
// RPCs get_registry_by_code / find_registries / mark_item_purchased
// (baby-central-registry-site/schema.sql). This backend calls those RPCs
// with the service-role key, so the kiosk page needs no Supabase key at all.

import { createClient } from "jsr:@supabase/supabase-js@2";

const env = (k: string) => Deno.env.get(k) ?? "";
const SUPABASE_URL = env("SUPABASE_URL");
// Supabase new key system (docs: migrating-to-new-api-keys, Dec 2026):
// SUPABASE_SECRET_KEYS is a JSON object keyed by key name, e.g.
// {"default":"sb_secret_..."}. Legacy SUPABASE_SERVICE_ROLE_KEY is a plain
// JWT string and may be empty/deactivated on new-key projects — that was
// the Dec 17 2026 OAuth failure: DB writes silently failed, state row
// never persisted, callback state check always failed. Prefer the new
// secret key, fall back to legacy. Never log key values, only the source.
function resolveServiceKey(): { key: string; source: string } {
  const raw = env("SUPABASE_SECRET_KEYS");
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      const named = parsed?.default ?? Object.values(parsed ?? {})[0];
      if (typeof named === "string" && named) return { key: named, source: "SUPABASE_SECRET_KEYS" };
    } catch { console.error("kiosk-quote env SUPABASE_SECRET_KEYS is not valid JSON"); }
  }
  const legacy = env("SUPABASE_SERVICE_ROLE_KEY");
  if (legacy) return { key: legacy, source: "SUPABASE_SERVICE_ROLE_KEY" };
  return { key: "", source: "none" };
}
const { key: SERVICE_KEY, source: SERVICE_KEY_SOURCE } = resolveServiceKey();
const LS_CLIENT_ID = env("LIGHTSPEED_CLIENT_ID");
const LS_CLIENT_SECRET = env("LIGHTSPEED_CLIENT_SECRET");
const LS_ACCOUNT_ID = env("LIGHTSPEED_ACCOUNT_ID");
const LS_SHOP_ID = env("LIGHTSPEED_SHOP_ID");
const LS_EMPLOYEE_ID = env("LIGHTSPEED_EMPLOYEE_ID");
// Safe defaults (Dec 17, 2026): redirect URI is this function's known URL;
// allowed origins are the planned kiosk hosting. Env secrets still override.
const LS_REDIRECT_URI = env("LIGHTSPEED_REDIRECT_URI") ||
  "https://sywoefzcfpeazlfdgltk.supabase.co/functions/v1/kiosk-quote?action=oauth-callback";
const RESEND_API_KEY = env("RESEND_API_KEY");
const QUOTE_FROM = env("QUOTE_EMAIL_FROM") || "Baby Central <quotes@mystrollers.com>";
const STAFF_PIN_SHA256 = env("STAFF_PIN_SHA256"); // hex sha256 of staff PIN, never the PIN itself
const ALLOWED_ORIGINS = (env("ALLOWED_ORIGINS") ||
  "https://mystrollers.github.io,https://app.mystrollers.com").split(",").map((s) => s.trim());
const LS_API = "https://api.lightspeedapp.com/API/V3";
const LS_AUTH = "https://cloud.lightspeedapp.com/auth/oauth";

// sb_secret_ keys are not JWTs: send on apikey header only. If the client
// also sends Authorization: Bearer sb_secret_..., the platform rejects it
// as Invalid JWT (Supabase docs). Strip that header for new-format keys.
const dbFetch = (input: any, init: any = {}) => {
  const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined));
  const auth = headers.get("authorization") ?? "";
  if (SERVICE_KEY.startsWith("sb_") && auth.includes(SERVICE_KEY)) headers.delete("authorization");
  if (SERVICE_KEY && !headers.get("apikey")) headers.set("apikey", SERVICE_KEY);
  return fetch(input, { ...init, headers });
};
const db = createClient(SUPABASE_URL, SERVICE_KEY, {
  auth: { persistSession: false },
  global: { fetch: dbFetch },
});
// Log DB failures with stage + error code/message only — never row values,
// tokens, codes, or secrets. Silent DB errors hid the Dec 17 OAuth failure.
function logDbError(stage: string, error: any) {
  if (error) console.error("kiosk-quote db", stage, error.code ?? "", String(error.message ?? error).slice(0, 300));
}

function cors(req: Request) {
  const origin = req.headers.get("origin") ?? "";
  const allow = ALLOWED_ORIGINS.includes("*") || ALLOWED_ORIGINS.includes(origin) ? origin || "*" : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Headers": "content-type, authorization",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  };
}
const json = (req: Request, body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...cors(req) } });
const fail = (req: Request, msg: string, status = 400) => json(req, { error: msg }, status);
const GENERIC = "Something went wrong. Please ask us at the counter.";
const NO_QUOTE = "No quote found. Check the phone or quote number, or ask us at the counter.";

const digits = (s: unknown) => String(s ?? "").replace(/\D/g, "").replace(/^1(?=\d{10}$)/, "");
const clean = (s: unknown, max = 200) => String(s ?? "").trim().slice(0, max);
const isEmail = (s: string) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s);
async function sha256(s: string) {
  const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------- rate limit + audit (kiosk_audit table, see sql/schema.sql) ----------
async function rateLimited(key: string, maxPerHour: number): Promise<boolean> {
  const since = new Date(Date.now() - 3600_000).toISOString();
  const { count, error } = await db.from("kiosk_audit").select("id", { count: "exact", head: true })
    .eq("rate_key", key).gte("created_at", since);
  logDbError("rate-limit", error);
  return (count ?? 0) >= maxPerHour;
}
async function audit(event: string, rateKey: string, detail: Record<string, unknown> = {}) {
  const { error } = await db.from("kiosk_audit").insert({ event, rate_key: rateKey, detail });
  logDbError("audit", error);
}

// ---------- Lightspeed OAuth (tokens server-side only) ----------
async function lsToken(): Promise<string> {
  const { data, error } = await db.from("kiosk_oauth_tokens").select("*").eq("provider", "lightspeed").maybeSingle();
  logDbError("token-lookup", error);
  if (!data) throw new Error("Lightspeed is not connected yet.");
  if (new Date(data.expires_at).getTime() > Date.now() + 60_000) return data.access_token;
  const r = await fetch(`${LS_AUTH}/token`, {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "refresh_token", client_id: LS_CLIENT_ID,
      client_secret: LS_CLIENT_SECRET, refresh_token: data.refresh_token,
    }),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    console.error("kiosk-quote lightspeed refresh failed", r.status, String(e.error ?? "").slice(0, 120));
    throw new Error("Lightspeed connection expired. Please ask us at the counter.");
  }
  const t = await r.json();
  const { error: saveErr } = await db.from("kiosk_oauth_tokens").update({
    access_token: t.access_token,
    refresh_token: t.refresh_token ?? data.refresh_token,
    expires_at: new Date(Date.now() + (t.expires_in ?? 3600) * 1000).toISOString(),
    updated_at: new Date().toISOString(),
  }).eq("provider", "lightspeed");
  logDbError("token-refresh-save", saveErr);
  return t.access_token;
}
const asArray = (v: any) => (Array.isArray(v) ? v : v ? [v] : []);

// Account/shop/employee IDs: env secrets win; otherwise auto-discover from
// the connected Lightspeed account after OAuth (nobody guesses these numbers).
// Names/IDs found are shown on the OAuth success page for Mike to confirm,
// and the one-small-quote test verifies them at the register.
let cachedAccountId = LS_ACCOUNT_ID, cachedShopId = LS_SHOP_ID, cachedEmployeeId = LS_EMPLOYEE_ID;
async function accountId(): Promise<string> {
  if (cachedAccountId) return cachedAccountId;
  const token = await lsToken();
  const r = await fetch(`${LS_API}/Account.json`, {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
  });
  const body = await r.json().catch(() => ({}));
  const acct = asArray(body.Account)[0];
  if (!r.ok || !acct?.accountID) throw new Error(GENERIC);
  cachedAccountId = String(acct.accountID);
  return cachedAccountId;
}
async function ls(path: string, init: RequestInit = {}): Promise<any> {
  const token = await lsToken();
  const acct = await accountId();
  const r = await fetch(`${LS_API}/Account/${acct}/${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json" },
  });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) { console.error("Lightspeed", path, r.status, JSON.stringify(body).slice(0, 500)); throw new Error(GENERIC); }
  return body;
}
const notArchived = (x: any) => x && x.archived !== true && x.archived !== "true";
async function shopId(): Promise<string> {
  if (cachedShopId) return cachedShopId;
  const d = await ls("Shop.json?limit=10");
  const shop = asArray(d.Shop).find(notArchived) ?? asArray(d.Shop)[0];
  if (!shop?.shopID) throw new Error(GENERIC);
  cachedShopId = String(shop.shopID);
  return cachedShopId;
}
async function employeeId(): Promise<string> {
  if (cachedEmployeeId) return cachedEmployeeId;
  const d = await ls("Employee.json?limit=10");
  const emp = asArray(d.Employee).find(notArchived) ?? asArray(d.Employee)[0];
  if (!emp?.employeeID) throw new Error(GENERIC);
  cachedEmployeeId = String(emp.employeeID);
  return cachedEmployeeId;
}

// ---------- customer find/create by phone ----------
async function findCustomerByPhone(phone: string): Promise<any | null> {
  // R-Series: phones live on Contact. Page through customers with Contact
  // relation and match normalized digits. Verify search params in test;
  // swap for a server-side filter if the account supports it.
  let url = `Customer.json?load_relations=["Contact"]&limit=100`;
  for (let page = 0; page < 20 && url; page++) {
    const d = await ls(url);
    for (const c of asArray(d.Customer)) {
      const phones = asArray(c.Contact?.Phones?.ContactPhone).map((p: any) => digits(p.number));
      if (phones.includes(phone)) return c;
    }
    url = d["@attributes"]?.next ? d["@attributes"].next.replace(/^.*\/Account\/[^/]+\//, "") : "";
  }
  return null;
}
async function findOrCreateCustomer(name: string, phone: string, email: string): Promise<string> {
  const existing = await findCustomerByPhone(phone);
  if (existing) return String(existing.customerID);
  const [first, ...rest] = name.split(/\s+/);
  const created = await ls("Customer.json", {
    method: "POST",
    body: JSON.stringify({
      firstName: first || name, lastName: rest.join(" "),
      Contact: {
        ...(email ? { Emails: { ContactEmail: [{ address: email, useType: "Primary" }] } } : {}),
        Phones: { ContactPhone: [{ number: phone, useType: "Mobile" }] },
      },
    }),
  });
  return String(created.Customer.customerID);
}

// ---------- item mapping: variant sku/ean -> Retail itemID ----------
// Variation chosen on kiosk carries its own sku/ean. NEVER map by bare
// product URL when a variation was chosen: every color shares that URL.
async function resolveItemID(item: any): Promise<string | null> {
  if (item.itemID) return String(item.itemID);
  const url = clean(item.url, 500);
  const variantId = clean(item.variantId, 40);
  const cacheKey = url ? (variantId ? `${url}#variant=${variantId}` : url) : "";
  const codes = [item.ean, item.upc, item.sku].map((c) => clean(c, 80)).filter(Boolean);
  if (cacheKey) {
    const { data } = await db.from("kiosk_item_map").select("item_id").eq("product_url", cacheKey).maybeSingle();
    if (data?.item_id) return String(data.item_id);
  }
  // Live lookup: itemCode matches UPC/EAN in R-Series; customSku matches SKU.
  const queries: string[] = [];
  for (const code of codes) {
    queries.push(`Item.json?itemCode=${encodeURIComponent(code)}&limit=5`);
    queries.push(`Item.json?customSku=${encodeURIComponent(code)}&limit=5`);
  }
  for (const q of queries) {
    const d = await ls(q).catch(() => null);
    const hit = asArray(d?.Item).find((x: any) =>
      codes.includes(clean(x.upc, 80)) || codes.includes(clean(x.ean, 80)) ||
      codes.includes(clean(x.customSku, 80)) || codes.includes(clean(x.manufacturerSku, 80))) ?? asArray(d?.Item)[0];
    if (hit) {
      if (cacheKey) await db.from("kiosk_item_map").upsert(
        { product_url: cacheKey, item_id: hit.itemID, sku: clean(item.sku, 100),
          upc: clean(item.ean || item.upc, 40), name: clean(item.name, 200),
          updated_at: new Date().toISOString() },
        { onConflict: "product_url" });
      return String(hit.itemID);
    }
  }
  return null;
}

// ---------- product variations (on demand, cached) ----------
// mystrollers.com sends no CORS header, so the kiosk page cannot fetch
// variations itself. Backend fetches the Lightspeed eCom product JSON
// (?format=json) for the ONE product tapped — no 2,164-page scrape.
// product.variants[] each carry title ("Color : ..."/"Size : ..."),
// sku, ean, price, image id, stock. Cached in memory 6 hours.
const variantCache = new Map<string, { at: number; data: any }>();
async function productVariants(req: Request, b: any, ip: string) {
  let u: URL;
  try { u = new URL(clean(b.url, 500)); } catch { return fail(req, GENERIC, 400); }
  if (!/(^|\.)mystrollers\.com$/.test(u.hostname) || !u.pathname.endsWith(".html"))
    return fail(req, GENERIC, 400);
  const key = u.origin + u.pathname;
  const hit = variantCache.get(key);
  if (hit && Date.now() - hit.at < 6 * 3600_000) return json(req, hit.data);
  if (await rateLimited(`variants:${ip}`, 120))
    return fail(req, "Too many tries. Please ask us at the counter.", 429);
  await audit("product-variants", `variants:${ip}`, { url: key });
  const r = await fetch(key + "?format=json", { headers: { Accept: "application/json" } }).catch(() => null);
  if (!r?.ok) return fail(req, "Could not load choices for this item. Please ask us at the counter.", 502);
  const prod = (await r.json().catch(() => ({})))?.product;
  if (!prod) return fail(req, "Could not load choices for this item. Please ask us at the counter.", 502);
  const variants = Object.values(prod.variants ?? {}).map((v: any) => ({
    variantId: String(v.id),
    label: clean(v.title, 160).replace(/\u200b/g, "").trim(),
    sku: clean(v.sku, 80), ean: clean(v.ean, 40),
    priceNum: Number(v.price?.price ?? prod.price?.price ?? 0) || 0,
    image_url: v.image ? `https://cdn.shoplightspeed.com/shops/608968/files/${v.image}/650x650x2/image.jpg` : "",
    inStock: !!v.stock?.on_stock,
    stockNote: clean(v.stock?.delivery?.title, 80),
  })).filter((v: any) => v.label && v.label.toLowerCase() !== "default");
  const data = { variants };
  variantCache.set(key, { at: Date.now(), data });
  return json(req, data);
}
async function buildSaleLines(items: any[]): Promise<{ lines: any[]; unmapped: string[] }> {
  const lines: any[] = [], unmapped: string[] = [];
  for (const it of items.slice(0, 50)) {
    const qty = Math.min(99, Math.max(1, parseInt(it.qty) || 1));
    const itemID = await resolveItemID(it);
    if (!itemID) { unmapped.push(clean(it.name, 120) || "An item"); continue; }
    lines.push({ itemID, unitQuantity: qty });
  }
  return { lines, unmapped };
}
async function createUncompletedSale(customerID: string, lines: any[]): Promise<string> {
  const d = await ls("Sale.json", {
    method: "POST",
    body: JSON.stringify({
      customerID, shopID: await shopId(), employeeID: await employeeId(), completed: false,
      SaleLines: { SaleLine: lines },
    }),
  });
  return String(d.Sale.saleID);
}

// ---------- email via Resend ----------
async function emailQuote(to: string, name: string, quoteNumber: string, items: any[], totalNote: string) {
  if (!RESEND_API_KEY || !isEmail(to)) return false;
  const rows = items.map((i) => `<tr><td>${clean(i.name, 140)}</td><td>× ${i.qty}</td></tr>`).join("");
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: QUOTE_FROM, to: [to],
      subject: `Your Baby Central quote #${quoteNumber}`,
      html: `<p>Hi ${clean(name, 80)},</p><p>Here is your Baby Central quote <b>#${quoteNumber}</b>:</p>
        <table>${rows}</table><p>${totalNote}</p>
        <p>Pay at the counter — give your name or quote number.<br>
        Baby Central, 2436 McDonald Ave, Brooklyn, NY 11223 · 718-372-2229</p>`,
    }),
  });
  return r.ok;
}

// ---------- registry helpers (existing RPCs) ----------
async function registryByCode(code: string) {
  const { data, error } = await db.rpc("get_registry_by_code", { p_code: code });
  if (error || !data) return null;
  return data;
}

// ---------- actions ----------
async function createQuote(req: Request, b: any, ip: string) {
  const name = clean(b.name, 120), phone = digits(b.phone), email = clean(b.email, 200);
  const items = Array.isArray(b.items) ? b.items : [];
  if (!name || phone.length !== 10 || !items.length) return fail(req, "Please enter your name, cell phone, and at least one item.");
  if (b.wantEmail && !isEmail(email)) return fail(req, "Please enter your email, or uncheck Email me my quote.");
  if (await rateLimited(`create:${ip}`, 30) || await rateLimited(`create:${phone}`, 10))
    return fail(req, "Too many orders from this kiosk. Please ask us at the counter.", 429);

  let notes = "Kiosk order";
  if (b.mode === "registry") {
    const reg = await registryByCode(clean(b.registryCode, 20));
    if (!reg) return fail(req, "Registry not found. Please ask us at the counter.");
    // Double-buy re-check at submit.
    const bought = new Set((reg.items ?? []).filter((i: any) => i.purchased).map((i: any) => String(i.id)));
    const clash = items.filter((i: any) => i.registryItemId && bought.has(String(i.registryItemId)));
    if (clash.length) return fail(req, "Sorry — one of these gifts was just purchased. Please remove it and try again.", 409);
    notes = `Registry gift for ${reg.parents} (code ${reg.short_code})`;
    // Record pending registry purchase for staff-confirm step.
    b._registry = reg;
  }
  if (b.wantText) notes += " · Text quote via Ikeono";
  if (b.note) notes += ` · ${clean(b.note, 200)}`;

  const { lines, unmapped } = await buildSaleLines(items);
  if (!lines.length) return fail(req, "These items need help at the counter. Please ask us and we will add them for you.");
  const customerID = await findOrCreateCustomer(name, phone, email);
  const saleID = await createUncompletedSale(customerID, lines);
  const q = await ls("Quote.json", {
    method: "POST",
    body: JSON.stringify({ saleID, employeeID: await employeeId(), notes, issueDate: new Date().toISOString() }),
  });
  const quoteNumber = String(q.Quote.quoteID);

  await db.from("kiosk_quotes").insert({
    quote_id: quoteNumber, sale_id: saleID, customer_id: customerID,
    customer_name: name, phone, email: email || null, mode: b.mode || "shop",
    registry_code: b._registry?.short_code ?? null,
    registry_item_ids: b.mode === "registry" ? items.map((i: any) => i.registryItemId).filter(Boolean) : [],
    want_text: !!b.wantText, want_email: !!b.wantEmail, notes,
  }).then(() => {}, (e) => console.error("kiosk_quotes insert", e));
  await audit("create-quote", `create:${ip}`, { quoteNumber, mode: b.mode });
  await audit("create-quote", `create:${phone}`, { quoteNumber });

  let emailed = false;
  if (b.wantEmail) emailed = await emailQuote(email, name, quoteNumber, items,
    "Tax is calculated at the counter. Baby gear delivered & assembled FREE; furniture delivery & assembly $149.");
  return json(req, { quoteNumber, emailed, unmapped,
    warning: unmapped.length ? `Please ask at the counter about: ${unmapped.join(", ")}` : undefined });
}

async function loadQuoteSale(quote: any) {
  const d = await ls(`Sale/${quote.saleID}.json?load_relations=["SaleLines","Customer"]`);
  const sale = d.Sale;
  const items = [];
  for (const l of asArray(sale.SaleLines?.SaleLine)) {
    let name = l.Item?.description ?? "", priceNum = parseFloat(l.unitPrice ?? "0") || 0;
    if (!name && l.itemID) {
      const it = await ls(`Item/${l.itemID}.json`).catch(() => null);
      name = it?.Item?.description ?? `Item ${l.itemID}`;
      if (!priceNum) priceNum = parseFloat(it?.Item?.Prices?.ItemPrice?.[0]?.amount ?? "0") || 0;
    }
    items.push({ itemID: String(l.itemID), name, qty: parseInt(l.unitQuantity) || 1, priceNum });
  }
  const cust = sale.Customer ?? {};
  return { sale, items, customerID: String(sale.customerID ?? ""),
    customerName: [cust.firstName, cust.lastName].filter(Boolean).join(" ") };
}

async function findQuote(req: Request, b: any, ip: string) {
  const phone = digits(b.phone), qnum = clean(b.quoteNumber, 20).replace(/\D/g, "");
  if (phone.length !== 10) return fail(req, NO_QUOTE, 404);
  if (await rateLimited(`find:${ip}`, 30) || await rateLimited(`find:${phone}`, 15))
    return fail(req, "Too many tries. Please ask us at the counter.", 429);
  await audit("find-quote", `find:${ip}`, {}); await audit("find-quote", `find:${phone}`, {});

  const customer = await findCustomerByPhone(phone);
  if (!customer) return fail(req, NO_QUOTE, 404);
  let quotes: any[] = [];
  if (qnum) {
    const d = await ls(`Quote/${qnum}.json`).catch(() => null);
    if (d?.Quote && !d.Quote.archived) quotes = [d.Quote];
  } else {
    const d = await ls("Quote.json?limit=100&sort=-quoteID");
    quotes = asArray(d.Quote).filter((q: any) => !q.archived);
  }
  // Verify the quote belongs to this phone's customer before showing it.
  for (const q of quotes.slice(0, 30)) {
    const { items, customerID, customerName } = await loadQuoteSale(q);
    if (customerID === String(customer.customerID)) {
      return json(req, { quote: { quoteNumber: String(q.quoteID), customerName, items } });
    }
    if (qnum) break;
  }
  return fail(req, NO_QUOTE, 404);
}

async function updateQuote(req: Request, b: any, ip: string) {
  const phone = digits(b.phone), qnum = clean(b.quoteNumber, 20).replace(/\D/g, "");
  const items = Array.isArray(b.items) ? b.items : [];
  if (phone.length !== 10 || !qnum || !items.length) return fail(req, NO_QUOTE, 404);
  if (await rateLimited(`update:${ip}`, 30)) return fail(req, "Too many tries. Please ask us at the counter.", 429);
  const customer = await findCustomerByPhone(phone);
  const d = await ls(`Quote/${qnum}.json`).catch(() => null);
  if (!customer || !d?.Quote || d.Quote.archived) return fail(req, NO_QUOTE, 404);
  const { customerID } = await loadQuoteSale(d.Quote);
  if (customerID !== String(customer.customerID)) return fail(req, NO_QUOTE, 404);

  const { lines, unmapped } = await buildSaleLines(items);
  if (!lines.length) return fail(req, "These items need help at the counter. Please ask us.");
  // Lightspeed: every quote modification gets a NEW saleID.
  const saleID = await createUncompletedSale(customerID, lines);
  let notes = d.Quote.notes || "Kiosk order";
  if (b.wantText && !notes.includes("Ikeono")) notes += " · Text quote via Ikeono";
  if (b.note) notes += ` · ${clean(b.note, 200)}`;
  await ls(`Quote/${qnum}.json`, {
    method: "PUT",
    body: JSON.stringify({ saleID, employeeID: await employeeId(), notes }),
  });
  await db.from("kiosk_quotes").update({ sale_id: saleID, want_text: !!b.wantText, notes })
    .eq("quote_id", qnum).then(() => {}, () => {});
  await audit("update-quote", `update:${ip}`, { quoteNumber: qnum });
  let emailed = false;
  if (b.wantEmail && isEmail(clean(b.email, 200)))
    emailed = await emailQuote(clean(b.email, 200), clean(b.name, 120), qnum, items, "Updated quote. Tax is calculated at the counter.");
  return json(req, { quoteNumber: qnum, emailed, unmapped });
}

async function staffConfirm(req: Request, b: any, ip: string) {
  // Staff only: PIN checked against stored SHA-256. Marks registry gifts
  // purchased AFTER payment at the register.
  if (!STAFF_PIN_SHA256 || (await sha256(clean(b.pin, 20))) !== STAFF_PIN_SHA256)
    return fail(req, "Wrong PIN.", 403);
  const qnum = clean(b.quoteNumber, 20).replace(/\D/g, "");
  const { data: row } = await db.from("kiosk_quotes").select("*").eq("quote_id", qnum).maybeSingle();
  if (!row?.registry_code) return fail(req, "No registry gifts on that quote.", 404);
  if (row.purchased_marked_at) return json(req, { ok: true, already: true });
  for (const itemId of row.registry_item_ids ?? []) {
    const { error } = await db.rpc("mark_item_purchased", {
      p_code: row.registry_code, p_item_id: String(itemId),
      p_by: row.customer_name, p_purchased: true,
    });
    if (error) { console.error("mark_item_purchased", error); return fail(req, GENERIC, 500); }
  }
  await db.from("kiosk_quotes").update({ purchased_marked_at: new Date().toISOString() }).eq("quote_id", qnum);
  await audit("staff-confirm", `staff:${ip}`, { quoteNumber: qnum });
  return json(req, { ok: true });
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors(req) });
  const url = new URL(req.url);
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
  try {
    if (req.method === "GET") {
      const action = url.searchParams.get("action");
      if (action === "oauth-start") {
        if (!LS_CLIENT_ID || !LS_CLIENT_SECRET)
          return new Response("Connection failed at stage: lightspeed-keys-missing. Please tell Muse.", { status: 500 });
        const state = crypto.randomUUID();
        const { error: stateErr } = await db.from("kiosk_oauth_tokens").upsert({ provider: "lightspeed-state", access_token: state, expires_at: new Date(Date.now() + 600_000).toISOString() });
        if (stateErr) {
          logDbError("oauth-state-save", stateErr);
          return new Response(`Connection failed at stage: state-save (db ${stateErr.code ?? "error"}, key source ${SERVICE_KEY_SOURCE}). Please tell Muse.`, { status: 500 });
        }
        const auth = `${LS_AUTH}/authorize?response_type=code&client_id=${LS_CLIENT_ID}` +
          `&scope=employee:register employee:customers employee:inventory` +
          `&redirect_uri=${encodeURIComponent(LS_REDIRECT_URI)}&state=${state}`;
        return Response.redirect(auth, 302);
      }
      if (action === "oauth-callback") {
        const code = url.searchParams.get("code") ?? "", state = url.searchParams.get("state") ?? "";
        const lsError = clean(url.searchParams.get("error"), 80);
        if (lsError) {
          console.error("kiosk-quote oauth callback lightspeed error", lsError);
          return new Response(`Connection failed at stage: lightspeed-authorize (${lsError}). Please try again.`, { status: 400 });
        }
        if (!code) return new Response("Connection failed at stage: missing-code. Please try again.", { status: 400 });
        const { data, error: stateErr } = await db.from("kiosk_oauth_tokens").select("*").eq("provider", "lightspeed-state").maybeSingle();
        if (stateErr) {
          logDbError("oauth-state-lookup", stateErr);
          return new Response(`Connection failed at stage: state-lookup (db ${stateErr.code ?? "error"}, key source ${SERVICE_KEY_SOURCE}). Please tell Muse.`, { status: 500 });
        }
        if (!data || data.access_token !== state)
          return new Response("Connection failed at stage: state-mismatch. Please open the connect link again and approve once.", { status: 400 });
        const r = await fetch(`${LS_AUTH}/token`, {
          method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ grant_type: "authorization_code", client_id: LS_CLIENT_ID,
            client_secret: LS_CLIENT_SECRET, code, redirect_uri: LS_REDIRECT_URI }),
        });
        if (!r.ok) {
          const e = await r.json().catch(() => ({}));
          const errName = clean(e.error, 80);
          console.error("kiosk-quote lightspeed token exchange failed", r.status, errName);
          return new Response(`Connection failed at stage: token-exchange (Lightspeed ${r.status}${errName ? " " + errName : ""}). Please tell Muse.`, { status: 400 });
        }
        const t = await r.json();
        const { error: saveErr } = await db.from("kiosk_oauth_tokens").upsert({
          provider: "lightspeed", access_token: t.access_token, refresh_token: t.refresh_token,
          expires_at: new Date(Date.now() + (t.expires_in ?? 3600) * 1000).toISOString(),
          updated_at: new Date().toISOString(),
        });
        if (saveErr) {
          logDbError("oauth-token-save", saveErr);
          return new Response(`Connection failed at stage: token-save (db ${saveErr.code ?? "error"}, key source ${SERVICE_KEY_SOURCE}). Please tell Muse.`, { status: 500 });
        }
        // Show what was found so Mike can confirm it is the right store.
        let found = "";
        try {
          const acct = await accountId();
          const shops = asArray((await ls("Shop.json?limit=10")).Shop);
          const emps = asArray((await ls("Employee.json?limit=10")).Employee);
          const shop = shops.find(notArchived) ?? shops[0];
          const emp = emps.find(notArchived) ?? emps[0];
          if (shop?.shopID) cachedShopId = cachedShopId || String(shop.shopID);
          if (emp?.employeeID) cachedEmployeeId = cachedEmployeeId || String(emp.employeeID);
          found = `\nAccount ID: ${acct}` +
            `\nShop: ${shop?.name ?? "?"} (ID ${shop?.shopID ?? "?"})` +
            `\nEmployee used for quotes: ${[emp?.firstName, emp?.lastName].filter(Boolean).join(" ") || "?"} (ID ${emp?.employeeID ?? "?"})` +
            `\nPlease screenshot this page for Muse to confirm.`;
        } catch { found = "\nConnected, but shop/employee lookup needs checking in the test quote."; }
        return new Response("Lightspeed is connected. You can close this page." + found,
          { headers: { "Content-Type": "text/plain" } });
      }
      return json(req, { ok: true, service: "kiosk-quote" });
    }
    const b = await req.json().catch(() => ({}));
    switch (b.action) {
      case "health": return json(req, { ok: true, lightspeedConfigured: !!(LS_CLIENT_ID && LS_CLIENT_SECRET),
        dbKeySource: SERVICE_KEY_SOURCE, dbConfigured: !!(SUPABASE_URL && SERVICE_KEY) });
      case "registry-search": {
        const code = clean(b.code, 20);
        if (code) {
          const reg = await registryByCode(code);
          return json(req, { registries: reg ? [{ short_code: reg.short_code, parents: reg.parents, due_date: reg.due_date,
            needed_qty: (reg.items ?? []).filter((i: any) => !i.purchased).length }] : [] });
        }
        const { data, error } = await db.rpc("find_registries",
          { p_first: clean(b.first, 60), p_last: clean(b.last, 60), p_due: null });
        if (error) return fail(req, GENERIC, 500);
        return json(req, { registries: data ?? [] });
      }
      case "registry-get": {
        const reg = await registryByCode(clean(b.code, 20));
        if (!reg) return fail(req, "Registry not found. Please ask us at the counter.", 404);
        return json(req, { registry: reg });
      }
      case "product-variants": return await productVariants(req, b, ip);
      case "create-quote": return await createQuote(req, b, ip);
      case "find-quote": return await findQuote(req, b, ip);
      case "update-quote": return await updateQuote(req, b, ip);
      case "staff-confirm-purchased": return await staffConfirm(req, b, ip);
      default: return fail(req, GENERIC, 400);
    }
  } catch (e) {
    console.error(e);
    return fail(req, e instanceof Error && e.message.includes("not connected") ? e.message : GENERIC, 500);
  }
});
