// The notes web client: an MCP client that runs the MCP authorization
// flow in the browser. It keeps its state in sessionStorage, so closing
// the tab forgets the token.

const CLIENT_ID = "notes-web-client";
const SCOPES = "notes:read notes:write";
const MCP = new URL("/mcp", location.origin).href;
const REDIRECT = new URL("/client", location.origin).href;
const PROTOCOL = "2025-06-18";

const $ = (id) => document.getElementById(id);
const store = {
  get(k) { try { return JSON.parse(sessionStorage.getItem(k)); } catch { return null; } },
  set(k, v) { try { sessionStorage.setItem(k, JSON.stringify(v)); } catch {} },
  del(k) { try { sessionStorage.removeItem(k); } catch {} },
};

function log(text, kind = "ok") {
  const entries = store.get("log") || [];
  entries.push({ text, kind });
  store.set("log", entries);
  draw();
}

function draw() {
  const ol = $("log");
  ol.replaceChildren(...(store.get("log") || []).map(({ text, kind }) => {
    const li = document.createElement("li");
    li.className = kind;
    li.textContent = text;
    return li;
  }));
  const token = store.get("token");
  $("connected").hidden = !token;
  $("disconnected").hidden = !!token;
  if (token) $("who").textContent = `Token for ${token.resource}, scopes: ${token.scope}`;
}

function b64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function random() {
  return b64url(crypto.getRandomValues(new Uint8Array(32)));
}

async function challenge(verifier) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return b64url(new Uint8Array(digest));
}

// discover follows the MCP authorization spec: call the server without a
// token, read resource_metadata from the 401 challenge, then read the
// Protected Resource Metadata and the authorization server metadata.
async function discover() {
  const res = await fetch(MCP, { method: "POST", headers: rpcHeaders(), body: JSON.stringify(initialize(1)) });
  const header = res.headers.get("WWW-Authenticate") || "";
  log(`POST /mcp without a token: ${res.status}. Challenge: ${header || "none"}`, res.status === 401 ? "ok" : "bad");
  const m = header.match(/resource_metadata="([^"]+)"/);
  if (!m) throw new Error("the server sent no resource_metadata");
  const prm = await (await fetch(m[1])).json();
  log(`Protected Resource Metadata: resource ${prm.resource}, authorization server ${prm.authorization_servers?.[0]}, scopes ${(prm.scopes_supported || []).join(" ")}`);
  const issuer = prm.authorization_servers[0];
  const asm = await (await fetch(new URL("/.well-known/oauth-authorization-server", issuer))).json();
  log(`Authorization server metadata: issuer ${asm.issuer}, PKCE ${(asm.code_challenge_methods_supported || []).join(" ")}, CIMD ${asm.client_id_metadata_document_supported ? "yes" : "no"}`);
  return { prm, asm };
}

async function connect() {
  try {
    store.set("log", []);
    const { prm, asm } = await discover();
    const verifier = random();
    const state = random();
    store.set("pending", { verifier, state, resource: prm.resource, issuer: asm.issuer, token_endpoint: asm.token_endpoint });
    const u = new URL(asm.authorization_endpoint);
    u.search = new URLSearchParams({
      response_type: "code", client_id: CLIENT_ID, redirect_uri: REDIRECT, scope: SCOPES,
      state, code_challenge: await challenge(verifier), code_challenge_method: "S256", resource: prm.resource,
    });
    log(`Sending you to the authorization endpoint with PKCE (S256), state, and resource=${prm.resource}`);
    location.assign(u.href);
  } catch (e) {
    log(`Connect failed: ${e.message}`, "bad");
  }
}

// finish handles the redirect back: it checks state and iss (RFC 9207),
// then exchanges the code with the PKCE verifier.
async function finish(params) {
  history.replaceState(null, "", "/client");
  const pending = store.get("pending");
  store.del("pending");
  if (!pending) return log("Returned from the authorization server, but no sign-in was pending.", "bad");
  if (params.get("error")) return log(`The authorization server answered ${params.get("error")}: ${params.get("error_description") || ""}`, "bad");
  if (params.get("state") !== pending.state) return log("The state didn't match, so the code was refused.", "bad");
  const iss = params.get("iss");
  if (iss !== pending.issuer) return log(`The iss parameter was ${iss}, not ${pending.issuer}, so the code was refused.`, "bad");
  log(`Back with a code. state matches, iss matches (${iss}).`);
  const res = await fetch(pending.token_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code", code: params.get("code"), redirect_uri: REDIRECT,
      client_id: CLIENT_ID, code_verifier: pending.verifier, resource: pending.resource,
    }),
  });
  const body = await res.json();
  if (!res.ok) return log(`Token exchange failed: ${res.status} ${body.error || ""} ${body.error_description || ""}`, "bad");
  store.set("token", { access: body.access_token, scope: body.scope || SCOPES, resource: pending.resource });
  log(`Token exchange: ${res.status}. Got a ${body.token_type} token for ${pending.resource}, expires in ${body.expires_in} s.`);
}

function rpcHeaders(token) {
  const h = { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "MCP-Protocol-Version": PROTOCOL };
  if (token) h.Authorization = `Bearer ${token}`;
  return h;
}

function initialize(id) {
  return { jsonrpc: "2.0", id, method: "initialize", params: { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: "notes-web-client", version: "1.0.0" } } };
}

// rpc sends one JSON-RPC request. The server is stateless, so each call
// stands alone. Responses come as JSON or as one server-sent event.
async function rpc(method, params) {
  const token = store.get("token");
  const res = await fetch(MCP, {
    method: "POST", headers: rpcHeaders(token?.access),
    body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method, params }),
  });
  if (res.status === 401 || res.status === 403) {
    const header = res.headers.get("WWW-Authenticate") || "";
    log(`${method}: ${res.status}. ${header}`, "bad");
    if (res.status === 401) { store.del("token"); draw(); }
    throw new Error(`${res.status}: the server refused the token`);
  }
  const text = await res.text();
  const json = (res.headers.get("Content-Type") || "").includes("text/event-stream")
    ? JSON.parse(text.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5)).join(""))
    : JSON.parse(text);
  if (json.error) throw new Error(json.error.message);
  return json.result;
}

async function call(name, args = {}) {
  const r = await rpc("tools/call", { name, arguments: args });
  const text = (r.content || []).map((c) => c.text).join("\n");
  log(`tools/call ${name}: ${r.isError ? "error" : "ok"}`, r.isError ? "bad" : "ok");
  return text;
}

async function run(fn) {
  try { $("out").textContent = await fn(); } catch (e) { $("out").textContent = e.message; }
}

$("connect").addEventListener("click", connect);
$("add").addEventListener("click", () => run(async () => {
  const text = $("text").value.trim();
  if (!text) return "Write a note first.";
  const out = await call("notes_add", { text });
  $("text").value = "";
  return out;
}));
$("text").addEventListener("keydown", (e) => { if (e.key === "Enter") $("add").click(); });
$("list").addEventListener("click", () => run(() => call("notes_list")));
$("tools").addEventListener("click", () => run(async () => {
  const r = await rpc("tools/list", {});
  log(`tools/list: ${r.tools.length} tools`);
  return r.tools.map((t) => `${t.name}: ${t.description}`).join("\n");
}));
$("forget").addEventListener("click", () => { store.del("token"); log("Forgot the token. The connection stays on the server until you revoke it."); });

const params = new URLSearchParams(location.search);
if (params.has("code") || params.has("error")) await finish(params);
draw();
