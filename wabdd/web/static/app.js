// wabdd web UI. Plain JavaScript, no build step, no outside requests.
// The page is re-rendered from `S` (the state) after every change; focus and caret are kept.
"use strict";

const STEP_NAMES = ["Sign in", "Choose", "Download", "Decrypt", "Done"];
const PARTS = [
  ["chats", "Chats and settings", "always included", true],
  ["photos", "Photos", "WhatsApp Images"],
  ["videos", "Videos", "WhatsApp Video"],
  ["voice", "Voice notes", ""],
  ["docs", "Documents", "PDFs, Office files…"],
  ["audio", "Audio", "music and audio files"],
  ["stickers", "GIFs and stickers", ""],
  ["other", "Other files", "always included", true],
];
const KEY_HELP_URL = "https://faq.whatsapp.com/1238612267150214";

const S = {
  booted: false,
  server: {},
  step: 0,
  shownStep: null,
  busy: "",             // what we're waiting for: "signin", "resume", "start"…
  error: null,           // {text} shown on the current screen
  signin: { email: "", token: "", remember: true, note: null },
  email: null,
  backups: [],
  picked: {},
  mode: "both",
  skip: {},
  keys: {},
  showKey: {},
  dest: "",
  plan: null,
  planBusy: false,
  planError: null,
  resumeDismissed: false,
  resumeAfterSignin: false,
  job: null,
  verify: null,
  awake: true,
  notify: true,
  signOut: "idle",
  quit: "idle",
};

// -- helpers ----------------------------------------------------------------------------------

const $ = (sel) => document.querySelector(sel);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const num = (n) => (n == null ? "–" : Number(n).toLocaleString());
function bytes(n) {
  if (n == null) return "–";
  if (n >= 1e9) return (n / 1e9).toFixed(1) + " GB";
  if (n >= 1e6) return Math.round(n / 1e6) + " MB";
  if (n >= 1e3) return Math.round(n / 1e3) + " KB";
  return n + " B";
}
function date(iso) {
  try { return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }); }
  catch (e) { return iso; }
}
function eta(s) {
  if (s == null) return "–";
  if (s < 60) return "under a minute";
  if (s < 3600) return "about " + Math.round(s / 60) + " min";
  return "about " + Math.floor(s / 3600) + " h " + Math.round((s % 3600) / 60) + " min";
}
const plural = (n, one, many) => num(n) + " " + (n === 1 ? one : many || one + "s");
const icon = {
  check: '<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12l5 5L20 7"/></svg>',
  down: '<svg aria-hidden="true" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#0F766E" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="M7 10l5 5 5-5"/><path d="M5 21h14"/></svg>',
  lock: '<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#0F766E" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
};

async function api(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Wabdd": "1" },
    body: JSON.stringify(body || {}),
    credentials: "same-origin",
  });
  let data = {};
  try { data = await res.json(); } catch (e) { /* empty */ }
  if (!res.ok) {
    const err = new Error(data.error || "Something went wrong (HTTP " + res.status + ")");
    err.code = data.code;
    err.status = res.status;
    throw err;
  }
  return data;
}

function cleanToken(v) {
  v = (v || "").trim().replace(/^["']|["']$/g, "").trim();
  if (v.startsWith("oauth_token=")) v = v.slice("oauth_token=".length);
  return v.split(";")[0].trim();
}
const keyClean = (t) => (t || "").replace(/\s/g, "");
const keyFormatOk = (t) => /^[0-9a-fA-F]{64}$/.test(keyClean(t));

// -- derived state --------------------------------------------------------------------------

const jobRunning = () => S.job && S.job.kind === "transfer" && S.job.state === "running";
const needsKey = (b) => S.mode === "both" && (b.encryption === "e2e-key" || b.encryption === "e2e");
const usable = (b) => !(b.encryption === "e2e-password" && S.mode === "both");
const selected = () => S.backups.filter((b) => S.picked[b.id] && usable(b));
const planFor = (b) => (S.plan && S.plan.backups ? S.plan.backups[b.id] : null);

function totals() {
  let need = 0, present = 0, hidden = [];
  const parts = {};
  for (const [c] of PARTS) parts[c] = 0;
  for (const b of selected()) {
    const p = planFor(b);
    if (!p) continue;
    if (p.names_hidden) hidden.push(b.phone_number);
    for (const [c] of PARTS) {
      const size = (p.categories[c] || {}).bytes || 0;
      parts[c] += size;
      if (!S.skip[c]) need += size;
    }
    present += p.present_bytes || 0;
  }
  return { parts, need, present, toFetch: Math.max(0, need - present), hidden };
}

function keyState(b) {
  const text = S.keys[b.id] || "";
  const clean = keyClean(text);
  const p = planFor(b);
  if (!clean) return { cls: "", text: "0 of 64 characters. Spaces are ignored.", ok: false };
  if (/[^0-9a-fA-F]/.test(clean)) return { cls: "bad", text: "✗ Only 0–9 and a–f are allowed.", ok: false };
  if (clean.length !== 64) return { cls: "", text: clean.length + " of 64 characters.", ok: false };
  if (p && p.key_status === "wrong") return { cls: "bad", text: "✗ This key doesn’t open this backup’s files. Check it’s the key for " + b.phone_number + ".", ok: false };
  if (p && p.key_status === "ok") return { cls: "ok", text: "✓ Key checked: it opens this backup’s files.", ok: true };
  return { cls: "ok", text: "✓ 64 of 64 characters.", ok: true };
}

// -- rendering ------------------------------------------------------------------------------

function render() {
  const app = $("#app");
  const active = document.activeElement;
  const keep = active && active.id ? { id: active.id, start: active.selectionStart, end: active.selectionEnd }
    : active && active.tagName === "H1" ? { heading: true } : null;
  const stepChanged = S.shownStep !== null && S.shownStep !== S.step;
  S.shownStep = S.step;
  updateTitle();

  app.innerHTML = S.quit === "done" ? viewQuit() : !S.booted ? '<p class="booting">Loading…</p>' : viewPage();

  for (const el of app.querySelectorAll("[data-pct]")) el.style.width = Math.max(0, Math.min(100, +el.dataset.pct)) + "%";
  if (stepChanged) {
    const h = app.querySelector("main h1");
    if (h) h.focus();
  } else if (keep && keep.heading) {
    const h = app.querySelector("main h1");
    if (h) h.focus();
  } else if (keep) {
    const el = document.getElementById(keep.id);
    if (el) {
      el.focus();
      try { if (keep.start != null) el.setSelectionRange(keep.start, keep.end); } catch (e) { /* not a text field */ }
    }
  }
  updateTitle();
}

function viewPage() {
  return `
<header class="topbar"><div class="wrap">
  <div class="brand">${icon.down}<div><div class="brand-name">Backup Downloader</div><div class="tiny">wabdd · runs only on this computer</div></div></div>
  <div class="pill">${icon.lock} Read-only · nothing is changed in your Google account</div>
</div></header>
${viewSteps()}
<main id="main" class="wrap">${viewScreen()}</main>
${viewFooter()}`;
}

function viewSteps() {
  const decryptSkipped = S.job && S.job.params && !S.job.params.decrypt;
  const saved = !!S.server.saved_email && !!S.email && S.email === S.server.saved_email;
  const items = STEP_NAMES.map((name, i) => {
    const done = i < S.step, now = i === S.step, skipped = i === 3 && decryptSkipped && S.step > 3;
    const clickable = done && !jobRunning() && i < 2 && !(i === 0 && saved) && S.busy === "";
    const status = skipped ? "Skipped" : i === 0 && saved && done ? "Saved sign-in" : done ? (clickable ? "Change" : "Done") : now ? "Current step" : "Not started";
    const cls = skipped ? "skipped" : done ? "done" : now ? "now" : "";
    const dot = skipped ? "–" : done ? "✓" : String(i + 1);
    const inner = `<span class="dot" aria-hidden="true">${dot}</span><span><span class="step-name">${name}</span><span class="step-status">${status}</span></span>`;
    const body = clickable
      ? `<button type="button" class="step" id="step-${i}" data-act="goStep" data-arg="${i}" aria-label="${name}, done. Go back to change it">${inner}</button>`
      : `<div class="step">${inner}<span class="sr-only">, ${status}</span></div>`;
    return `<li class="${cls}"${now ? ' aria-current="step"' : ""}>${body}</li>`;
  });
  return `<nav class="steps wrap" aria-label="Steps"><ol>${items.join("")}</ol></nav>`;
}

function viewScreen() {
  if (S.busy === "resume") return `<section class="card narrow stack"><h1 tabindex="-1">Signing in as ${esc(S.server.saved_email)}…</h1><p class="muted">Using the sign-in saved on this computer.</p></section>`;
  if (S.step === 0) return viewSignIn();
  if (S.step === 1) return S.backups.length ? viewChoose() : viewEmpty();
  if (S.step === 2) return viewDownload();
  if (S.step === 3) return viewDecrypt();
  return viewDone();
}

function errorBanner() {
  return S.error ? `<div class="banner error" role="alert">${esc(S.error)}</div>` : "";
}

// -- 1. sign in -----------------------------------------------------------------------------

function viewSignIn() {
  const tok = cleanToken(S.signin.token);
  const tokOk = tok.startsWith("oauth2_");
  const tokBad = tok.length > 0 && !tokOk;
  const emailOk = /.+@.+\..+/.test(S.signin.email.trim());
  const help = tokBad
    ? "✗ This isn’t the oauth_token value. Copy the Value of the oauth_token row; it starts with oauth2_4/."
    : tokOk ? "✓ Looks right. Sign in within a few minutes, before it expires." : "Starts with oauth2_4/. It stays hidden on screen.";
  const saved = S.server.saved_email && !S.signin.forgetSaved;
  return `
<div class="cols">
<section class="card main-col stack">
  <div class="stack-sm">
    <h1 tabindex="-1">Sign in to Google</h1>
    <p class="muted">Use the account your WhatsApp backs up to (WhatsApp › Settings › Chats › Chat backup › Google Account). This takes about two minutes, and only once: next time you go straight to your backups.</p>
  </div>
  ${S.signin.note ? `<div class="banner warn" role="alert">${esc(S.signin.note)}</div>` : ""}
  ${errorBanner()}
  <ol class="howto">
    <li><span class="num">1</span><div class="stack-sm"><div>Open Google sign-in in a <b>private window</b> and sign in.</div>
      <div><a class="btn outline" href="https://accounts.google.com/EmbeddedSetup" target="_blank" rel="noopener noreferrer">Open Google sign-in ↗</a></div></div></li>
    <li><span class="num">2</span><div class="stack-sm"><div>Click <b>I agree</b>. The page then keeps loading: that’s expected, leave it open.</div>
      <img class="shot" src="/static/img/step-agree.png" alt="Google's Welcome page with the I agree button"></div></li>
    <li><span class="num">3</span><div class="stack-sm"><div>Press <b>F12</b> › <b>Application</b> › <b>Cookies</b> › accounts.google.com. Click the <b>oauth_token</b> row and copy its value at the bottom.</div>
      <img class="shot" src="/static/img/step-cookie.png" alt="Browser developer tools, Application tab, showing the oauth_token cookie and its value"></div></li>
  </ol>
  <div class="stack-sm divider">
    <div class="field"><label for="email">Google account email</label>
      <div class="row"><input class="input" id="email" type="email" autocomplete="email" placeholder="you@gmail.com" value="${esc(S.signin.email)}" data-bind="email"></div></div>
    <div class="field"><label for="tok">oauth_token value</label>
      <div class="row">
        <input class="input ${tokBad ? "bad" : tokOk ? "ok" : ""}" id="tok" type="password" autocomplete="off" spellcheck="false" placeholder="oauth2_4/…" value="${esc(S.signin.token)}" data-bind="token" aria-describedby="tokhelp" aria-invalid="${tokBad}">
        <button type="button" class="btn" id="paste" data-act="paste">Paste</button>
      </div>
      <div id="tokhelp" class="help ${tokBad ? "bad" : tokOk ? "ok" : ""}" aria-live="polite">${help}</div></div>
    <label class="check"><input type="checkbox" id="remember" data-bind="remember" ${S.signin.remember ? "checked" : ""}>
      <span>Remember me ${S.server.keyring ? "in this computer’s credential store" : "on this computer"}, so I can skip this step next time</span></label>
    <div><button type="button" class="btn primary" id="signin" data-act="signIn" ${tokOk && emailOk && !S.busy ? "" : "disabled"}>${S.busy === "signin" ? "Signing in…" : "Sign in"}</button></div>
  </div>
</section>
<aside class="side-col">
  <div class="card side stack-sm"><h2>What this app can reach</h2>
    <ul><li>Only WhatsApp’s backup area, read-only.</li><li>Not your Drive files, Photos or Gmail.</li><li>Everything stays on this computer.</li></ul></div>
  ${saved ? `<div class="card side stack-sm"><h2>Saved on this computer</h2>
    <button type="button" class="saved-account" id="use-saved" data-act="resume">Continue as <b>${esc(S.server.saved_email)}</b></button></div>` : ""}
</aside>
</div>`;
}

function viewEmpty() {
  return `
<section class="card narrow stack">
  <h1 tabindex="-1">No WhatsApp backups in ${esc(S.email)}</h1>
  <p class="muted">Google found no WhatsApp backup in this account. Check that:</p>
  <ul><li>it’s the account shown in WhatsApp › Settings › Chats › Chat backup;</li>
    <li>a backup has finished at least once (the date under “Last backup”);</li>
    <li>it’s an Android backup. iPhone backups are kept in iCloud, not Google.</li></ul>
  ${errorBanner()}
  <div class="row"><button type="button" class="btn primary" id="switch" data-act="switchAccount">Use another account</button>
    <button type="button" class="btn" id="recheck" data-act="refresh">${S.busy === "refresh" ? "Checking…" : "Check again"}</button></div>
</section>`;
}

// -- 2. choose ------------------------------------------------------------------------------

function backupNotes(b) {
  const notes = [];
  const p = planFor(b);
  if (p && p.present_bytes > 0) notes.push(["", bytes(p.present_bytes) + " of it is already in the folder below: only the rest is downloaded."]);
  if (b.uploading) notes.push(["warn", "Its last upload never finished (Google storage may be full). You get the files that were uploaded."]);
  if (b.encryption === "none") notes.push(["", "Photos, voice notes and documents open as normal files. Chats can only be restored on a phone."]);
  else if (b.encryption === "e2e-password") notes.push(["warn", S.mode === "download"
    ? "Protected with a password: it can be downloaded, but not decrypted here."
    : "Protected with a password, which this app can’t use. In WhatsApp, switch end-to-end backup to the 64-digit key and back up again. Or choose “Download only”."]);
  else notes.push(["", "End-to-end encrypted with a 64-digit key: everything can be decrypted here."]);
  if (b.includes_videos === false) notes.push(["", "Videos weren’t included in this backup."]);
  return notes.map(([cls, t]) => `<div class="note ${cls}">${esc(t)}</div>`).join("");
}

function viewChoose() {
  const sel = selected();
  const t = totals();
  const anyKey = sel.filter(needsKey);
  const keysOk = anyKey.every((b) => keyState(b).ok);
  const space = S.plan && S.plan.space;
  const lowSpace = space && t.toFetch > space.free_bytes;
  const resume = !S.resumeDismissed && S.plan && S.backups.find((b) => (planFor(b) || {}).unfinished);

  const cards = S.backups.map((b) => {
    const ok = usable(b), on = !!S.picked[b.id] && ok;
    const badge = b.encryption === "none" ? ["", "Standard backup (.crypt14)"] : b.encryption === "e2e-password" ? ["pw", "End-to-end, password (not supported)"] : ["e2e", "End-to-end, 64-digit key (.crypt15)"];
    return `<label class="backup ${on ? "on" : ""} ${ok ? "" : "off"}">
      <span class="row"><input type="checkbox" id="pick-${esc(b.id)}" data-bind="pick" data-arg="${esc(b.id)}" ${on ? "checked" : ""} ${ok ? "" : "disabled"}>
      <span class="stack-sm">
        <span><span class="phone">${esc(b.phone_number)}</span><br>
        <span class="small muted">Last backup ${esc(date(b.updated))} · ${bytes(b.size_bytes)}</span><br>
        <span class="small muted">${b.messages != null ? num(b.messages) + " messages · " : ""}${b.media_files != null ? num(b.media_files) + " media files" : ""}</span></span>
        <span class="badge ${badge[0]}">${badge[1]}</span>
      </span></span>
      ${backupNotes(b)}
    </label>`;
  }).join("");

  const partRows = PARTS.filter(([c, , , locked]) => !(c === "other" && !t.parts.other)).map(([c, name, hint, locked]) => {
    const on = locked || !S.skip[c];
    return `<label class="part ${on ? "" : "off"} ${locked ? "locked" : ""}"><input type="checkbox" id="part-${c}" data-bind="part" data-arg="${c}" ${on ? "checked" : ""} ${locked ? "disabled" : ""}>
      <span class="name"><b>${name}</b> <span class="tiny">${esc(hint)}</span></span><span class="size">${S.plan ? bytes(t.parts[c]) : "…"}</span></label>`;
  }).join("");

  const keyBoxes = anyKey.map((b) => {
    const k = keyState(b), id = esc(b.id);
    return `<div class="keybox">
      <label class="label" for="key-${id}">64-digit key for ${esc(b.phone_number)}</label>
      <p class="small muted">Each phone number has its own key. It’s checked on this backup’s files before anything is decrypted.</p>
      <div class="row">
        <input class="input mono ${k.cls}" id="key-${id}" type="${S.showKey[b.id] ? "text" : "password"}" autocomplete="off" spellcheck="false" placeholder="64 characters, 0–9 and a–f" value="${esc(S.keys[b.id] || "")}" data-bind="key" data-arg="${id}" aria-describedby="keyhelp-${id}" aria-invalid="${k.cls === "bad"}">
        <button type="button" class="btn" id="show-${id}" data-act="toggleKey" data-arg="${id}" aria-pressed="${!!S.showKey[b.id]}">${S.showKey[b.id] ? "Hide" : "Show"}</button>
        <button type="button" class="btn" id="load-${id}" data-act="pickKeyFile" data-arg="${id}">Load key file…</button>
        <input type="file" class="hidden" id="keyfile-${id}" data-bind="keyfile" data-arg="${id}" accept=".txt,.key,text/plain">
      </div>
      <div id="keyhelp-${id}" class="help ${k.cls}" aria-live="polite">${esc(k.text)}</div>
      <a class="small" href="${KEY_HELP_URL}" target="_blank" rel="noopener noreferrer">Where do I find my key? ↗</a>
    </div>`;
  }).join("");

  let spaceText = "", spaceCls = "";
  if (S.planBusy && !S.plan) spaceText = "Checking sizes and free space…";
  else if (S.planError) { spaceText = "✗ " + S.planError; spaceCls = "bad"; }
  else if (space) {
    const extra = t.present ? " (" + bytes(t.present) + " is already there)" : "";
    spaceText = lowSpace
      ? "✗ Only " + bytes(space.free_bytes) + " free on " + space.drive + ", and this needs " + bytes(t.toFetch) + extra + ". Choose another drive or free up space."
      : "✓ " + bytes(space.free_bytes) + " free on " + space.drive + ". This needs " + bytes(t.toFetch) + extra + ".";
    spaceCls = lowSpace ? "bad" : "ok";
  }

  const startDisabled = !sel.length || !S.plan || S.planBusy || lowSpace || !keysOk || S.busy !== "";
  const startLabel = S.busy === "start" ? "Starting…" : !sel.length ? "Choose a backup" : !keysOk ? "Enter the key to continue"
    : !S.plan ? "Checking sizes…" : (t.present ? "Continue download · " + bytes(t.toFetch) + " left" : "Start download · " + bytes(t.toFetch));

  return `
<section class="card stack">
  <div class="row-between">
    <div class="stack-sm"><h1 tabindex="-1">Choose what to download</h1>
      <p class="muted">${plural(S.backups.length, "backup")} found in ${esc(S.email)}.</p></div>
    <div class="row small muted"><span>Signed in as ${esc(S.email)}</span>
      <button type="button" class="btn sm" id="switch" data-act="switchAccount">Switch account</button></div>
  </div>
  ${errorBanner()}
  ${resume ? `<div class="banner info stack-sm" role="region" aria-label="Unfinished download">
    <b>Continue your unfinished download?</b>
    <span class="small">${esc(resume.phone_number)} stopped at ${num(planFor(resume).present_files)} of ${num(planFor(resume).total_files)} files (${bytes(planFor(resume).present_bytes)} of ${bytes(planFor(resume).total_bytes)}) in ${esc(S.plan.destination)}. Files already downloaded are checked and kept.</span>
    <div class="row"><button type="button" class="btn primary" id="resume-dl" data-act="resumeDownload" data-arg="${esc(resume.id)}">Continue download</button>
      <button type="button" class="btn" id="resume-no" data-act="dismissResume">Choose something else</button></div></div>` : ""}

  <fieldset><legend>Backups</legend><div class="grid-cards">${cards}</div></fieldset>

  ${sel.length ? `<fieldset><legend>What to include</legend>
    <p class="small muted">Sizes are for the selected backups. Skip what you don’t need to save time and space.</p>
    <div class="parts">${partRows}</div>
    ${t.hidden.length ? `<p class="tiny">Media names of ${esc(t.hidden.join(", "))} are encrypted: enter its key to sort them into these groups. Until then they count as Other files and are always downloaded.</p>` : ""}
    ${sel.some((b) => b.encryption === "none") && ["photos", "videos", "voice", "docs", "audio", "stickers"].some((c) => S.skip[c]) ? `<p class="small">Skipped media won’t be in this download, so it can’t be restored to a phone from it.</p>` : ""}
  </fieldset>` : ""}

  <fieldset class="stack-sm"><legend>What should happen</legend>
    <label class="option ${S.mode === "both" ? "on" : ""}"><input type="radio" name="mode" id="mode-both" data-bind="mode" value="both" ${S.mode === "both" ? "checked" : ""}>
      <span><b>Download, then decrypt</b> <span class="tiny">(recommended)</span><br><span class="small muted">Decrypts end-to-end encrypted backups with your 64-digit key.</span></span></label>
    <label class="option ${S.mode === "download" ? "on" : ""}"><input type="radio" name="mode" id="mode-dl" data-bind="mode" value="download" ${S.mode === "download" ? "checked" : ""}>
      <span><b>Download only</b><br><span class="small muted">Keep the files as they are; decrypt later.</span></span></label>
  </fieldset>

  ${keyBoxes}

  <div class="field"><label for="dest">Save to</label>
    <div class="row"><input class="input" id="dest" type="text" value="${esc(S.dest)}" data-bind="dest" aria-describedby="desthelp">
      ${S.server.folder_picker ? `<button type="button" class="btn" id="browse" data-act="browse">${S.busy === "browse" ? "Choosing…" : "Browse…"}</button>` : ""}</div>
    <div id="desthelp" class="help ${spaceCls}">${esc(spaceText)}</div>
    <div class="tiny">Each backup goes into its own folder inside, named after the phone number and date.</div></div>

  <div class="row-between">
    <button type="button" class="btn link" id="back" data-act="switchAccount">‹ Back</button>
    <button type="button" class="btn primary" id="start" data-act="start" ${startDisabled ? "disabled" : ""}>${esc(startLabel)}</button>
  </div>
</section>`;
}

// -- 3. download ----------------------------------------------------------------------------

function current() {
  const j = S.job;
  return j && j.backups ? j.backups[j.current] || j.backups[0] : null;
}

function viewDownload() {
  const j = S.job;
  if (!j) return `<section class="card stack"><h1 tabindex="-1">Nothing is downloading</h1><div><button type="button" class="btn primary" id="tochoose" data-act="goStep" data-arg="1">Choose a backup</button></div></section>`;
  const it = current();
  const running = j.state === "running";
  const paused = j.state === "paused", stopped = j.state === "stopped", failed = j.state === "failed";
  const pct = it && it.total_bytes ? (100 * it.done_bytes) / it.total_bytes : 0;
  const finishedFiles = it ? it.done_files : 0;

  let banner = "";
  if (paused && j.pause_reason === "auth") banner = `<div class="banner warn row-between" role="alert"><span><b>Google sign-in expired.</b> The download is paused and the ${num(finishedFiles)} finished files are kept.</span>
    <button type="button" class="btn primary" id="resign" data-act="signInAgain">Sign in again to continue</button></div>`;
  else if (paused && j.pause_reason === "disk") banner = `<div class="banner error row-between" role="alert"><span><b>Stopped: the disk is full.</b> The ${num(finishedFiles)} finished files are kept. Free up space or choose another folder, then resume.</span>
    <span class="row"><button type="button" class="btn" id="chfolder" data-act="goStep" data-arg="1">Change folder</button><button type="button" class="btn primary" id="resume" data-act="retry">Resume</button></span></div>`;
  else if (paused || failed) banner = `<div class="banner error row-between" role="alert"><span><b>The download stopped.</b> ${esc(j.message || "")} Finished files are kept.</span>
    <button type="button" class="btn primary" id="resume" data-act="retry">Try again</button></div>`;
  else if (stopped) banner = `<div class="banner info row-between" role="status"><span><b>Stopped.</b> The ${num(finishedFiles)} finished files are kept; resuming skips them.</span>
    <span class="row"><button type="button" class="btn" id="chsel" data-act="goStep" data-arg="1">Change selection</button><button type="button" class="btn primary" id="resume" data-act="retry">Resume</button></span></div>`;

  const listing = it && it.state === "listing";
  const title = (running ? (listing ? "Getting the file list of " : "Downloading ") : "Download paused · ") + (it ? it.phone : "");
  const queue = j.backups.length > 1 ? `<div class="stack-sm"><div class="label">Queue</div><ol class="queue">${j.backups.map((b, i) => {
    const st = i < j.current || b.state === "done" || b.state === "downloaded" ? "Downloaded" : i === j.current ? (running ? "Downloading · " + Math.floor(b.total_bytes ? (100 * b.done_bytes) / b.total_bytes : 0) + "%" : "Paused") : "Waiting";
    return `<li class="${i === j.current ? "now" : ""}"><span><b>${esc(b.phone)}</b> <span class="tiny">· ${bytes(b.total_bytes || ((S.backups.find((x) => x.id === b.id) || {}).size_bytes))}</span></span><span class="tiny"><b>${st}</b></span></li>`;
  }).join("")}</ol></div>` : "";

  const inflight = running && j.in_flight.length ? `<div class="inflight stack-sm divider"><div class="label">In progress</div>
    ${j.in_flight.map((f) => `<div><span>${esc(f.name)}</span><span>${bytes(f.size)}</span></div>`).join("")}
    ${j.retrying ? `<div class="small">${plural(j.retrying, "file is", "files are")} being retried after a network error.</div>` : ""}</div>` : "";

  return `
<section class="card stack">
  ${banner}
  <div class="stack-sm"><h1 tabindex="-1">${esc(title)}</h1>
    <p class="muted">You can keep using your computer. Closing this tab doesn’t stop the download; open the link again to see it.</p></div>
  <div class="bar ${running ? "" : "paused"}" role="progressbar" aria-label="Download progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.floor(pct)}" aria-valuetext="${Math.floor(pct)} percent${j.eta_seconds ? ", " + eta(j.eta_seconds) + " left" : ""}"><div data-pct="${pct}"></div></div>
  <div class="grid-stats">
    <div><div class="stat-label">Files</div><div class="stat">${it ? num(it.done_files) + " of " + num(it.total_files) : "–"}</div></div>
    <div><div class="stat-label">Downloaded</div><div class="stat">${it ? bytes(it.done_bytes) + " of " + bytes(it.total_bytes) : "–"}</div></div>
    <div><div class="stat-label">Speed</div><div class="stat">${running && j.speed_bps ? bytes(j.speed_bps) + "/s" : "–"}</div></div>
    <div><div class="stat-label">Time left</div><div class="stat">${running ? eta(j.eta_seconds) : "Paused"}</div></div>
  </div>
  ${queue}
  ${inflight}
  <div class="stack-sm divider">
    <div class="label">While you wait</div>
    <label class="check"><input type="checkbox" id="awake" data-bind="awake" ${S.awake ? "checked" : ""} ${S.server.keep_awake ? "" : "disabled"}>
      <span><b>Keep this computer awake until it finishes</b><br><span class="tiny">${S.server.keep_awake ? "The screen can still turn off. Normal sleep settings return afterwards." : "Not available on this system."}</span></span></label>
    <label class="check"><input type="checkbox" id="notify" data-bind="notify" ${S.notify ? "checked" : ""} ${"Notification" in window ? "" : "disabled"}>
      <span><b>Notify me when it’s done</b><br><span class="tiny">${notifyHelp()}</span></span></label>
    <div class="row small muted"><span>The browser tab shows progress too:</span><span class="tab-preview">${esc(document.title)}</span></div>
  </div>
  <div class="row-between">
    ${running ? `<button type="button" class="btn" id="stop" data-act="stop">Stop · finished files are kept</button>` : "<span></span>"}
  </div>
</section>`;
}

function notifyHelp() {
  if (!("Notification" in window)) return "This browser can’t show notifications.";
  if (Notification.permission === "denied") return "Notifications are blocked for this page in the browser settings.";
  if (Notification.permission === "granted") return "You’ll get a notification if this tab is in the background.";
  return "Your browser asks once for permission.";
}

// -- 4. decrypt -----------------------------------------------------------------------------

function viewDecrypt() {
  const j = S.job;
  if (!j) return viewDone();
  const allDownloaded = j.backups.every((b) => ["downloaded", "decrypting", "done"].includes(b.state));
  const blocks = [];
  const standard = j.backups.filter((b) => b.decrypt.state === "standard");
  for (const b of j.backups) {
    const d = b.decrypt;
    if (d.state === "running" || d.state === "checking" || d.state === "waiting") {
      const pct = d.total ? (100 * d.done) / d.total : 0;
      blocks.push(`<div class="stack-sm"><h2>${esc(b.phone)}</h2>
        ${d.state === "running" ? `<div class="ok-line">${icon.check}Key checked: it opens ${esc(d.checked || "the backup")}.</div>` : `<div class="muted">${d.state === "checking" ? "Checking the key on the chat database…" : "Waiting…"}</div>`}
        <div class="bar" role="progressbar" aria-label="Decryption progress for ${esc(b.phone)}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.floor(pct)}"><div data-pct="${pct}"></div></div>
        <div class="muted">${num(d.done)} of ${num(d.total)} files</div></div>`);
    } else if (d.state === "wrong-key") {
      blocks.push(`<div class="stack-sm"><h2>${esc(b.phone)}: that key doesn’t fit</h2>
        <div class="banner error" role="alert">The key didn’t open the chat database of ${esc(b.phone)}, so nothing was decrypted. Keys belong to one phone number: check it’s the key for this number, and that all 64 characters were copied. The downloaded files are kept.</div>
        <div class="row"><button type="button" class="btn primary" id="rekey-${esc(b.id)}" data-act="reenterKey" data-arg="${esc(b.id)}">Enter the key again</button></div></div>`);
    } else if (d.state === "done") {
      blocks.push(`<div class="stack-sm"><h2>${esc(b.phone)}</h2><div class="ok-line">${icon.check}${num(d.done - d.failed_count)} of ${num(d.total)} files decrypted.</div>
        ${d.failed_count ? `<div class="banner warn">${plural(d.failed_count, "file")} couldn’t be decrypted: see the next step.</div>` : ""}</div>`);
    } else if (d.state === "unsupported") {
      blocks.push(`<div class="stack-sm"><h2>${esc(b.phone)}</h2><p class="muted">This backup is protected with a password, which this app can’t use, so it was only downloaded.</p></div>`);
    } else if (d.state === "stopped") {
      blocks.push(`<div class="stack-sm"><h2>${esc(b.phone)}</h2><p class="muted">Decrypting was stopped.</p></div>`);
    }
  }
  if (standard.length) blocks.push(`<div class="stack-sm">
    <h2>Chats in ${esc(standard.map((b) => b.phone).join(" and "))} need a phone to open</h2>
    <p class="muted">${standard.length > 1 ? "These are standard backups" : "This is a standard backup"} (.crypt14). The key is kept by WhatsApp, so the chat database can’t be decrypted on a computer. Photos, documents and voice notes are already ordinary files.</p>
    <ol class="restore"><li>Copy <b>Databases</b>, <b>Backups</b> and <b>Media</b> to a phone, into Android/media/com.whatsapp/WhatsApp/.</li>
      <li>Install WhatsApp and register the same number.</li><li>Tap <b>Restore</b> when it finds the backup.</li></ol>
    <div class="banner warn small">Restoring on your main phone replaces its current chats. A spare phone is safer.</div></div>`);

  const decrypting = j.state === "running";
  const heading = decrypting ? "Decrypting" : standard.length === j.backups.length ? "Chats need a phone to open" : "Decryption finished";
  return `
<section class="card stack">
  ${allDownloaded ? `<div class="ok-line">${icon.check}Download complete · every file checked against Google’s checksums</div>` : ""}
  <h1 tabindex="-1">${heading}</h1>
  ${blocks.join('<div class="divider"></div>')}
  <div class="row-between"><span>${decrypting ? `<button type="button" class="btn" id="stop" data-act="stop">Stop</button>` : ""}</span>
    <button type="button" class="btn primary" id="continue" data-act="goStep" data-arg="4" ${decrypting ? "disabled" : ""}>Continue ›</button></div>
</section>`;
}

// -- 5. done --------------------------------------------------------------------------------

function viewDone() {
  const j = S.job;
  if (!j) return `<section class="card stack"><h1 tabindex="-1">Nothing downloaded yet</h1><div><button type="button" class="btn primary" id="tochoose" data-act="goStep" data-arg="1">Choose a backup</button></div></section>`;
  const dlFailed = j.backups.reduce((s, b) => s + b.failed_count, 0);
  const decFailed = j.backups.reduce((s, b) => s + b.decrypt.failed_count, 0);
  const title = dlFailed ? "Almost done: " + plural(dlFailed, "file is", "files are") + " missing"
    : decFailed ? "Almost done: " + plural(decFailed, "file", "files") + " couldn’t be decrypted"
    : j.backups.length > 1 ? "Your backups are on this computer" : "Your backup is on this computer";

  const failures = [];
  for (const b of j.backups) {
    for (const [path, err] of b.failed) failures.push(b.phone + " · " + path + " · " + err);
    for (const [path, err] of b.decrypt.failed) failures.push(b.phone + " · " + path + " · " + err);
  }
  const failBox = failures.length ? `<div class="banner warn stack-sm" role="alert"><b>${dlFailed ? plural(dlFailed, "file") + " couldn’t be downloaded" : ""}${dlFailed && decFailed ? "; " : ""}${decFailed ? plural(decFailed, "file") + " couldn’t be decrypted" : ""}</b>
    <ul>${failures.slice(0, 50).map((f) => `<li>${esc(f)}</li>`).join("")}${failures.length > 50 ? `<li>… and ${num(failures.length - 50)} more</li>` : ""}</ul>
    <div><button type="button" class="btn primary" id="retry" data-act="retry">Retry failed files</button></div>
    <span class="tiny">Retrying downloads only what’s missing or damaged, then decrypts again.</span></div>` : "";

  const sections = j.backups.map((b) => {
    const c = b.counts || {};
    const dfolder = b.decrypted_folder;
    const openers = [["photos", "Photos"], ["videos", "Videos"], ["docs", "Documents"], ["voice", "Voice notes"]].map(([k, name]) => {
      const n = c[k] || 0;
      const skipped = (j.params.skipped || []).includes(k);
      return `<button type="button" class="btn tile" id="open-${esc(b.id)}-${k}" data-act="open" data-arg="${esc(b.id)}" data-what="${k}" ${n ? "" : "disabled"}><b>${name}</b><span class="tiny">${skipped ? "Not downloaded" : n ? plural(n, "file") : "None"}</span></button>`;
    }).join("") + `<button type="button" class="btn tile" id="open-${esc(b.id)}-folder" data-act="open" data-arg="${esc(b.id)}" data-what="folder"><b>Whole folder</b><span class="tiny">In your file manager</span></button>`;
    const chats = b.decrypt.state === "done" ? "Chats are in Databases/msgstore.db, a standard SQLite file."
      : b.encryption === "none" ? "Chats open after restoring on a phone (see the Decrypt step)."
      : b.decrypt.state === "skipped" && b.encryption !== "e2e-password" ? "To decrypt later, choose this backup again with “Download, then decrypt”: files already here aren’t downloaded again."
      : "";
    const v = S.verify && S.verify.folder === b.folder ? S.verify : null;
    let vText = "Re-reads every file and compares it with Google’s checksum. Safe any time.";
    if (v && v.state === "running") vText = "Checking… " + num(v.done) + " of " + num(v.total) + " files.";
    else if (v && v.state === "done" && v.result) vText = v.result.passed ? "✓ All " + num(v.result.ok) + " files match Google’s checksums."
      : "✗ " + num(v.result.missing_count) + " missing, " + num(v.result.mismatched_count) + " damaged. Use Retry to fetch them again.";
    else if (v && v.state === "failed") vText = "✗ " + (v.message || "Couldn’t check the files.");
    const checked = b.total_files - b.failed_count;
    return `<div class="stack">
      ${j.backups.length > 1 ? `<h2>${esc(b.phone)}</h2>` : ""}
      <div class="grid-tiles">
        <div class="tile"><span class="tiny">Saved to</span><b>${esc(dfolder || b.folder)}</b></div>
        <div class="tile"><span class="tiny">Checked</span><b>${num(checked)} files intact · ${num(b.failed_count)} missing</b></div>
      </div>
      <div class="stack-sm"><div class="label">Open</div><div class="grid-open">${openers}</div>${chats ? `<div class="tiny">${esc(chats)}</div>` : ""}</div>
      <div class="row"><button type="button" class="btn" id="verify-${esc(b.id)}" data-act="verify" data-arg="${esc(b.id)}" ${v && v.state === "running" ? "disabled" : ""}>Verify files</button>
        <span class="tiny" aria-live="polite">${esc(vText)}</span></div>
    </div>`;
  }).join('<div class="divider"></div>');

  let signOut = "";
  if (S.signOut === "confirm") signOut = `<div class="confirm" role="alertdialog" aria-labelledby="so-title" aria-describedby="so-desc">
      <b id="so-title">Sign out of ${esc(S.email || S.server.saved_email || "this account")}?</b>
      <span id="so-desc" class="small muted">The saved sign-in is deleted from this computer. Downloaded files stay where they are. Next time you’ll need a new oauth_token.</span>
      <div class="row"><button type="button" class="btn" id="so-cancel" data-act="cancelSignOut">Cancel</button>
        <button type="button" class="btn danger-solid" id="so-yes" data-act="doSignOut">Sign out</button></div></div>`;
  else if (S.signOut === "done") signOut = `<div class="banner info stack-sm" role="status"><b>Signed out. The sign-in was deleted from this computer.</b>
      <span class="small">One last step: Google lists this app as an “Android” device on your account. Remove it there to cut off access completely.</span>
      <div><a class="btn outline" href="${esc(S.server.devices_url)}" target="_blank" rel="noopener noreferrer">Open Google devices ↗</a></div></div>`;
  else if (S.email) signOut = `<div class="row-between"><span class="small muted"><b>Finished?</b> Sign out to delete the saved sign-in from this computer.</span>
      <button type="button" class="btn danger" id="signout" data-act="askSignOut">Sign out and forget…</button></div>`;

  return `
<section class="card stack">
  <h1 tabindex="-1">${esc(title)}</h1>
  ${errorBanner()}
  ${failBox}
  ${sections}
  <div><button type="button" class="btn" id="another" data-act="another">Download another backup</button></div>
  ${signOut ? `<div class="divider">${signOut}</div>` : ""}
</section>`;
}

// -- footer and quit ------------------------------------------------------------------------

function viewFooter() {
  const quit = S.quit === "confirm"
    ? `<div class="row" role="alertdialog" aria-label="Quit wabdd"><span>${jobRunning() ? "Quit stops the download. Finished files are kept, and it continues next time." : "Stop wabdd on this computer?"}</span>
        <button type="button" class="btn sm" id="quit-no" data-act="cancelQuit">Cancel</button><button type="button" class="btn sm dark" id="quit-yes" data-act="doQuit">Quit</button></div>`
    : `<button type="button" class="btn sm" id="quit" data-act="askQuit">Quit wabdd</button>`;
  return `<footer><div class="wrap">
    <div class="facts"><span>wabdd ${esc(S.server.version || "")}</span><span>No tracking or analytics</span><span>Runs only at ${esc(location.host)}</span>
      <a href="${esc(S.server.source_url)}" target="_blank" rel="noopener noreferrer">Source code ↗</a></div>
    ${quit}</div></footer>`;
}

function viewQuit() {
  return `<main id="main" class="wrap"><section class="card narrow stack booting">
    <h1 tabindex="-1">wabdd has stopped</h1>
    <p class="muted">You can close this tab. Downloaded files stay where they are, and an unfinished download continues where it left off next time.</p>
    <p class="muted">To start again, run <code>wabdd ui</code>.</p></section></main>`;
}

// -- title, announcements, notifications ------------------------------------------------------

let lastAnnounced = "";
function announce(text) {
  if (text && text !== lastAnnounced) {
    lastAnnounced = text;
    $("#live").textContent = text;
  }
}

function updateTitle() {
  const j = S.job;
  let t = "Backup Downloader";
  if (j && j.kind === "transfer") {
    const it = current();
    const pct = it && it.total_bytes ? Math.floor((100 * it.done_bytes) / it.total_bytes) : 0;
    if (j.state === "running" && j.phase === "decrypt") t = "Decrypting · " + t;
    else if (j.state === "running") t = pct + "% · " + t;
    else if (j.state === "paused") t = "Paused · " + t;
    else if (j.state === "done") t = "Done · " + t;
  }
  if (document.title !== t) document.title = t;
}

function notify(title, body) {
  if (!S.notify || !("Notification" in window) || Notification.permission !== "granted" || !document.hidden) return;
  try { new Notification(title, { body }); } catch (e) { /* some browsers need a service worker */ }
}

// -- live updates -----------------------------------------------------------------------------

function onJob(job) {
  const old = S.job;
  S.job = job;
  if (!job) return;
  const wasRunning = old && old.id === job.id && old.state === "running";
  if (job.state === "running") {
    if (S.step >= 1 && S.busy === "") S.step = job.phase === "decrypt" ? 3 : 2;
    const it = current();
    const pct = it && it.total_bytes ? Math.floor((100 * it.done_bytes) / it.total_bytes / 10) * 10 : 0;
    announce(job.phase === "decrypt" ? "Decrypting." : (it ? it.phone + ": " : "") + pct + " percent downloaded.");
  } else if (wasRunning) {
    const failed = job.backups.reduce((s, b) => s + b.failed_count + b.decrypt.failed_count, 0);
    if (job.state === "done") {
      S.step = job.params.decrypt && job.backups.some((b) => b.decrypt.state !== "skipped") ? 3 : 4;
      announce("Finished." + (failed ? " " + failed + " files need attention." : ""));
      notify("Backup downloaded", failed ? failed + " files need attention." : "Everything was downloaded and checked.");
    } else if (job.state === "paused") {
      announce("Download paused.");
      notify("Download paused", job.pause_reason === "auth" ? "Google sign-in expired: sign in again to continue." : job.pause_reason === "disk" ? "The disk is full." : "Something went wrong.");
    } else if (job.state === "stopped") announce("Stopped.");
  }
}

let events = null;
function connect() {
  if (events) return;
  events = new EventSource("/api/events");
  events.onmessage = (e) => {
    const data = JSON.parse(e.data);
    if (data.job) onJob(data.job);
    if (data.verify) S.verify = data.verify;
    render();
  };
  events.addEventListener("quit", () => { S.quit = "done"; events.close(); render(); });
}

// -- actions ----------------------------------------------------------------------------------

function fail(err) {
  if (err && (err.code === "auth" || err.code === "signed-out")) {
    S.step = 0;
    S.email = null;
    S.signin.note = "Google sign-in expired. Sign in again to continue.";
    S.error = null;
  } else {
    S.error = err ? err.message : "Something went wrong.";
  }
}

function afterSignIn(data) {
  S.email = data.email;
  S.backups = data.backups;
  S.error = null;
  S.signin.note = null;
  S.signin.token = "";
  S.plan = null;
  if (!S.backups.some((b) => S.picked[b.id])) {
    const first = S.backups.find((b) => !b.uploading) || S.backups[0];
    S.picked = first ? { [first.id]: true } : {};
  }
  if (S.resumeAfterSignin && S.job) {
    S.resumeAfterSignin = false;
    return act.retry();
  }
  S.step = 1;
  requestPlan();
}

let planTimer = null, planSeq = 0;
function requestPlan(delay) {
  clearTimeout(planTimer);
  planTimer = setTimeout(async () => {
    const seq = ++planSeq;
    S.planBusy = true;
    S.planError = null;
    render();
    const keys = {};
    for (const b of S.backups) if (keyFormatOk(S.keys[b.id])) keys[b.id] = keyClean(S.keys[b.id]);
    try {
      const plan = await api("/api/plan", { destination: S.dest, keys });
      if (seq !== planSeq) return;
      S.plan = plan;
    } catch (err) {
      if (seq !== planSeq) return;
      if (err.code === "auth" || err.code === "signed-out") fail(err);
      else S.planError = err.message;
    }
    S.planBusy = false;
    render();
  }, delay || 0);
}

const act = {
  goStep(arg) { S.step = +arg === 1 && !S.email ? 0 : +arg; S.error = null; if (S.step === 1) requestPlan(); render(); },
  async paste() {
    try {
      S.signin.token = cleanToken(await navigator.clipboard.readText());
    } catch (e) {
      S.error = "The browser didn’t allow reading the clipboard. Click the field and press Ctrl+V.";
    }
    render();
  },
  async signIn() {
    S.busy = "signin"; S.error = null; render();
    try {
      const data = await api("/api/signin", { email: S.signin.email.trim(), oauth_token: cleanToken(S.signin.token), remember: S.signin.remember });
      if (S.signin.remember) S.server.saved_email = S.signin.email.trim();
      S.busy = "";
      await afterSignIn(data);
    } catch (err) {
      S.busy = "";
      S.error = err.code === "signin"
        ? "Google didn’t accept that cookie. It has probably expired or was already used: each one works once, for a few minutes. Open Google sign-in again, then paste the new value straight away. (" + err.message + ")"
        : err.message;
    }
    render();
  },
  async resume() {
    S.busy = "resume"; render();
    try {
      const data = await api("/api/session/resume");
      S.busy = "";
      await afterSignIn(data);
    } catch (err) {
      S.busy = "";
      S.step = 0;
      S.signin.note = "Your saved sign-in for " + S.server.saved_email + " no longer works. Sign in again.";
      S.signin.forgetSaved = true;
      S.signin.email = S.server.saved_email || "";
    }
    render();
  },
  switchAccount() {
    S.step = 0; S.error = null; S.signin.forgetSaved = true; S.signin.email = ""; render();
  },
  async refresh() {
    S.busy = "refresh"; render();
    try { const data = await api("/api/backups"); S.busy = ""; afterSignIn(data); } catch (err) { S.busy = ""; fail(err); }
    render();
  },
  toggleKey(id) { S.showKey[id] = !S.showKey[id]; render(); },
  pickKeyFile(id) { const input = document.getElementById("keyfile-" + id); if (input) input.click(); },
  async browse() {
    S.busy = "browse"; render();
    try {
      const r = await api("/api/pick-folder", { initial: S.dest });
      if (r.path) { S.dest = r.path; requestPlan(); }
    } catch (err) { S.error = err.message; }
    S.busy = ""; render();
  },
  dismissResume() { S.resumeDismissed = true; render(); },
  resumeDownload(id) {
    S.picked = { [id]: true };
    S.resumeDismissed = true;
    const b = S.backups.find((x) => x.id === id);
    if (b && needsKey(b) && !keyFormatOk(S.keys[id])) { render(); const k = document.getElementById("key-" + id); if (k) k.focus(); return; }
    act.start();
  },
  async start() {
    if (S.notify && "Notification" in window && Notification.permission === "default") {
      try { Notification.requestPermission(); } catch (e) { /* ignore */ }
    }
    const sel = selected();
    const keys = {};
    for (const b of sel) if (needsKey(b)) keys[b.id] = keyClean(S.keys[b.id]);
    S.busy = "start"; S.error = null; render();
    try {
      const job = await api("/api/jobs", {
        backups: sel.map((b) => b.id), destination: S.dest, decrypt: S.mode === "both",
        skipped: Object.keys(S.skip).filter((c) => S.skip[c]), keys, keep_awake: S.awake,
      });
      S.busy = "";
      S.signOut = "idle";
      S.verify = null;
      S.step = 2;
      onJob(job);
    } catch (err) { S.busy = ""; fail(err); }
    render();
  },
  async retry() {
    S.error = null;
    try { const job = await api("/api/jobs/retry"); S.step = 2; S.verify = null; onJob(job); } catch (err) { fail(err); }
    render();
  },
  async stop() { try { await api("/api/jobs/stop"); } catch (err) { fail(err); render(); } },
  signInAgain() { S.resumeAfterSignin = true; S.step = 0; S.signin.forgetSaved = true; S.signin.note = "Sign in again to continue the download."; render(); },
  reenterKey(id) {
    S.picked = { [id]: true }; S.mode = "both"; S.keys[id] = ""; S.step = 1; requestPlan(); render();
    const k = document.getElementById("key-" + id); if (k) k.focus();
  },
  async open(id, el) {
    try { const r = await api("/api/open", { backup: id, what: el.dataset.what }); if (!r.opened) { S.error = "Couldn’t open " + r.path; render(); } }
    catch (err) { fail(err); render(); }
  },
  async verify(id) { try { S.verify = await api("/api/verify", { backup: id }); } catch (err) { fail(err); } render(); },
  another() { S.step = S.email ? 1 : 0; S.plan = null; S.error = null; if (S.email) requestPlan(); render(); },
  askSignOut() { S.signOut = "confirm"; render(); const b = $("#so-cancel"); if (b) b.focus(); },
  cancelSignOut() { S.signOut = "idle"; render(); },
  async doSignOut() {
    try {
      const r = await api("/api/signout");
      S.server.devices_url = r.devices_url;
      S.signOut = "done"; S.email = null; S.backups = []; S.server.saved_email = null;
    } catch (err) { fail(err); }
    render();
  },
  askQuit() { S.quit = "confirm"; render(); const b = $("#quit-no"); if (b) b.focus(); },
  cancelQuit() { S.quit = "idle"; render(); },
  async doQuit() {
    try { await api("/api/quit"); } catch (e) { /* the server is going away */ }
    S.quit = "done"; if (events) events.close(); render();
  },
};

const bind = {
  email(el) { S.signin.email = el.value; render(); },
  token(el) { S.signin.token = el.value; S.error = null; render(); },
  remember(el) { S.signin.remember = el.checked; },
  pick(el) { S.picked[el.dataset.arg] = el.checked; render(); },
  part(el) { S.skip[el.dataset.arg] = !el.checked; render(); },
  mode(el) { S.mode = el.value; render(); },
  key(el) {
    const id = el.dataset.arg, before = keyFormatOk(S.keys[id]);
    S.keys[id] = el.value;
    if (keyFormatOk(el.value) || before) requestPlan(300);
    render();
  },
  keyfile(el) {
    const file = el.files && el.files[0];
    if (!file) return;
    const id = el.dataset.arg;
    const reader = new FileReader();
    reader.onload = () => { S.keys[id] = keyClean(String(reader.result)); requestPlan(); render(); };
    reader.readAsText(file.slice(0, 4096));
  },
  dest(el) { S.dest = el.value; requestPlan(600); },
  async awake(el) {
    S.awake = el.checked;
    try { await api("/api/jobs/keep-awake", { on: S.awake }); } catch (e) { /* job may have ended */ }
  },
  notify(el) {
    S.notify = el.checked;
    if (S.notify && "Notification" in window && Notification.permission === "default") {
      Notification.requestPermission().then(render);
    }
    render();
  },
};

document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-act]");
  if (!el || el.disabled) return;
  const fn = act[el.dataset.act];
  if (fn) { e.preventDefault(); fn(el.dataset.arg, el, e); }
});
for (const type of ["input", "change"]) {
  document.addEventListener(type, (e) => {
    const el = e.target;
    if (!el.dataset || !el.dataset.bind) return;
    const isText = el.type === "text" || el.type === "password" || el.type === "email";
    if (isText ? type !== "input" : type !== "change") return;
    const fn = bind[el.dataset.bind];
    if (fn) fn(el);
  });
}

// -- start ------------------------------------------------------------------------------------

async function boot() {
  try {
    const res = await fetch("/api/state", { credentials: "same-origin" });
    S.server = await res.json();
  } catch (e) {
    $("#app").innerHTML = '<p class="booting">Can’t reach wabdd. Is it still running?</p>';
    return;
  }
  S.dest = S.server.destination || "";
  S.booted = true;
  S.signin.email = S.server.saved_email || "";
  const job = S.server.job;
  if (S.server.verify) S.verify = S.server.verify;
  if (S.server.signed_in) {
    S.email = S.server.email;
    S.backups = S.server.backups || [];
    S.step = 1;
    if (S.backups.length) S.picked = { [S.backups[0].id]: true };
    requestPlan();
  }
  if (job) {
    S.job = job;
    S.mode = job.params.decrypt ? "both" : "download";
    S.step = job.state === "running" ? (job.phase === "decrypt" ? 3 : 2) : job.state === "done" ? 4 : 2;
  }
  connect();
  if (!S.server.signed_in && S.server.saved_email && !job) {
    await act.resume();
  }
  render();
}

boot();
