export function VerifyPage() {
  // tokenはURLフラグメント(#token=)から読む（サーバーに送られない）
  return (
    <html lang="ja">
      <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width,initial-scale=1" />
        <title>PoW 認証</title>
        <meta http-equiv="Cache-Control" content="no-store" />
        <link rel="stylesheet" href="/verify.css" />
      </head>
      <body>
        <main class="page">
          <header class="header">
            <h1>PoW 認証</h1>
            <span id="ttl" class="mono muted">-</span>
          </header>

          <section class="action-section">
            <p class="lead">
              ブラウザで短い計算を完了すると、Discord のロールが自動で付与されます。
            </p>
            <div class="action-row">
              <button id="start" type="button" class="btn">
                計算を開始
              </button>
              <span id="status" class="status muted" role="status" aria-live="polite">
                待機中
              </span>
            </div>
            <p id="hint" class="hint muted" hidden></p>
          </section>

          <dl class="specs">
            <div>
              <dt>経過時間</dt>
              <dd id="spec-elapsed" class="mono">
                -
              </dd>
            </div>
            <div>
              <dt>難易度</dt>
              <dd id="spec-diff" class="mono">
                -
              </dd>
            </div>
            <div>
              <dt>並列数</dt>
              <dd id="spec-workers" class="mono">
                -
              </dd>
            </div>
            <div>
              <dt>Nonce</dt>
              <dd id="spec-nonce" class="mono">
                -
              </dd>
            </div>
          </dl>

          <section class="log-section">
            <div class="log-label">実行ログ</div>
            <pre id="detail" class="log mono">
              -
            </pre>
          </section>
        </main>
        <script src="/verify.js" defer></script>
      </body>
    </html>
  );
}

export function verifyPageHtml(): string {
  return `<!doctype html>\n${String(<VerifyPage />)}`;
}

export function verifyPageCss(): string {
  return `*,*::before,*::after{box-sizing:border-box}
body{
  margin:0;
  background:#fff;
  color:#111;
  font-family:"Hiragino Sans","Yu Gothic","BIZ UDPGothic",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  line-height:1.65;
  -webkit-font-smoothing:antialiased;
}
.mono{
  font-family:"SF Mono","Menlo","Consolas","Hiragino Sans",ui-monospace,monospace;
  font-variant-numeric:tabular-nums;
}
.page{
  max-width:608px;
  margin:0 auto;
  padding:44px 24px 56px;
}
.header{
  display:flex;
  align-items:baseline;
  justify-content:space-between;
  gap:12px;
  padding-bottom:16px;
  border-bottom:1px solid #e5e5e5;
}
h1{
  margin:0;
  font-family:"SF Mono","Menlo","Consolas","Hiragino Sans",ui-monospace,monospace;
  font-size:21px;
  font-weight:700;
  letter-spacing:-0.01em;
  color:#111;
}
.action-section{
  padding:24px 0;
  border-bottom:1px solid #e5e5e5;
}
.lead{
  margin:0 0 18px;
  font-size:14px;
  color:#404040;
}
.action-row{
  display:flex;
  flex-wrap:wrap;
  align-items:center;
  gap:12px 16px;
}
.btn{
  display:inline-flex;
  align-items:center;
  justify-content:center;
  min-height:44px;
  padding:0 22px;
  font-family:inherit;
  font-size:14px;
  font-weight:600;
  color:#111;
  background:#fff;
  border:1.5px solid #111;
  border-radius:4px;
  cursor:pointer;
  user-select:none;
  transition:background-color .14s ease,color .14s ease,border-color .14s ease,transform .06s ease;
}
.btn:hover:not(:disabled){
  background:#111;
  color:#fff;
}
.btn:active:not(:disabled){
  transform:translateY(1px);
}
.btn:focus-visible{
  outline:2px solid #111;
  outline-offset:2px;
}
.btn:disabled{
  opacity:.48;
  cursor:not-allowed;
}
.btn.btn-done{
  background:#f5f5f5;
  color:#15803d;
  border:1px solid #d4d4d4;
  opacity:1;
  cursor:default;
}
.btn.btn-error{
  background:#b91c1c;
  color:#fff;
  border-color:#b91c1c;
}
.btn.btn-error:hover:not(:disabled){
  background:#991b1b;
  border-color:#991b1b;
}
.status{
  font-size:13px;
}
.hint{
  margin:12px 0 0;
  font-size:12.5px;
}
.muted{color:#525252}
.ok{color:#15803d;font-weight:600}
.ng{color:#b91c1c;font-weight:600}
.specs{
  display:grid;
  grid-template-columns:repeat(4,minmax(0,1fr));
  gap:16px;
  margin:0;
  padding:18px 0;
  border-bottom:1px solid #e5e5e5;
}
.specs dt{
  font-family:"SF Mono","Menlo","Consolas","Hiragino Sans",ui-monospace,monospace;
  font-size:12px;
  color:#737373;
}
.specs dd{
  margin:4px 0 0;
  font-size:14px;
  color:#111;
}
.log-section{
  padding-top:18px;
}
.log-label{
  font-family:"SF Mono","Menlo","Consolas","Hiragino Sans",ui-monospace,monospace;
  font-size:12px;
  color:#737373;
  margin-bottom:8px;
}
.log{
  margin:0;
  padding:12px 14px;
  background:#fafafa;
  border:1px solid #e5e5e5;
  border-radius:4px;
  font-size:12px;
  line-height:1.75;
  color:#404040;
  white-space:pre-wrap;
  word-break:break-all;
}
@media (max-width:560px){
  .page{padding:24px 18px 40px}
  .action-row{flex-direction:column;align-items:stretch}
  .btn{width:100%}
  .specs{grid-template-columns:repeat(2,minmax(0,1fr))}
}`;
}

export function verifyPageJs(): string {
  return `const startBtn = document.getElementById("start");
const statusEl = document.getElementById("status");
const ttlEl = document.getElementById("ttl");
const hintEl = document.getElementById("hint");
const specElapsedEl = document.getElementById("spec-elapsed");
const specDiffEl = document.getElementById("spec-diff");
const specWorkersEl = document.getElementById("spec-workers");
const specNonceEl = document.getElementById("spec-nonce");
const detailEl = document.getElementById("detail");

const SUBMIT_TIMEOUT_MS = 30000;
const workerCount = Math.max(1, Math.min(navigator.hardwareConcurrency || 2, 8));

const logs = [];
let activeWorkers = [];
let cachedSolution = null;
let completed = false;
let busy = false;
let ttlTimer = null;

function setStatus(text, cls) {
  statusEl.textContent = text;
  statusEl.className = "status " + (cls || "muted");
}

function setHint(text) {
  if (!text) {
    hintEl.hidden = true;
    hintEl.textContent = "";
  } else {
    hintEl.hidden = false;
    hintEl.textContent = text;
  }
}

function pushLog(key, value) {
  const padded = (key + "         ").slice(0, 10);
  logs.push(padded + value);
  detailEl.textContent = logs.join("\\n");
}

function replaceLastLog(prefix, key, value) {
  const padded = (key + "         ").slice(0, 10);
  const line = padded + value;
  if (logs.length > 0 && logs[logs.length - 1].startsWith(prefix)) {
    logs[logs.length - 1] = line;
  } else {
    logs.push(line);
  }
  detailEl.textContent = logs.join("\\n");
}

function getTokenFromHash() {
  const h = location.hash || "";
  const m = h.match(/[#&]token=([^&]+)/);
  if (!m) return null;
  try {
    return decodeURIComponent(m[1]);
  } catch {
    return "";
  }
}

function parseTokenParts(tok) {
  const parts = tok.split(".");
  if (parts.length !== 9 || parts[0] !== "pow" || parts[1] !== "v1") return null;
  if (parts.slice(2).some((part) => !part)) return null;
  return {
    guildId: parts[3],
    userId: parts[4],
    roleId: parts[5],
    exp: Number(parts[6]),
    diff: Number(parts[7]),
  };
}

function formatRemaining(sec) {
  const s = Math.max(0, Math.floor(sec));
  const mm = String(Math.floor(s / 60)).padStart(2, "0");
  const ss = String(s % 60).padStart(2, "0");
  return mm + ":" + ss;
}

function stopAllWorkers() {
  for (const w of activeWorkers) {
    try {
      w.postMessage({ type: "stop" });
      w.terminate();
    } catch {}
  }
  activeWorkers = [];
}

window.addEventListener("pagehide", stopAllWorkers);

const tokenRaw = getTokenFromHash();
const token = (tokenRaw || "").trim();
const parsed = token ? parseTokenParts(token) : null;
const diff = parsed ? parsed.diff : NaN;
const exp = parsed ? parsed.exp : NaN;
const submitUserId = parsed ? String(parsed.userId || "").trim() : "";
const submitGuildId = parsed ? String(parsed.guildId || "").trim() : "";

function isExpired() {
  return Number.isFinite(exp) && Math.floor(Date.now() / 1000) >= exp;
}

function updateTtl() {
  if (!Number.isFinite(exp)) return;
  const rem = exp - Math.floor(Date.now() / 1000);
  if (rem <= 0) {
    ttlEl.textContent = "期限切れ";
    ttlEl.className = "mono ng";
    if (!completed) {
      stopAllWorkers();
      busy = false;
      startBtn.disabled = true;
      startBtn.className = "btn";
      setStatus("トークンの有効期限が切れました。", "ng");
      setHint("Discord の認証ボタンまたは /pow からリンクを再発行してください。");
    }
    if (ttlTimer) {
      clearInterval(ttlTimer);
      ttlTimer = null;
    }
    return;
  }
  ttlEl.textContent = "残り " + formatRemaining(rem);
  ttlEl.className = "mono muted";
}

if (!token) {
  setStatus("URL が不正です（token なし）", "ng");
  setHint("Discord の認証ボタンまたは /pow から開き直してください。");
  startBtn.disabled = true;
  ttlEl.textContent = "-";
  pushLog("error", "token missing in URL fragment");
} else if (
  !parsed ||
  !submitUserId ||
  !submitGuildId ||
  !Number.isFinite(diff) ||
  !Number.isFinite(exp)
) {
  setStatus("token 形式が不正です", "ng");
  setHint("Discord の認証ボタンまたは /pow からやり直してください。");
  startBtn.disabled = true;
  ttlEl.textContent = "-";
  pushLog("error", "malformed token");
} else if (typeof Worker === "undefined" || !globalThis.crypto || !crypto.subtle) {
  setStatus("このブラウザ環境では計算を実行できません", "ng");
  setHint("HTTPS 環境の最新ブラウザで開き直してください。");
  startBtn.disabled = true;
  pushLog("error", "Web Worker or Web Crypto unavailable");
} else {
  specDiffEl.textContent = diff + " bit";
  specWorkersEl.textContent = workerCount + " workers";
  pushLog("token", "ok (diff=" + diff + ")");
  pushLog("workers", "ready (" + workerCount + " threads)");
  updateTtl();
  if (!isExpired()) {
    ttlTimer = setInterval(updateTtl, 1000);
  }
}

async function submitSolution(solution) {
  if (isExpired()) {
    updateTtl();
    return;
  }

  busy = true;
  startBtn.disabled = true;
  startBtn.className = "btn";
  startBtn.textContent = "送信中…";
  setStatus("ロールを付与しています…", "muted");
  setHint("");
  pushLog("submit", "POST /api/submit");

  let r;
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), SUBMIT_TIMEOUT_MS);
    try {
      r = await fetch("/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          token,
          nonce: String(solution.nonce).trim(),
          user_id: submitUserId,
          guild_id: submitGuildId,
        }),
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timeoutId);
    }
  } catch (error) {
    busy = false;
    const isTimeout = error && error.name === "AbortError";
    setStatus(isTimeout ? "通信がタイムアウトしました。再送信してください。" : "通信に失敗しました。再送信してください。", "ng");
    setHint("計算済みの結果を保持しているため、再計算なしで再送信できます。");
    pushLog("error", isTimeout ? "request timeout (30s)" : "network error");
    startBtn.disabled = false;
    startBtn.className = "btn btn-error";
    startBtn.textContent = "再送信する";
    return;
  }

  const j = await r.json().catch(() => null);
  if (!r.ok || !j || !j.ok) {
    busy = false;
    const msg = j && (j.error || j.msg) ? j.error || j.msg : "HTTP " + r.status;
    setStatus("失敗: " + msg, "ng");
    pushLog("error", "HTTP " + r.status + " " + msg);

    if (r.status === 409) {
      cachedSolution = null;
      startBtn.disabled = true;
      startBtn.className = "btn";
      startBtn.textContent = "使用済み";
      setHint("すでに処理済みか処理中です。Discord のロールを確認するか、リンクを再発行してください。");
      return;
    }

    if (r.status === 500) {
      setHint("サーバー側の設定エラーの可能性があります。改善しない場合は管理者に連絡してください。");
    } else if (cachedSolution) {
      setHint("計算済みの結果を保持しているため、再計算なしで再送信できます。");
    }

    startBtn.disabled = false;
    startBtn.className = "btn btn-error";
    startBtn.textContent = cachedSolution ? "再送信する" : "もう一度試す";
    return;
  }

  busy = false;
  completed = true;
  if (ttlTimer) {
    clearInterval(ttlTimer);
    ttlTimer = null;
  }
  ttlEl.textContent = "完了";
  ttlEl.className = "mono ok";
  startBtn.disabled = true;
  startBtn.className = "btn btn-done";
  startBtn.textContent = "✓ 認証完了";
  setStatus("認証完了。このタブを閉じて Discord に戻れます。", "ok");
  setHint("");
  pushLog("result", "200 ok (role granted)");
}

function solvePow() {
  return new Promise((resolve, reject) => {
    const startedAll = Date.now();
    const hashesByWorker = new Array(workerCount).fill(0);
    let settled = false;

    pushLog("search", "running (" + workerCount + " threads)");

    for (let i = 0; i < workerCount; i++) {
      const w = new Worker("/verify-worker.js");
      activeWorkers.push(w);

      w.onmessage = (ev) => {
        if (settled) return;
        const msg = ev.data;
        if (!msg) return;

        if (msg.type === "progress") {
          hashesByWorker[i] = msg.tried || 0;
          let totalHashes = 0;
          for (let k = 0; k < hashesByWorker.length; k++) totalHashes += hashesByWorker[k];
          const elapsedSec = ((Date.now() - startedAll) / 1000).toFixed(1);
          specElapsedEl.textContent = elapsedSec + "s";
          replaceLastLog("search", "search", elapsedSec + "s (" + totalHashes.toLocaleString() + " hashes)");
          return;
        }

        if (msg.type === "found") {
          settled = true;
          stopAllWorkers();
          const elapsedMs = Date.now() - startedAll;
          resolve({ nonce: msg.nonce, elapsedMs });
          return;
        }

        if (msg.type === "error") {
          settled = true;
          stopAllWorkers();
          reject(new Error(msg.message || "worker error"));
        }
      };

      w.onerror = (err) => {
        if (settled) return;
        settled = true;
        stopAllWorkers();
        reject(new Error(err.message || "worker crashed"));
      };

      w.postMessage({ type: "start", token, diff, start: i, step: workerCount });
    }
  });
}

startBtn.onclick = async () => {
  if (busy || completed || isExpired()) return;

  if (cachedSolution) {
    await submitSolution(cachedSolution);
    return;
  }

  busy = true;
  startBtn.disabled = true;
  startBtn.className = "btn";
  startBtn.textContent = "計算中…";
  setStatus("計算中（このタブを閉じないでください）", "muted");
  setHint("");
  specElapsedEl.textContent = "0.0s";
  specNonceEl.textContent = "-";

  try {
    const solution = await solvePow();
    cachedSolution = solution;
    const sec = (solution.elapsedMs / 1000).toFixed(1);
    specElapsedEl.textContent = sec + "s";
    specNonceEl.textContent = String(solution.nonce);
    pushLog("nonce", solution.nonce + " (" + sec + "s)");
    await submitSolution(solution);
  } catch (err) {
    busy = false;
    setStatus("計算中にエラーが発生しました。", "ng");
    pushLog("error", err instanceof Error ? err.message : String(err));
    startBtn.disabled = false;
    startBtn.className = "btn btn-error";
    startBtn.textContent = "もう一度試す";
  }
};`;
}

export function verifyWorkerJs(): string {
  return `function hasLeadingZeroBits(bytes, zeroBits) {
  let bits = zeroBits;
  for (let i = 0; i < bytes.length; i++) {
    if (bits <= 0) return true;
    const b = bytes[i];
    if (bits >= 8) {
      if (b !== 0) return false;
      bits -= 8;
    } else {
      const mask = 0xff << (8 - bits);
      return (b & mask) === 0;
    }
  }
  return bits <= 0;
}

const enc = new TextEncoder();
let stop = false;

self.onmessage = async (e) => {
  const data = e.data;
  if (!data || data.type === "stop") {
    stop = true;
    return;
  }
  if (data.type !== "start") return;

  if (!self.crypto || !self.crypto.subtle) {
    self.postMessage({ type: "error", message: "Web Crypto API unavailable" });
    return;
  }

  stop = false;
  const { token, diff, start, step } = data;
  const prefix = token + ".";
  let nonce = start;
  let tried = 0;
  const started = Date.now();

  try {
    while (!stop) {
      const digest = await crypto.subtle.digest("SHA-256", enc.encode(prefix + nonce));
      tried += 1;
      if (hasLeadingZeroBits(new Uint8Array(digest), diff)) {
        self.postMessage({ type: "found", nonce, tried, ms: Date.now() - started });
        return;
      }
      if (tried % 5000 === 0) {
        self.postMessage({ type: "progress", tried, ms: Date.now() - started });
      }
      nonce += step;
    }
  } catch (err) {
    self.postMessage({
      type: "error",
      message: err instanceof Error ? err.message : String(err),
    });
  }
};`;
}
