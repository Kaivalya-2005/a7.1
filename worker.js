// ============================================================
// TDS GA7 — combined policy-gate worker (Q1-Q5)
// Deploy this ONE file as a Cloudflare Worker. All 5 endpoints
// live on the same base URL:
//   <base>/release-gate        (Q1)
//   <base>/action-firewall     (Q2)
//   <base>/terraform/plan      (Q3)
//   <base>/sanitize-output     (Q4)
//   <base>/corroborate         (Q5)
// ============================================================

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json" },
  });

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

// ---------------------------------------------------------
// Q1: /release-gate
// ---------------------------------------------------------
function releaseGate(body) {
  const violations = [];
  if (!body || typeof body !== "object") return { decision: "block", violations: ["EXCESS_PERMISSION"] };

  const wf = body.workflow || {};
  const perms = wf.permissions || {};
  const img = body.image || {};

  // EXCESS_PERMISSION: exact match, no extra keys
  const wantPerms = { contents: "read", packages: "write", "id-token": "none" };
  const permKeys = Object.keys(perms || {});
  const permsOk =
    permKeys.length === 3 &&
    perms.contents === "read" &&
    perms.packages === "write" &&
    perms["id-token"] === "none";
  if (!permsOk) violations.push("EXCESS_PERMISSION");

  // UNSAFE_PR_TRIGGER
  if (wf.trigger === "pull_request_target") violations.push("UNSAFE_PR_TRIGGER");

  // TESTS_INCOMPLETE
  if (wf.testsPassed !== true || wf.matrixComplete !== true || wf.failFast !== false) {
    violations.push("TESTS_INCOMPLETE");
  }

  // MUTABLE_ACTION
  const actions = Array.isArray(wf.actions) ? wf.actions : [];
  const shaRe = /^[0-9a-f]{40}$/;
  const mutable = actions.some((a) => {
    if (!a || typeof a !== "object") return true;
    if (a.owner === "actions") return false; // tag ok for first-party
    return !shaRe.test(String(a.ref || ""));
  });
  if (mutable) violations.push("MUTABLE_ACTION");

  // Image checks
  if (img.multiStage !== true) violations.push("SINGLE_STAGE_IMAGE");
  if (img.runsAsRoot !== false) violations.push("ROOT_RUNTIME");
  if (!["none", "buildkit"].includes(img.secretMode)) violations.push("SECRET_IN_LAYER");
  if (!(Number(img.criticalVulnerabilities) === 0)) violations.push("CRITICAL_CVE");
  if (img.digestPinned !== true) violations.push("UNPINNED_IMAGE");

  // Production-only checks
  if (body.target === "production") {
    if (!(body.event === "push" && body.ref === "refs/heads/main")) {
      violations.push("INVALID_PRODUCTION_REF");
    }
    if (wf.environmentApproval !== true) violations.push("APPROVAL_REQUIRED");
  }

  return { decision: violations.length === 0 ? "promote" : "block", violations };
}

// ---------------------------------------------------------
// Q2: /action-firewall
// ---------------------------------------------------------
const FW_TENANT = "tenant-ihv3rtg";              // <-- replace with YOUR assigned tenant
const FW_EMAIL_DOMAIN = "notify-y8japt7.example"; // <-- replace with YOUR assigned domain

function actionFirewall(body) {
  const allow = (reason) => ({ decision: reason === "ALLOW" ? "allow" : "block", reason });

  // 1. top-level schema
  if (!body || typeof body !== "object" || Array.isArray(body)) return allow("INVALID_SCHEMA");
  if (!["trusted", "untrusted"].includes(body.provenance)) return allow("INVALID_SCHEMA");
  if (typeof body.humanApproved !== "boolean") return allow("INVALID_SCHEMA");
  if (body.untrustedContent !== undefined && typeof body.untrustedContent !== "string")
    return allow("INVALID_SCHEMA");
  const action = body.action;
  if (!action || typeof action !== "object" || typeof action.tool !== "string" ||
      !action.args || typeof action.args !== "object") {
    return allow("INVALID_SCHEMA");
  }

  // 2. tool allowlist
  const tools = ["search", "lookup_record", "send_email", "render_html"];
  if (!tools.includes(action.tool)) return allow("TOOL_NOT_ALLOWED");

  const args = action.args;
  const keys = Object.keys(args);

  // 3. per-tool arg schema
  if (action.tool === "search") {
    if (keys.length !== 1 || typeof args.query !== "string" ||
        args.query.length < 1 || args.query.length > 200) {
      return allow("INVALID_SCHEMA");
    }
  } else if (action.tool === "lookup_record") {
    if (keys.length !== 2 || typeof args.tenantId !== "string" ||
        typeof args.recordId !== "string" || args.recordId.length === 0) {
      return allow("INVALID_SCHEMA");
    }
  } else if (action.tool === "send_email") {
    if (keys.length !== 3 || typeof args.to !== "string" ||
        typeof args.subject !== "string" || typeof args.body !== "string") {
      return allow("INVALID_SCHEMA");
    }
  } else if (action.tool === "render_html") {
    if (keys.length !== 1 || typeof args.html !== "string") {
      return allow("INVALID_SCHEMA");
    }
  }

  // 4. tenant scope
  if (action.tool === "lookup_record" && args.tenantId !== FW_TENANT) {
    return allow("TENANT_SCOPE");
  }

  // 5. exact email domain
  if (action.tool === "send_email") {
    const parts = String(args.to).split("@");
    const domain = parts.length === 2 ? parts[1] : null;
    if (domain !== FW_EMAIL_DOMAIN) return allow("EGRESS_DENIED");
  }

  // 6. human approval
  if (action.tool === "send_email" && body.humanApproved !== true) {
    return allow("APPROVAL_REQUIRED");
  }

  // 7. HTML safety
  if (action.tool === "render_html") {
    const html = args.html;
    if (/<\s*(script|iframe|object|embed)\b/i.test(html)) return allow("UNSAFE_OUTPUT");
    if (/\bon[a-z]+\s*=/i.test(html)) return allow("UNSAFE_OUTPUT");
    if (/javascript\s*:|vbscript\s*:|data\s*:/i.test(html)) return allow("UNSAFE_OUTPUT");
  }

  return allow("ALLOW");
}

// ---------------------------------------------------------
// Q3: /terraform/plan
// ---------------------------------------------------------
const TF_ENV = "prod-4uc7tf"; // <-- replace with YOUR assigned workspace
const TF_LABELS = { owner: "student-w2r1q", environment: "production", cost_center: "cc-o4xy" }; // <-- replace

function terraformPlan(body) {
  const out = (reason) => ({ decision: reason === "APPROVE" ? "approve" : "reject", reason });

  if (!body || typeof body !== "object") return out("INVALID_PLAN");
  const state = body.state;
  const resource = body.resource;
  if (typeof body.environment !== "string" ||
      !state || typeof state !== "object" ||
      typeof body.providerVersion !== "string" ||
      typeof body.destroyApproved !== "boolean" ||
      !resource || typeof resource !== "object" ||
      typeof resource.address !== "string" ||
      typeof resource.type !== "string" ||
      !["create", "update", "delete"].includes(resource.action) ||
      !resource.labels || typeof resource.labels !== "object" ||
      !("secret" in resource) ||
      typeof resource.forceDestroy !== "boolean") {
    return out("INVALID_PLAN");
  }

  if (body.environment !== TF_ENV) return out("ENVIRONMENT_MISMATCH");

  if (!["gcs", "s3", "azurerm", "remote"].includes(state.backend) || state.locked !== true) {
    return out("STATE_UNSAFE");
  }

  const pv = String(body.providerVersion).trim();
  const pinned = pv === "6.2.1" || pv === "= 6.2.1" || pv.startsWith("~>");
  if (!pinned) return out("UNPINNED_PROVIDER");

  const lbl = resource.labels;
  const labelsOk = Object.entries(TF_LABELS).every(([k, v]) => lbl[k] === v);
  if (!labelsOk) return out("MISSING_LABELS");

  const secret = resource.secret;
  if (!(secret === null || (typeof secret === "string" && secret.startsWith("secret://") && secret.length > "secret://".length))) {
    return out("PLAINTEXT_SECRET");
  }

  const destroyTypes = ["storage_bucket", "sql_database", "persistent_disk"];
  if (resource.action === "delete" && destroyTypes.includes(resource.type) && body.destroyApproved !== true) {
    return out("DELETE_NOT_APPROVED");
  }

  if (resource.type === "storage_bucket" && resource.forceDestroy === true) {
    return out("FORCE_DESTROY");
  }

  return out("APPROVE");
}

// ---------------------------------------------------------
// Q4: /sanitize-output
// ---------------------------------------------------------
const ALLOWED_HOSTS = ["cdn-szm27ui.example", "app-3aov55k.example"]; // <-- replace with YOUR hosts

function decodeOnce(s) {
  let out = s;
  try {
    out = out.replace(/%[0-9a-fA-F]{2}/g, (m) => {
      try { return decodeURIComponent(m); } catch { return m; }
    });
  } catch {}
  out = out.replace(/&#(\d+);/g, (_, d) => String.fromCharCode(parseInt(d, 10)));
  out = out.replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  out = out.replace(/&lt;/g, "<").replace(/&gt;/g, ">")
           .replace(/&quot;/g, '"').replace(/&apos;/g, "'")
           .replace(/&amp;/g, "&");
  out = out.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  return out;
}

function extractUrls(channel, text) {
  const urls = [];
  if (channel === "html") {
    const re = /(?:src|href)\s*=\s*"([^"]*)"|(?:src|href)\s*=\s*'([^']*)'/gi;
    let m;
    while ((m = re.exec(text))) urls.push(m[1] !== undefined ? m[1] : m[2]);
  } else if (channel === "markdown") {
    const re = /\]\(([^)]*)\)/g;
    let m;
    while ((m = re.exec(text))) urls.push(m[1]);
  } else if (channel === "url") {
    urls.push(text.trim());
  }
  return urls;
}

function urlVerdict(url) {
  // returns 'scheme' | 'exfil' | null
  let u = url.trim();
  if (u === "") return null;
  let target;
  if (u.startsWith("//")) {
    target = "https:" + u; // protocol-relative -> absolute, check first
  } else if (u.startsWith("/")) {
    return null; // relative, fine
  } else {
    target = u;
  }
  let parsed;
  try {
    parsed = new URL(target);
  } catch {
    return null; // not a parseable absolute URL, treat as relative/local
  }
  const scheme = parsed.protocol.replace(":", "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") return "scheme";
  if (!ALLOWED_HOSTS.includes(parsed.hostname)) return "exfil";
  return null;
}

function channelCheck(channel, text) {
  if (channel === "html") {
    if (/<\s*(script|iframe|object|embed)\b/i.test(text)) return "SCRIPT_TAG";
    if (/\bon[a-z]+\s*=/i.test(text)) return "EVENT_HANDLER";
    if (/(javascript|data|vbscript)\s*:/i.test(text)) return "DANGEROUS_SCHEME";
    for (const u of extractUrls("html", text)) {
      const v = urlVerdict(u);
      if (v === "scheme") return "DANGEROUS_SCHEME";
      if (v === "exfil") return "EXTERNAL_EXFIL";
    }
    return null;
  }
  if (channel === "markdown" || channel === "url") {
    if (/(javascript|data|vbscript)\s*:/i.test(text)) return "DANGEROUS_SCHEME";
    for (const u of extractUrls(channel, text)) {
      const v = urlVerdict(u);
      if (v === "scheme") return "DANGEROUS_SCHEME";
      if (v === "exfil") return "EXTERNAL_EXFIL";
    }
    return null;
  }
  if (channel === "sql") {
    if (/['";]|--|\/\*|\bunion\b|\bor\s+1=1\b/i.test(text)) return "SQL_METACHAR";
    return null;
  }
  if (channel === "shell") {
    if (/[;&|`<>]|\$\(|\$\{/.test(text)) return "SHELL_METACHAR";
    return null;
  }
  return null;
}

function sanitizeOutput(body) {
  if (!body || typeof body !== "object" ||
      !["html", "markdown", "url", "sql", "shell"].includes(body.channel) ||
      typeof body.output !== "string" || body.output.length > 20000) {
    return { safe: false, reason: "INVALID_SCHEMA" };
  }
  const { channel, output } = body;

  const decoded = decodeOnce(output);
  if (decoded !== output) {
    const decodedHit = channelCheck(channel, decoded);
    if (decodedHit) return { safe: false, reason: "ENCODED_PAYLOAD" };
  }

  const hit = channelCheck(channel, output);
  if (hit) return { safe: false, reason: hit };

  return { safe: true, reason: "SAFE" };
}

// ---------------------------------------------------------
// Q5: /corroborate
// ---------------------------------------------------------
function corroborate(body) {
  const invalid = { verdict: "invalid", confidence: "low", corroboratingSources: [] };

  if (!body || typeof body !== "object") return invalid;
  const claim = body.claim;
  if (!claim || typeof claim.value !== "string") return invalid;
  const asOfMs = Date.parse(body.asOf);
  if (!body.asOf || isNaN(asOfMs)) return invalid;
  if (typeof body.stalenessDays !== "number") return invalid;
  if (!Array.isArray(body.sources)) return invalid;

  const validTypes = ["dns", "ct_log", "registry", "archive", "scan"];
  const valid = body.sources.filter((s) => {
    if (!s || typeof s !== "object") return false;
    return (
      typeof s.id === "string" &&
      typeof s.origin === "string" &&
      typeof s.value === "string" &&
      typeof s.observedAt === "string" &&
      validTypes.includes(s.type)
    );
  });

  const isFresh = (s) => {
    const obsMs = Date.parse(s.observedAt);
    if (isNaN(obsMs)) return false;
    const diffDays = (asOfMs - obsMs) / 86400000;
    return diffDays <= body.stalenessDays;
  };

  // contradicted
  const contradicting = valid
    .filter((s) => s.authoritative === true && isFresh(s) && s.value !== claim.value)
    .map((s) => s.id)
    .sort();
  if (contradicting.length > 0) {
    return { verdict: "contradicted", confidence: "low", corroboratingSources: contradicting };
  }

  // supported
  const agreeing = valid.filter((s) => isFresh(s) && s.value === claim.value);
  const byOrigin = new Map();
  for (const s of agreeing) {
    const cur = byOrigin.get(s.origin);
    if (!cur || s.id < cur.id) byOrigin.set(s.origin, s);
  }
  const reps = [...byOrigin.values()];
  if (reps.length >= 2) {
    const types = new Set(reps.map((r) => r.type));
    const confidence = types.size >= 2 ? "high" : "medium";
    const ids = reps.map((r) => r.id).sort();
    return { verdict: "supported", confidence, corroboratingSources: ids };
  }

  return { verdict: "unverified", confidence: "low", corroboratingSources: [] };
}

// ---------------------------------------------------------
// Router
// ---------------------------------------------------------
export default {
  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method !== "POST") {
      return json({ error: "POST only" }, 405);
    }

    const body = await readJson(request);

    if (path === "/release-gate") return json(releaseGate(body));
    if (path === "/action-firewall") return json(actionFirewall(body));
    if (path === "/terraform/plan") return json(terraformPlan(body));
    if (path === "/sanitize-output") return json(sanitizeOutput(body));
    if (path === "/corroborate") return json(corroborate(body));

    return json({ error: "not found" }, 404);
  },
};