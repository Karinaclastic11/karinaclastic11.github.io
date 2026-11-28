// AI Prompt Secret & PII Redactor (100% client-side, zero network requests).
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);

  function passesLuhn(digits) {
    let sum = 0;
    let dbl = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let n = digits.charCodeAt(i) - 48;
      if (dbl) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      dbl = !dbl;
    }
    return sum % 10 === 0;
  }

  const SECRET_RULES = [
    {
      label: "PRIVATE_KEY",
      group: "secrets",
      re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    },
    {
      label: "DB_URI",
      group: "secrets",
      re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/@]+:[^@\s/]+@[^\s"']+/gi,
    },
    {
      label: "JWT",
      group: "secrets",
      re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    },
    {
      label: "ANTHROPIC_KEY",
      group: "secrets",
      re: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g,
    },
    {
      label: "OPENAI_KEY",
      group: "secrets",
      re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g,
    },
    {
      label: "GITHUB_TOKEN",
      group: "secrets",
      re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
    },
    {
      label: "AWS_KEY",
      group: "secrets",
      re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    },
    {
      label: "STRIPE_KEY",
      group: "secrets",
      re: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/g,
    },
    {
      label: "SLACK_TOKEN",
      group: "secrets",
      re: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
    },
    {
      label: "GOOGLE_API_KEY",
      group: "secrets",
      re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    },
    {
      label: "BEARER_TOKEN",
      group: "secrets",
      re: /(Authorization:\s*Bearer\s+)([A-Za-z0-9._~+/=-]{16,})/gi,
      keepPrefixGroup: true,
    },
    {
      label: "ENV_SECRET",
      group: "secrets",
      re: /((?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PASSWORD|PRIVATE_KEY|CLIENT_SECRET|WEBHOOK_SECRET)\s*[:=]\s*["']?)([^\s"'\r\n]{8,})/gi,
      keepPrefixGroup: true,
    },
  ];

  const PII_RULES = [
    {
      label: "EMAIL",
      group: "pii",
      re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    },
    {
      label: "PHONE",
      group: "pii",
      re: /(?:\+\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b/g,
    },
  ];

  const NET_RULES = [
    {
      label: "IPV4",
      group: "network",
      re: /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g,
    },
  ];

  const CARD_RULE = {
    label: "CARD",
    group: "cards",
    re: /\b(?:\d[ -]?){13,19}\b/g,
  };

  function redact(text, opts = {}) {
    const cfg = {
      secrets: opts.secrets !== false,
      pii: opts.pii !== false,
      network: opts.network !== false,
      cards: opts.cards !== false,
    };
    const seen = new Map();
    const counters = {};
    const breakdown = {};
    let total = 0;

    function tokenFor(label, value) {
      const key = `${label}\0${value}`;
      if (seen.has(key)) return seen.get(key);
      counters[label] = (counters[label] || 0) + 1;
      breakdown[label] = (breakdown[label] || 0) + 1;
      total += 1;
      const tok = `[${label}_${counters[label]}]`;
      seen.set(key, tok);
      return tok;
    }

    let out = String(text ?? "");
    const active = [
      ...(cfg.secrets ? SECRET_RULES : []),
      ...(cfg.pii ? PII_RULES : []),
      ...(cfg.network ? NET_RULES : []),
    ];

    for (const rule of active) {
      out = out.replace(rule.re, (...args) => {
        if (rule.keepPrefixGroup) {
          const prefix = args[1];
          const val = args[2];
          if (/^\[[A-Z0-9_]+_\d+\]$/.test(val)) return args[0];
          return prefix + tokenFor(rule.label, val);
        }
        const match = args[0];
        return tokenFor(rule.label, match);
      });
    }

    if (cfg.cards) {
      out = out.replace(CARD_RULE.re, (match) => {
        const digits = match.replace(/\D/g, "");
        if (digits.length < 13 || digits.length > 19 || !passesLuhn(digits)) return match;
        return tokenFor(CARD_RULE.label, digits);
      });
    }

    return { text: out, total, breakdown };
  }

  const SAMPLE = [
    "# Production log before pasting to ChatGPT or Claude",
    "2026-11-28T10:14:22Z ERROR auth-worker ip=198.51.100.42 user=alex.chen@acme-corp.dev",
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzQ0In0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    "OPENAI_API_KEY=sk-proj-9kL2mN8pQ4rS7tU1vW3xY5zA6bC8dE0fG2hJ4k",
    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
    "DATABASE_URL=postgres://admin:S3cr3tPass99@db.internal.local:5432/prod",
    "Phone: +1 (415) 555-0194",
  ].join("\n");

  function render() {
    const input = $("pii-in");
    const out = $("pii-out");
    const stats = $("pii-stats");
    if (!input || !out || !stats) return;
    if (!input.value) {
      out.value = "";
      stats.textContent = "";
      return;
    }
    const res = redact(input.value, {
      secrets: $("opt-secrets")?.checked !== false,
      pii: $("opt-pii")?.checked !== false,
      network: $("opt-net")?.checked !== false,
      cards: $("opt-cards")?.checked !== false,
    });
    out.value = res.text;
    const parts = Object.entries(res.breakdown).map(([k, v]) => `${v} ${k.toLowerCase()}`);
    stats.textContent = res.total
      ? `Scrubbed ${res.total} sensitive item${res.total === 1 ? "" : "s"} (${parts.join(", ")})`
      : "No secrets or PII detected";
  }

  if (typeof document !== "undefined" && $("pii-in")) {
    $("pii-in").addEventListener("input", render);
    ["opt-secrets", "opt-pii", "opt-net", "opt-cards"].forEach((id) => $(id)?.addEventListener("change", render));
    $("pii-sample")?.addEventListener("click", () => { $("pii-in").value = SAMPLE; render(); });
    $("pii-copy")?.addEventListener("click", async () => {
      const out = $("pii-out");
      if (!out?.value) return;
      try { await navigator.clipboard.writeText(out.value); $("pii-stats").textContent = "Copied redacted text ✓"; }
      catch { out.select(); document.execCommand("copy"); $("pii-stats").textContent = "Copied redacted text ✓"; }
    });
    $("pii-download")?.addEventListener("click", () => {
      const out = $("pii-out");
      if (!out?.value) return;
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([out.value + "\n"], { type: "text/plain;charset=utf-8" }));
      a.download = "redacted-prompt.txt";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    });
    $("pii-clear")?.addEventListener("click", () => { $("pii-in").value = ""; render(); });
  }

  window.LLRedact = redact;
})();
