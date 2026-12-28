export type DiagnosticArea =
  | "app"
  | "auth"
  | "database"
  | "rpc"
  | "workspace"
  | "offline"
  | "map"
  | "routing"
  | "notification"
  | "service_worker";

export type DiagnosticContext = Record<string, string | number | boolean | null | undefined>;

export type DiagnosticRecord = {
  id: string;
  area: DiagnosticArea;
  occurredAt: string;
  name: string;
  message: string;
  code?: string;
  status?: number;
  context: Record<string, string | number | boolean>;
};

const MAX_DIAGNOSTICS = 80;
const MAX_FINGERPRINTS = 160;
const MAX_MESSAGE = 240;
const DEDUPE_WINDOW_MS = 10_000;
const SAFE_CONTEXT_KEYS = new Set([
  "operation",
  "phase",
  "routeKind",
  "workspaceMode",
  "sourceKind",
  "status",
  "online",
  "component",
  "eventType",
  "httpStatus",
  "errorCode",
  "retryable",
  "release",
]);

const recent: DiagnosticRecord[] = [];
const lastFingerprints = new Map<string, { at: number; record: DiagnosticRecord }>();
let globalDiagnosticsInstalled = false;

function diagnosticId() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `FL-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  }
  return `FL-${Date.now().toString(36).toUpperCase()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;
}

export function sanitizeDiagnosticText(value: unknown) {
  let text = typeof value === "string" ? value : value instanceof Error ? value.message : String(value ?? "Unknown error");
  text = text
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [redacted]")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[token]")
    .replace(/([?&](?:code|token|token_hash|access_token|refresh_token|password|secret)=)[^&#\s]+/gi, "$1[redacted]")
    .replace(/\b[A-F0-9]{8}-[A-F0-9]{4}-[1-5][A-F0-9]{3}-[89AB][A-F0-9]{3}-[A-F0-9]{12}\b/gi, "[id]")
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, "[email]")
    .replace(/(?:\+?92|0)?3\d{2}[\s-]?\d{7}\b/g, "[phone]")
    .replace(/\b\d{11,16}\b/g, "[number]")
    .replace(/-?\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}/g, "[coordinates]")
    .replace(/https?:\/\/[^\s?#]+\?[^\s#]+/gi, match => match.split("?")[0] + "?[query-redacted]")
    .replace(/\b(?:password|secret|token|authorization|answer|response|beneficiary|phone|email|latitude|longitude)\s*[:=]\s*[^,;\s]+/gi, match => match.split(/[:=]/)[0] + "=[redacted]");
  return text.slice(0, MAX_MESSAGE) || "Unexpected error";
}

function errorDetails(error: unknown) {
  const candidate = error && typeof error === "object" ? error as Record<string, unknown> : {};
  const statusValue = candidate.status ?? candidate.statusCode;
  const status = typeof statusValue === "number" ? statusValue : typeof statusValue === "string" && /^\d{3}$/.test(statusValue) ? Number(statusValue) : undefined;
  const codeValue = candidate.code;
  return {
    name: sanitizeDiagnosticText(candidate.name || (error instanceof Error ? error.name : "Error")).slice(0, 60),
    message: sanitizeDiagnosticText(error instanceof Error ? error.message : candidate.message ?? error),
    code: typeof codeValue === "string" || typeof codeValue === "number" ? sanitizeDiagnosticText(codeValue).slice(0, 40) : undefined,
    status,
  };
}

function safeContext(context: DiagnosticContext = {}) {
  const result: Record<string, string | number | boolean> = {};
  for (const [key, value] of Object.entries(context)) {
    if (!SAFE_CONTEXT_KEYS.has(key) || value == null) continue;
    if (typeof value === "boolean" || typeof value === "number") result[key] = value;
    else result[key] = sanitizeDiagnosticText(value).slice(0, 80);
  }
  return result;
}

export function reportDiagnostic(area: DiagnosticArea, error: unknown, context: DiagnosticContext = {}) {
  const details = errorDetails(error);
  const safe = safeContext(context);
  const fingerprint = `${area}|${safe.operation || ""}|${details.code || ""}|${details.status || ""}|${details.message}`;
  const now = Date.now();
  const previous = lastFingerprints.get(fingerprint);
  if (previous && now - previous.at < DEDUPE_WINDOW_MS) return previous.record;

  const record: DiagnosticRecord = {
    id: diagnosticId(),
    area,
    occurredAt: new Date(now).toISOString(),
    name: details.name,
    message: details.message,
    ...(details.code ? { code: details.code } : {}),
    ...(details.status ? { status: details.status } : {}),
    context: safe,
  };
  recent.push(record);
  if (recent.length > MAX_DIAGNOSTICS) recent.splice(0, recent.length - MAX_DIAGNOSTICS);
  lastFingerprints.set(fingerprint, { at: now, record });
  for (const [key, value] of lastFingerprints) if (now - value.at > DEDUPE_WINDOW_MS) lastFingerprints.delete(key);
  while (lastFingerprints.size > MAX_FINGERPRINTS) lastFingerprints.delete(lastFingerprints.keys().next().value as string);

  // Never pass the raw Error/context to console or browser events; both can contain PII or credentials.
  if (typeof console !== "undefined") console.error("[FieldLance diagnostic]", record);
  if (typeof window !== "undefined") window.dispatchEvent(new CustomEvent("fieldlance:diagnostic", { detail: record }));
  return record;
}

export function readRecentDiagnostics() {
  return recent.map(item => ({ ...item, context: { ...item.context } }));
}

// Central friendly-error mapper. Every user-visible error must pass through
// here (or userFacingError below): deliberate domain messages written for
// users pass through unchanged, while Postgres/PostgREST/constraint/RLS
// internals are replaced with a plain, actionable message. The raw detail is
// kept in diagnostics/console only, never rendered.
const GENERIC_ERROR = "Something went wrong. Please try again, and contact support if it keeps happening.";

// Known domain errors whose server wording is already clear and actionable:
// quarantine holds, duplicate identity, out-of-area refusals, the FIN-03 mock
// wallet quarantine, and closure blockers. These pass through even when the
// error code was lost (wrapped or stored on-device).
const DOMAIN_MESSAGE_PATTERNS = [
  /quarantin/i,
  /FIN-03/,
  /duplicate/i,
  /already exists/i,
  /outside (this organization|your registered work area|the selected organization)/i,
  /operating areas?\b.*\b(choose|required|outside|not)/i,
  /closure blocked/i,
  /blocked by unresolved/i,
  /consent .*withdrawn/i,
  /not active on the server yet/i,
  /needs? attention/i,
];

// Postgres/PostgREST internals that must never reach the user.
const INTERNAL_MESSAGE_PATTERNS = [
  /duplicate key value/i,
  /violates .*constraint/i,
  /row-level security/i,
  /relation .* does not exist/i,
  /function .* does not exist/i,
  /column .* does not exist/i,
  /invalid input syntax/i,
  /null value in column/i,
  /permission denied for/i,
  /schema cache/i,
  /could not find the (table|function|column)/i,
  /syntax error/i,
  /operator does not exist/i,
  /undefined (table|column|function)/i,
  /key \([^)]*\)=\([^)]*\) already exists/i,
  /migration \d{8,}/i,
  /postgres|postgrest|psql/i,
  /"[a-z][a-z0-9]*(_[a-z0-9]+)+"/, // quoted snake_case schema identifiers
];

const CODE_MESSAGES: Record<string, string> = {
  "23505": "This record already exists. Refresh the current data before trying again.",
  "23503": "This record is linked to other records, so it cannot be changed this way. Refresh and try again, or contact support if it persists.",
  "23514": "Some values are not allowed. Check the form and try again.",
  "23502": "Some required information is missing. Complete the required fields and try again.",
  "42501": "Your access has changed or this action is no longer available. Refresh your workspace and try again.",
  "22P02": "Some values are in an invalid format. Check the form and try again.",
  "22003": "A number is outside the allowed range. Check the form and try again.",
  "22007": "A date or time value is invalid. Check the form and try again.",
  "22008": "A date or time value is outside the allowed range. Check the form and try again.",
  "42P01": "This feature is not available yet. Refresh the page, and contact support if it persists.",
  "42883": "This feature is not available yet. Refresh the page, and contact support if it persists.",
  "PGRST202": "This feature is not available yet. Refresh the page, and contact support if it persists.",
  "PGRST205": "This feature is not available yet. Refresh the page, and contact support if it persists.",
  "PGRST116": "The record could not be found. It may have been changed or removed. Refresh and try again.",
  "PGRST301": "Your sign-in session is no longer valid. Sign in again to continue.",
  "40001": "Another change happened at the same time. Refresh the current data and try again.",
  "40P01": "Another change happened at the same time. Refresh the current data and try again.",
  "57014": "The server took too long to respond. Please try again.",
  "08006": "FieldLance could not reach the server. Check your connection and try again.",
  "08001": "FieldLance could not reach the server. Check your connection and try again.",
  "53300": "The server is busy right now. Please wait a moment and try again.",
};

// Machine prefixes some RPCs prepend to otherwise user-readable messages.
const MACHINE_PREFIX_MESSAGES: Record<string, string> = {
  FINANCIAL_CONCURRENCY_RETRY: "Another change happened at the same time. Refresh the current data and try again.",
  CLOSURE_REPLAY_PERMISSION_CHANGED: "Closure status or your access changed. Reload the current closure status and try again.",
};

function looksAuthored(message: string) {
  const text = message.trim();
  if (text.length < 3 || text.length > 400) return false;
  if (text.startsWith("{") || text.startsWith("[")) return false;
  if (INTERNAL_MESSAGE_PATTERNS.some(pattern => pattern.test(text))) return false;
  return /\s/.test(text);
}

export function friendlyError(error: unknown, fallback: string = GENERIC_ERROR): string {
  const candidate = error && typeof error === "object" ? error as Record<string, unknown> : {};
  const code = typeof candidate.code === "string" ? candidate.code : "";
  const status = typeof candidate.status === "number" ? candidate.status : Number(candidate.status || 0);
  const rawMessage = typeof error === "string"
    ? error
    : typeof candidate.message === "string" ? candidate.message : error instanceof Error ? error.message : "";
  const message = sanitizeDiagnosticText(rawMessage);
  const lower = message.toLowerCase();

  const suppress = (friendly: string) => {
    // Raw detail goes to diagnostics/console only. String inputs are already
    // stored/logged at capture time, so only log object errors here.
    if (error && typeof error === "object") {
      reportDiagnostic("app", error, { operation: "user_facing_error", errorCode: code || undefined, httpStatus: status || undefined });
    }
    return friendly;
  };

  if (status === 401 || code === "PGRST301" || /\bjwt\b|refresh token|not authenticated|session.*(expired|invalid)/.test(lower)) {
    return suppress("Your sign-in session is no longer valid. Sign in again to continue.");
  }
  if (/failed to fetch|networkerror|load failed|network request failed|connection (refused|reset|closed)/.test(lower)) {
    return suppress("FieldLance could not reach the server. Check your connection and try again.");
  }
  if (status >= 500) return suppress("The server could not complete this request. Please try again in a moment.");

  // Strip machine prefixes, keeping the readable remainder where it exists.
  const prefix = message.match(/^([A-Z][A-Z0-9_]{3,}):\s*(.+)$/);
  if (prefix) {
    if (MACHINE_PREFIX_MESSAGES[prefix[1]]) return suppress(MACHINE_PREFIX_MESSAGES[prefix[1]]);
    const rest = prefix[2].trim();
    if (looksAuthored(rest)) return suppress(rest.charAt(0).toUpperCase() + rest.slice(1));
  }

  // Known domain messages keep their clear server wording. A pending-update
  // notice may name its migration; hard schema internals still never pass.
  const hardInternals = INTERNAL_MESSAGE_PATTERNS
    .filter(pattern => !pattern.source.includes('migration') && !pattern.source.includes('_[a-z0-9]'))
    .some(pattern => pattern.test(message));
  if (!hardInternals && DOMAIN_MESSAGE_PATTERNS.some(pattern => pattern.test(message)) && message.trim().length >= 3 && message.trim().length <= 400) return rawMessage.trim();

  // Deliberate RPC raises (P0001) and client-authored errors are written for
  // users; pass them through unless they leak internals.
  if ((code === "P0001" || (!code && (error instanceof Error || typeof error === "string"))) && looksAuthored(message)) {
    return rawMessage.trim();
  }

  if (CODE_MESSAGES[code]) return suppress(CODE_MESSAGES[code]);
  if (status === 403 || /permission|not authorized|access required/.test(lower)) {
    return suppress("Your access has changed or this action is no longer available. Refresh your workspace and try again.");
  }
  if (/does not exist|could not find the (table|function)/.test(lower)) {
    return suppress(CODE_MESSAGES["42P01"]);
  }
  return suppress(fallback);
}

export function userFacingError(error: unknown, fallback: string) {
  return friendlyError(error, fallback);
}

export function installGlobalDiagnostics() {
  if (typeof window === "undefined" || globalDiagnosticsInstalled) return () => {};
  globalDiagnosticsInstalled = true;
  const onError = (event: ErrorEvent) => {
    reportDiagnostic("app", event.error || event.message, { operation: "global_error", eventType: "error", online: navigator.onLine });
  };
  const onUnhandledRejection = (event: PromiseRejectionEvent) => {
    reportDiagnostic("app", event.reason, { operation: "unhandled_rejection", eventType: "unhandledrejection", online: navigator.onLine });
  };
  window.addEventListener("error", onError);
  window.addEventListener("unhandledrejection", onUnhandledRejection);
  return () => {
    window.removeEventListener("error", onError);
    window.removeEventListener("unhandledrejection", onUnhandledRejection);
    globalDiagnosticsInstalled = false;
  };
}
