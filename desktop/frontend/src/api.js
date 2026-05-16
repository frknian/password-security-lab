export const DEFAULT_API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8765";

const runtimeConfig = {
  apiBaseUrl: DEFAULT_API_BASE_URL,
  localToken: import.meta.env.VITE_LOCAL_API_TOKEN || "",
  features: {
    analyze: true,
    simulation: true,
    reports: true,
    export: true,
    assistant: true,
    education: true,
    benchmark: true,
    blocklist: false,
    learning_stats: false,
    batch_analyze: false,
    database_sources: false,
    hibp_offline: false,
    pattern_intelligence: false,
    plugins: false,
    policy_profiles: false,
    safety_status: false,
    self_check: false,
    audit_logs: false,
    scenarios: false,
    attack_budget: false,
    data_packs: false,
  },
};

export function configureApi({ apiBaseUrl, localToken, features } = {}) {
  if (apiBaseUrl) runtimeConfig.apiBaseUrl = apiBaseUrl.replace(/\/$/, "");
  if (localToken) runtimeConfig.localToken = localToken;
  if (features && typeof features === "object") {
    runtimeConfig.features = { ...runtimeConfig.features, ...features };
  }
}

export function getApiBaseUrl() {
  return runtimeConfig.apiBaseUrl;
}

export function getFeatureFlags() {
  return { ...runtimeConfig.features };
}

export function hasLocalSession() {
  return Boolean(runtimeConfig.localToken);
}

export function supportsFeature(featureKey) {
  return Boolean(runtimeConfig.features?.[featureKey]);
}

export class ApiError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = "ApiError";
    this.status = details.status;
    this.path = details.path;
    this.classification = details.classification;
    this.payload = details.payload;
  }
}

function unavailablePayload(featureKey, fallback = {}) {
  return {
    ...fallback,
    disabled: true,
    feature_unavailable: true,
    error_class: "feature_unavailable",
    feature: featureKey,
    message: "Bu özellik bu sürümde kullanılamıyor.",
  };
}

async function optionalRequest(featureKey, path, options = {}, fallback = {}) {
  if (!supportsFeature(featureKey)) {
    return unavailablePayload(featureKey, fallback);
  }
  try {
    return await request(path, options);
  } catch (error) {
    if (error?.classification === "feature_unavailable" || error?.status === 404) {
      return unavailablePayload(featureKey, fallback);
    }
    throw error;
  }
}

async function request(path, options = {}) {
  const { timeoutMs = 30000, ...fetchOptions } = options;
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), timeoutMs);
  const headers = {
    "Content-Type": "application/json",
    ...(runtimeConfig.localToken ? { "X-PSL-Local-Token": runtimeConfig.localToken } : {}),
    ...(fetchOptions.headers || {}),
  };
  try {
    const response = await fetch(`${runtimeConfig.apiBaseUrl}${path}`, {
      ...fetchOptions,
      cache: "no-store",
      headers,
      signal: fetchOptions.signal || controller.signal,
    });
    const text = await response.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { message: text };
    }
    if (!response.ok) {
      const message = data?.detail || data?.message || `API isteği başarısız oldu: ${response.status}`;
      const classification = response.status === 401
        ? "local_session_invalid"
        : response.status === 404
          ? "feature_unavailable"
          : "api_error";
      throw new ApiError(typeof message === "string" ? message : JSON.stringify(message), {
        status: response.status,
        path,
        classification,
        payload: data,
      });
    }
    return data;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(error?.name === "AbortError" ? "Request timed out" : "Network request failed", {
      status: 0,
      path,
      classification: error?.name === "AbortError" ? "timeout" : "network_error",
      payload: {},
    });
  } finally {
    window.clearTimeout(timeout);
  }
}

export async function healthCheck() {
  const payload = await request("/api/health");
  configureApi({ features: payload.features || {} });
  return payload;
}

export function getFeatures() {
  return request("/api/features");
}

export function getReportFeatures(reportId) {
  return request(`/api/report/${reportId}/features`);
}

export function analyzePassword(payload) {
  return request("/api/analyze", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function startSimulation(payload) {
  return request("/api/simulation/start", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function getSimulationStatus(jobId) {
  return request(`/api/simulation/status/${jobId}`);
}

export function cancelSimulation(jobId) {
  return request(`/api/simulation/cancel/${jobId}`, { method: "POST" });
}

export function getReport(reportId) {
  return request(`/api/report/${reportId}`);
}

export function askAssistant(payload) {
  return request("/api/ai-assistant/chat", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function getGlossary(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value) query.set(key, value);
  });
  return request(`/api/education/glossary${query.toString() ? `?${query}` : ""}`);
}

export function getGlossaryTerm(termId) {
  return request(`/api/education/glossary/${termId}`);
}

export function exportReport(payload) {
  return request("/api/export", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function startBenchmark(payload) {
  return request("/api/benchmark/start", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function getBenchmarkStatus(jobId) {
  return request(`/api/benchmark/status/${jobId}`);
}

export function cancelBenchmark(jobId) {
  return request(`/api/benchmark/cancel/${jobId}`, { method: "POST" });
}

export function getLatestBenchmark() {
  return request("/api/benchmark/latest");
}

export function getLearningStats() {
  return optionalRequest("learning_stats", "/api/learning/stats", {}, {
    total_analyses: 0,
    top_patterns: [],
    risk_distribution: {},
    algorithm_distribution: {},
    common_stop_reasons: [],
  });
}

export function resetLearningStats() {
  return optionalRequest("learning_stats", "/api/learning/reset", { method: "POST" }, { success: false });
}

export function startBatchAnalysis(payload) {
  return optionalRequest("batch_analyze", "/api/batch/analyze/start", {
    method: "POST",
    body: JSON.stringify(payload),
  }, { status: "disabled" });
}

export function getBatchStatus(jobId) {
  return optionalRequest("batch_analyze", `/api/batch/analyze/status/${jobId}`, {}, { status: "disabled" });
}

export function getBatchReport(batchReportId) {
  return optionalRequest("batch_analyze", `/api/batch/report/${batchReportId}`, {}, { rows: [] });
}

export function exportBatchReport(payload) {
  return optionalRequest("batch_analyze", "/api/batch/export", {
    method: "POST",
    body: JSON.stringify(payload),
  }, { success: false });
}

export function getDatabaseSources() {
  return optionalRequest("database_sources", "/api/database/sources", {}, { sources: [] });
}

export function toggleDatabaseSource(sourceId, enabled) {
  return optionalRequest("database_sources", `/api/database/sources/${sourceId}/toggle`, {
    method: "POST",
    body: JSON.stringify({ enabled }),
  }, { success: false });
}

export function checkBlocklist(payload) {
  return request("/api/blocklist/check", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function importBlocklist(payload) {
  return request("/api/blocklist/import", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function getBlocklistImportStatus(jobId) {
  return request(`/api/blocklist/import/status/${jobId}`);
}

export function cancelBlocklistImport(jobId) {
  return request(`/api/blocklist/import/cancel/${jobId}`, { method: "POST" });
}

export function configureOfflineHibp(folderPath) {
  return optionalRequest("hibp_offline", "/api/hibp/offline/configure", {
    method: "POST",
    body: JSON.stringify({ folder_path: folderPath }),
  }, { success: false, shard_count: 0 });
}

export function getOfflineHibpStatus() {
  return optionalRequest("hibp_offline", "/api/hibp/offline/status", {}, {
    configured: false,
    status: "disabled",
    shard_count: 0,
  });
}

export function getPatternIntelligenceStats() {
  return optionalRequest("pattern_intelligence", "/api/pattern-intelligence/stats", {}, {
    total_patterns: 0,
    top_patterns: [],
  });
}

export function resetPatternIntelligence() {
  return optionalRequest("pattern_intelligence", "/api/pattern-intelligence/reset", { method: "POST" }, { success: false });
}

export function getSafetyStatus() {
  return optionalRequest("safety_status", "/api/safety/status", {}, {
    strict_safety_mode: true,
    status: "enabled",
  });
}

export function runSelfCheck() {
  return optionalRequest("self_check", "/api/self-check/run", {}, {
    status: "disabled",
    checks: [],
    summary: { passed: 0, warnings: 0, failed: 0 },
  });
}

export function getAuditLogs(params = {}) {
  const query = new URLSearchParams(params);
  return optionalRequest("audit_logs", `/api/audit/logs${query.toString() ? `?${query}` : ""}`, {}, { events: [] });
}

export function getScenarios() {
  return optionalRequest("scenarios", "/api/scenarios", {}, { scenarios: [] });
}

export function getScenarioDefaults(scenarioId) {
  return optionalRequest("scenarios", `/api/scenarios/${scenarioId}/defaults`, {}, { defaults: {} });
}

export function getPolicyProfiles() {
  return optionalRequest("policy_profiles", "/api/policy/profiles", {}, { profiles: {} });
}

export function evaluatePolicy(payload) {
  return request("/api/policy/evaluate", { method: "POST", body: JSON.stringify(payload) });
}

export function calculateAttackBudget(payload) {
  return optionalRequest("attack_budget", "/api/attack-budget/calculate", { method: "POST", body: JSON.stringify(payload) }, {
    warning_level: "disabled",
    reason_tr: "Bu özellik bu sürümde kullanılamıyor.",
  });
}

export function getDataPacks() {
  return optionalRequest("data_packs", "/api/data-packs", {}, { packs: [] });
}

export function getPlugins() {
  return optionalRequest("plugins", "/api/plugins", {}, { plugins: [] });
}
