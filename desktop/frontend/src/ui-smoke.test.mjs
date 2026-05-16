import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const source = readFileSync(resolve("frontend/src/main.jsx"), "utf8");

function assertContains(label, text) {
  if (!source.includes(text)) {
    throw new Error(`${label} missing: ${text}`);
  }
}

assertContains("password visibility", "EyeIcon");
assertContains("language switch", "language-select");
assertContains("settings persistence", "SETTINGS_STORAGE_KEY");
assertContains("theme persistence", "THEME_STORAGE_KEY");
assertContains("theme guard", "normalizeTheme");
assertContains("dashboard shell", "dashboard-shell");
assertContains("dashboard actions", "dashboard-action-grid");
assertContains("deep simulation action", "Deep Simulation");
assertContains("policy checker action", "Policy Checker");
assertContains("hash storage action", "Hash Storage Simulator");
assertContains("feature registry", "SECURITY_LAB_FEATURES");
assertContains("AI mentor", "AI Güvenlik Mentoru");
assertContains("token structure settings", "Token Structure");
assertContains("token structure report", "TokenStructureSection");
assertContains("semantic settings", "Semantic Intelligence");
assertContains("semantic report", "SemanticSection");
assertContains("education fundamentals", "FundamentalsSection");
assertContains("assistant popup", "assistant-panel");
assertContains("assistant scroll area", "assistant-messages");
assertContains("assistant local session guard", "hasLocalSession");
assertContains("assistant friendly 401", "assistantLocalSessionInvalid");
assertContains("assistant reset on analysis", "setLastQuestion(\"\")");
assertContains("instructor export", "Instructor");
assertContains("result explanation", "ResultExplanation");
assertContains("scenario selector", "selectedScenario");
assertContains("strict safety setting", "strictSafetyMode");
assertContains("attack budget endpoint", "calculateAttackBudget");
assertContains("self check endpoint", "runSelfCheck");
assertContains("audit logs endpoint", "getAuditLogs");
assertContains("data packs endpoint", "getDataPacks");
assertContains("plugins endpoint", "getPlugins");

console.log("PASS frontend UI smoke tests");
