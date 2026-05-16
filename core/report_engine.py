"""Build higher-level report data from analysis and attack results."""

from __future__ import annotations

import json
import html
import math
import time
from pathlib import Path

from core.performance import (
    PerformanceSimulator,
    estimate_effective_keyspace,
    human_time,
    success_probability,
    threshold_attempts,
)
from core.education_glossary import education_references_for_report
from core.report_builder import LabReportBuilder


FAST_HASHES = {"md5", "sha1", "sha256"}
LEGACY_HASHES = {"md5", "sha1"}
MODERN_HASHES = {"bcrypt", "scrypt", "argon2"}


class ReportEngine:
    def build(self, analysis: dict, result: dict, target: dict | None = None, config: dict | None = None) -> dict:
        target = target or {}
        config = config or {}
        algorithm = (result.get("algorithm") or target.get("algorithm") or config.get("algorithm") or "sha256").lower()
        total_space = int(analysis.get("estimated_keyspace") or estimate_effective_keyspace(analysis))
        tested = int(result.get("attempts") or 0)
        coverage = success_probability(tested, total_space)
        performance = PerformanceSimulator().crack_time(total_space, algorithm, int(config.get("threads", 1)))
        hash_security = self.hash_security(algorithm, target.get("target_hash", ""))

        report = {
            "executive_summary": self.executive_summary(analysis, result, coverage, performance, hash_security),
            "insight": self.insight_box(analysis, result, coverage, performance),
            "crack_time": {
                "cpu": human_time(performance["cpu_seconds"]),
                "gpu": human_time(performance["gpu_seconds"]),
                "cpu_seconds": performance["cpu_seconds"],
                "gpu_seconds": performance["gpu_seconds"],
                "profile": performance["profile"],
                "explanation": self.crack_time_explanation(algorithm, performance),
                "real_world_impact": self.real_world_impact(performance["gpu_seconds"]),
            },
            "coverage": {
                "tested": tested,
                "total_space": total_space,
                "coverage_percent": coverage * 100,
                "success_probability": coverage,
                "threshold_attempts": threshold_attempts(total_space) if total_space else {},
                "interpretation": self.coverage_interpretation(tested, total_space, coverage),
                "probability_explanation": self.probability_explanation(result, coverage),
            },
            "not_cracked_reason": self.not_cracked_reason(result, analysis, coverage),
            "hash_security": hash_security,
            "risk_badge": self.risk_badge(analysis),
            "key_findings": self.key_findings(analysis, result, coverage, hash_security),
            "human_behavior": self.human_behavior(analysis),
            "attack_intelligence": self.attack_intelligence(analysis, result),
            "password_twins": self.password_twins(analysis, result.get("password") or ""),
            "common_pattern_examples": self.common_pattern_examples(analysis),
            "attacker_story": self.attacker_story(analysis, result),
            "metric_explanations": self.metric_explanations(analysis),
            "alternative_attacks": self.alternative_attacks(result),
            "ai_selector": self.ai_selector(analysis, result),
            "learning": self.learning_summary(analysis),
            "attacker_view": self.attacker_view(analysis, result),
            "defender_view": self.defender_view(analysis, hash_security),
            "lab_attack": LabReportBuilder().build(analysis, result, config),
        }
        report["education_references"] = education_references_for_report(analysis, result, report)
        return report

    def write_exports(self, report: dict, result: dict, report_dir: str | Path = "reports") -> dict:
        report_dir = Path(report_dir)
        report_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        json_path = report_dir / f"summary-{stamp}.json"
        txt_path = report_dir / f"summary-{stamp}.txt"
        html_path = report_dir / f"summary-{stamp}.html"
        pdf_path = report_dir / f"summary-{stamp}.pdf"
        json_path.write_text(json.dumps({"report": report, "result": result}, indent=2, ensure_ascii=False), encoding="utf-8")
        txt_path.write_text(self.to_text(report, result), encoding="utf-8")
        html_path.write_text(self.to_html(report, result), encoding="utf-8")
        self.write_simple_pdf(pdf_path, self.to_text(report, result))
        return {"json": str(json_path), "txt": str(txt_path), "html": str(html_path), "pdf": str(pdf_path)}

    @staticmethod
    def executive_summary(analysis: dict, result: dict, coverage: float, performance: dict, hash_security: dict) -> dict:
        weakness = "No dominant weakness detected."
        if analysis.get("dictionary_matches"):
            weakness = "Dictionary/name token found in password."
        elif analysis.get("year_detected"):
            weakness = "Year-like value found in password."
        elif analysis.get("pattern") in {"name+number", "word+number", "word+year", "name+year"}:
            weakness = "Human-like word/name plus suffix pattern."
        elif analysis.get("length", 0) < 10:
            weakness = "Password is short."

        return {
            "strength": analysis.get("complexity", "unknown"),
            "score": analysis.get("score", 0),
            "main_weakness": weakness,
            "cracked": bool(result.get("found")),
            "method": result.get("attack_type"),
            "coverage_percent": coverage * 100,
            "cpu_crack_time": human_time(performance["cpu_seconds"]),
            "gpu_crack_time": human_time(performance["gpu_seconds"]),
            "recommendation": "Use a longer passphrase and a modern salted password hashing algorithm.",
            "hash_warning": hash_security.get("summary"),
        }

    @staticmethod
    def hash_security(algorithm: str, target_hash: str) -> dict:
        salted = algorithm in MODERN_HASHES or target_hash.startswith("scrypt$")
        if algorithm in LEGACY_HASHES:
            level = "legacy"
            summary = f"{algorithm} is legacy and fast; it is not suitable for password storage."
            rainbow = "High risk if unsalted; rainbow tables and large precomputed datasets are realistic."
        elif algorithm in FAST_HASHES:
            level = "fast"
            summary = f"{algorithm} is fast; password storage should prefer bcrypt, scrypt, or argon2 with salt."
            rainbow = "Meaningful risk when unsalted because the same password produces the same hash."
        elif algorithm in MODERN_HASHES:
            level = "modern"
            summary = f"{algorithm} is a modern password hashing choice when configured with suitable cost parameters."
            rainbow = "Low practical rainbow-table risk when unique salts and proper cost parameters are used."
        else:
            level = "unknown"
            summary = "Hash security could not be classified."
            rainbow = "Unknown."
        return {
            "algorithm": algorithm,
            "level": level,
            "salted": salted,
            "summary": summary,
            "salt_explanation": "Salt appears built into the hash format." if salted else "No salt is visible in this lab hash format.",
            "fast_vs_slow": "Fast hashes are easy to test at very high rates; slow password hashes intentionally reduce attacker speed.",
            "rainbow_table_risk": rainbow,
            "modern_recommendation": "Prefer argon2id, scrypt, or bcrypt with unique salt and tuned cost parameters.",
        }

    @staticmethod
    def insight_box(analysis: dict, result: dict, coverage: float, performance: dict) -> dict:
        cracked = bool(result.get("found"))
        gpu_time = human_time(performance["gpu_seconds"])
        score = analysis.get("score", 0)
        if cracked:
            sentence = f"This password was cracked in {result.get('attempts')} attempts; it is unsafe because the pattern is predictable."
        elif coverage < 0.01:
            sentence = f"Only {coverage * 100:.8f}% of the estimated space was tested; failure does not prove the password is strong."
        else:
            sentence = f"The password resisted this run, but the estimated GPU full-scan time is {gpu_time}."
        return {"sentence": sentence, "score": score, "gpu_full_scan": gpu_time, "severity": analysis.get("risk", "UNKNOWN")}

    @staticmethod
    def real_world_impact(gpu_seconds: float) -> dict:
        hourly_gpu_cost = 2.0
        cost = (gpu_seconds / 3600) * hourly_gpu_cost
        return {
            "gpu_rental_cost_usd": round(cost, 4),
            "comment": f"At an illustrative $2/hour GPU rental rate, full scan cost is about ${cost:.4f}.",
        }

    @staticmethod
    def crack_time_explanation(algorithm: str, performance: dict) -> str:
        profile = performance["profile"]
        return (
            f"CPU estimate uses {profile['effective_cpu_hash_per_second']} effective hashes/sec with "
            f"{profile['threads']} thread(s). GPU estimate uses a simulated {profile['gpu_hash_per_second']} hashes/sec. "
            f"Fast hashes such as md5/sha1/sha256 make each guess cheap; bcrypt/scrypt/argon2 slow each guess down."
        )

    @staticmethod
    def coverage_interpretation(tested: int, total_space: int, coverage: float) -> str:
        if total_space <= 0:
            return "Search space could not be estimated."
        remaining = max(total_space - tested, 0)
        return f"{coverage * 100:.8f}% of the estimated space was tested; {remaining} candidates remain untested."

    @staticmethod
    def probability_explanation(result: dict, coverage: float) -> str:
        if result.get("found"):
            return "It was found early because the selected pattern was weak or highly prioritized."
        return f"With uniform ordering, success probability roughly matches coverage: {coverage * 100:.8f}%."

    @staticmethod
    def risk_badge(analysis: dict) -> dict:
        risk = analysis.get("risk", "UNKNOWN")
        score = analysis.get("score", 0)
        if risk == "HIGH" and score < 40:
            return {"label": "CRITICAL", "color": "red", "emoji": "[CRITICAL]"}
        if risk == "HIGH":
            return {"label": "HIGH", "color": "orange", "emoji": "[HIGH]"}
        if risk == "MEDIUM":
            return {"label": "MEDIUM", "color": "yellow", "emoji": "[MEDIUM]"}
        return {"label": "STRONG", "color": "green", "emoji": "[STRONG]"}

    @staticmethod
    def key_findings(analysis: dict, result: dict, coverage: float, hash_security: dict) -> list[str]:
        findings = []
        if result.get("found"):
            findings.append(f"Password recovered with {result.get('attack_type')} after {result.get('attempts')} attempts.")
        if analysis.get("human_like"):
            findings.append("Password follows a human-like creation pattern.")
        if analysis.get("structure_mask"):
            findings.append(f"Structure mask is {analysis['structure_mask']}.")
        findings.append(f"Coverage was {coverage * 100:.8f}% of estimated space.")
        findings.append(hash_security.get("summary", ""))
        return findings

    @staticmethod
    def human_behavior(analysis: dict) -> dict:
        breakdown = {
            "name_usage": bool(analysis.get("dictionary_matches")),
            "year_or_number_suffix": analysis.get("pattern") in {"name+number", "word+number", "name+year", "word+year"},
            "capitalization": analysis.get("capitalization_pattern"),
            "leetspeak_level": analysis.get("leetspeak_level"),
            "base_word": (analysis.get("dictionary_matches") or ["unknown"])[0],
            "suffix_type": "year" if analysis.get("year_detected") else ("number/symbol" if "common_suffix" in analysis.get("pattern_breakdown", []) else "none"),
        }
        breakdown["predictability_explanation"] = (
            "Predictable because it combines a base token with common human suffix/capitalization habits."
            if analysis.get("human_like")
            else "Less predictable from simple human patterns, but still bounded by length and charset."
        )
        return breakdown

    @staticmethod
    def attack_intelligence(analysis: dict, result: dict) -> dict:
        mode = result.get("attack_type")
        if mode == "hybrid":
            why = "Hybrid was selected because a base word/name pattern can be mutated with digits, years, symbols, and capitalization."
            strategy = "Try base token -> append numbers/year -> capitalize -> inject symbols -> leetspeak variants."
        elif mode == "mask":
            why = "Mask was selected because the password structure is visible but no reliable base word was found."
            strategy = "Build structure mask -> enumerate matching candidates -> stop on hash match."
        elif mode == "dictionary":
            why = "Dictionary was selected because the password contains a known word/name token."
            strategy = "Try high-priority words first, then continue through selected wordlists."
        else:
            why = "Brute force was selected as a bounded fallback."
            strategy = "Enumerate configured charset and length range under the attempt limit."
        attempts = max(int(result.get("attempts", 0)), 1)
        speed = float(result.get("speed_per_second", 0))
        return {
            "why_this_attack": why,
            "strategy": strategy,
            "efficiency": f"{attempts} attempts at about {speed:.2f} candidates/sec.",
        }

    @staticmethod
    def password_twins(analysis: dict, password: str) -> list[str]:
        if not password:
            base = (analysis.get("dictionary_matches") or ["password"])[0]
        else:
            base = password.rstrip("0123456789!._-*")
        if not base:
            base = "password"
        years = ["2024", "2025", "2026"]
        twins = [
            f"{base}123",
            f"{base}!",
            f"{base}{years[-1]}",
            f"{base.capitalize()}123",
            f"{base.capitalize()}{years[-1]}!",
            f"{base}@",
            f"{base}_01",
        ]
        seen = []
        for item in twins:
            if item not in seen and item != password:
                seen.append(item)
        return seen[:6]

    @staticmethod
    def common_pattern_examples(analysis: dict) -> list[str]:
        pattern = analysis.get("pattern")
        if pattern in {"name+number", "word+number"}:
            return ["Ali123", "Furkan2026", "Admin123!", "Deniz01"]
        if pattern in {"name+year", "word+year"}:
            return ["Ayse2024", "Summer2026!", "Team2025"]
        if pattern == "word+symbol":
            return ["admin!", "welcome.", "secret_"]
        return ["Password123", "Qwerty2026!", "Istanbul34"]

    @staticmethod
    def attacker_story(analysis: dict, result: dict) -> list[str]:
        story = [
            "Attacker observes or assumes the password is human-created.",
            f"Analyzer identifies structure: {analysis.get('structure_mask', 'unknown')}.",
            f"Strategy engine chooses {result.get('attack_type')} because of pattern {analysis.get('pattern')}.",
            "Candidate generator prioritizes likely human variants before broad search.",
        ]
        if result.get("found"):
            story.append(f"Hash match appears at attempt {result.get('attempts')}; attack stops early.")
        else:
            story.append("Attempt limit is reached; attacker would need a broader pattern, better profile data, or more time.")
        return story

    @staticmethod
    def metric_explanations(analysis: dict) -> dict:
        entropy = analysis.get("entropy_bits", 0)
        complexity = analysis.get("complexity", "unknown")
        return {
            "entropy": f"{entropy} bits means {complexity} resistance in this lab model; higher is better.",
            "score": f"{analysis.get('score', 0)}/100 combines length, charset variety, entropy, and predictability penalties.",
            "progression": "Progression shows where the password appeared during ordered candidate generation.",
            "search_space": "Search space compares tested candidates with all candidates matching the structure mask.",
        }

    @staticmethod
    def alternative_attacks(result: dict) -> list[str]:
        current = result.get("attack_type")
        order = ["dictionary", "hybrid", "mask", "brute_force"]
        return [mode for mode in order if mode != current][:3]

    @staticmethod
    def ai_selector(analysis: dict, result: dict) -> dict:
        return {
            "mode": result.get("attack_type"),
            "confidence": 0.86 if analysis.get("human_like") else 0.62,
            "explanation": "Local AI-style selector combines analyzer pattern, dataset hints, and attack efficiency. It does not call an external model.",
        }

    @staticmethod
    def learning_summary(analysis: dict) -> dict:
        return {
            "dataset_based_pattern_learning": "Enabled through SQLite attack logs grouped by pattern and attack.",
            "user_profile_learning": "Profile inputs feed adaptive wordlist generation for this run.",
            "adaptive_wordlist": "Generated candidates are prepended to the selected wordlists when profile data exists.",
            "pattern": analysis.get("pattern"),
        }

    @staticmethod
    def not_cracked_reason(result: dict, analysis: dict, coverage: float) -> str:
        if result.get("found"):
            return ""
        if coverage < 0.01:
            return "Attempt limit covered less than 1% of the estimated structure space."
        if not analysis.get("dictionary_matches") and result.get("attack_type") in {"dictionary", "hybrid"}:
            return "Dictionary/profile data did not contain the base token."
        return "The configured candidate space was incomplete or the attempt limit was too low."

    @staticmethod
    def attacker_view(analysis: dict, result: dict) -> str:
        if analysis.get("human_like"):
            return "An attacker would prioritize human-like mutations, suffixes, years, capitalization, and structure masks."
        if result.get("attack_type") == "mask":
            return "An attacker would use a mask based on observed character classes and length."
        return "An attacker would need broader search space or more targeted profile information."

    @staticmethod
    def defender_view(analysis: dict, hash_security: dict) -> str:
        parts = ["Use a longer, less predictable passphrase."]
        if hash_security.get("level") in {"legacy", "fast"}:
            parts.append("Store passwords with a salted slow hash such as argon2, scrypt, or bcrypt.")
        if analysis.get("pattern") != "random":
            parts.append("Avoid recognizable word/name/year/suffix structures.")
        return " ".join(parts)

    @staticmethod
    def to_text(report: dict, result: dict) -> str:
        summary = report["executive_summary"]
        lines = [
            "Password Security Lab Report",
            "",
            f"Cracked: {summary['cracked']}",
            f"Method: {summary['method']}",
            f"Score: {summary['score']}/100",
            f"Strength: {summary['strength']}",
            f"Main weakness: {summary['main_weakness']}",
            f"Attempts: {result.get('attempts')}",
            f"CPU crack time estimate: {summary['cpu_crack_time']}",
            f"GPU crack time estimate: {summary['gpu_crack_time']}",
            f"Hash warning: {summary['hash_warning']}",
            f"Recommendation: {summary['recommendation']}",
        ]
        return "\n".join(lines)

    @staticmethod
    def to_html(report: dict, result: dict) -> str:
        summary = report["executive_summary"]
        rows = "".join(
            f"<li>{html.escape(item)}</li>" for item in report.get("key_findings", [])
        )
        return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Password Security Lab Report</title>
<style>body{{font-family:Arial,sans-serif;max-width:860px;margin:40px auto;line-height:1.5}}code{{background:#eee;padding:2px 4px}}</style>
</head><body>
<h1>Password Security Lab Report</h1>
<h2>Insight</h2><p>{html.escape(report['insight']['sentence'])}</p>
<h2>Executive Summary</h2>
<p><b>Strength:</b> {html.escape(str(summary['strength']))} | <b>Score:</b> {summary['score']}/100</p>
<p><b>Main weakness:</b> {html.escape(summary['main_weakness'])}</p>
<p><b>Method:</b> {html.escape(str(summary['method']))} | <b>Attempts:</b> {result.get('attempts')}</p>
<h2>Key Findings</h2><ul>{rows}</ul>
<h2>Hash Security</h2><p>{html.escape(report['hash_security']['summary'])}</p>
</body></html>"""

    @staticmethod
    def write_simple_pdf(path: Path, text: str) -> None:
        safe = text.encode("latin-1", errors="replace").decode("latin-1")
        lines = safe.splitlines()[:45]
        content_lines = ["BT", "/F1 11 Tf", "50 790 Td"]
        for line in lines:
            escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            content_lines.append(f"({escaped}) Tj")
            content_lines.append("0 -16 Td")
        content_lines.append("ET")
        stream = "\n".join(content_lines).encode("latin-1")
        objects = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
            b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
            b"5 0 obj << /Length " + str(len(stream)).encode("ascii") + b" >> stream\n" + stream + b"\nendstream endobj\n",
        ]
        output = [b"%PDF-1.4\n"]
        offsets = [0]
        for obj in objects:
            offsets.append(sum(len(part) for part in output))
            output.append(obj)
        xref_offset = sum(len(part) for part in output)
        xref = [b"xref\n0 6\n0000000000 65535 f \n"]
        for offset in offsets[1:]:
            xref.append(f"{offset:010d} 00000 n \n".encode("ascii"))
        trailer = f"trailer << /Size 6 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
        path.write_bytes(b"".join(output + xref + [trailer]))
