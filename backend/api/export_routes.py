"""Report export routes for the React desktop app."""

from __future__ import annotations

import base64
import html
import json
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from core.report_engine import ReportEngine
from backend.services.report_builder import REPORT_STORE
from backend.services.product_modules import safe_audit_log
from backend.services.persistence_service import record_report_export
from backend.security.safety_guard import assert_safe_export_request
from backend.utils.security import redact_sensitive, require_local_token


router = APIRouter(prefix="/api", tags=["export"], dependencies=[Depends(require_local_token)])


class ExportRequest(BaseModel):
    report_id: str
    format: Literal["pdf", "json", "html", "markdown", "md", "txt"] = "json"
    report_type: Literal["basic", "technical", "instructor"] = "technical"
    include_hash: bool = False
    include_technical_details: bool = True
    include_masked_password: bool = False
    include_education_notes: bool = True
    include_charts: bool = True


@router.post("/export")
def export_report(request: ExportRequest) -> dict:
    assert_safe_export_request(request.model_dump() if hasattr(request, "model_dump") else request.dict())
    safe_audit_log("export_created", {"report_id": request.report_id, "export_format": request.format, "report_type": request.report_type})
    stored = REPORT_STORE.get(request.report_id)
    if not stored:
        raise HTTPException(status_code=404, detail="Rapor bulunamadı. Backend yeniden başlatıldıysa raporu tekrar üretin.")
    payload = build_export_payload(stored["report"], stored["result"], request)
    fmt = "markdown" if request.format == "md" else request.format

    if fmt == "json":
        return export_payload(request, "json", "application/json", json.dumps(payload, ensure_ascii=False, indent=2, default=str))
    if fmt == "html":
        return export_payload(request, "html", "text/html", to_html(payload, request))
    if fmt == "pdf":
        filename = f"password-security-lab-{request.report_type}-{request.report_id}.pdf"
        pdf_content = base64.b64encode(simple_pdf_bytes(professional_pdf_text(payload, request))).decode("ascii")
        record_report_export(request.report_id, "pdf", request.report_type, filename, len(pdf_content), request.include_hash)
        return {
            "success": True,
            "file_path": filename,
            "format": "pdf",
            "message": "PDF raporu hazırlandı. Dosya indirme işlemi arayüz tarafından tamamlanır.",
            "filename": filename,
            "mime_type": "application/pdf",
            "content": pdf_content,
            "encoding": "base64",
        }
    if fmt == "txt":
        return export_payload(request, "txt", "text/plain", to_text(payload))
    return export_payload(request, "md", "text/markdown", to_markdown(payload))


def export_payload(request: ExportRequest, extension: str, mime_type: str, content: str) -> dict:
    filename = f"password-security-lab-{request.report_type}-{request.report_id}.{extension}"
    record_report_export(request.report_id, extension, request.report_type, filename, len(content.encode("utf-8", errors="ignore")), request.include_hash)
    return {
        "success": True,
        "file_path": filename,
        "format": extension,
        "message": f"{extension.upper()} raporu hazırlandı. Dosya indirme işlemi arayüz tarafından tamamlanır.",
        "filename": filename,
        "mime_type": mime_type,
        "content": content,
        "encoding": "utf-8",
    }


def build_export_payload(report: dict, result: dict, request: ExportRequest) -> dict:
    safe_report = redact_sensitive(report)
    safe_result = redact_sensitive(result)
    if not request.include_technical_details:
        safe_report = {
            key: safe_report.get(key)
            for key in ["report_id", "security_verdict", "executive_summary", "risk_score", "entropy", "crack_time", "recommendations"]
        }
    common = {
        "report_id": safe_report.get("report_id"),
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "privacy_note": "Raw parola export içine alınmaz. Hash varsayılan olarak gizlenir veya maskelenir.",
        "security_note": "Bu rapor eğitim ve savunma amaçlıdır. Gerçek sistemlere saldırı veya yetkisiz parola denemesi için kullanılmamalıdır.",
    }
    if request.report_type == "basic":
        return {
            **common,
            "report_type": "basic",
            "security_verdict": safe_report.get("security_verdict"),
            "executive_summary": safe_report.get("executive_summary"),
            "risk_score": safe_report.get("risk_score"),
            "entropy": safe_report.get("entropy"),
            "crack_time": safe_report.get("crack_time"),
            "hash_algorithm_comparison": safe_report.get("hash_algorithm_comparison", []),
            "blocklist_intelligence": safe_report.get("blocklist_intelligence"),
            "token_structure_analysis": safe_report.get("token_structure_analysis"),
            "token_structure_attack_result": safe_report.get("token_structure_attack_result"),
            "semantic_password_intelligence": safe_report.get("semantic_password_intelligence"),
            "semantic_pattern_attack_result": safe_report.get("semantic_pattern_attack_result"),
            "feature_results": {
                "pattern_intelligence": safe_report.get("feature_results", {}).get("pattern_intelligence"),
                "semantic_password_intelligence": safe_report.get("feature_results", {}).get("semantic_password_intelligence"),
                "human_behavior_analysis": safe_report.get("feature_results", {}).get("human_behavior_analysis"),
                "hash_strength_simulator": safe_report.get("feature_results", {}).get("hash_strength_simulator"),
                "dataset_intelligence": safe_report.get("feature_results", {}).get("dataset_intelligence"),
            },
            "found_or_not_found": safe_report.get("found_or_not_found"),
            "result_explanation": safe_report.get("result_explanation"),
            "scenario": safe_report.get("scenario"),
            "attack_budget": safe_report.get("attack_budget"),
            "strict_safety_mode": safe_report.get("strict_safety_mode"),
            "recommendations": safe_report.get("recommendations", [])[:3],
            "result": {
                "found": safe_result.get("found"),
                "attempts": safe_result.get("attempts"),
                "attack_type": safe_result.get("attack_type"),
            },
        }
    if request.report_type == "instructor":
        return {
            **common,
            "report_type": "instructor",
            "security_verdict": safe_report.get("security_verdict"),
            "risk_score": safe_report.get("risk_score"),
            "entropy": safe_report.get("entropy"),
            "pattern_analysis": safe_report.get("pattern_analysis"),
            "token_structure_analysis": safe_report.get("token_structure_analysis"),
            "token_structure_attack_result": safe_report.get("token_structure_attack_result"),
            "semantic_password_intelligence": safe_report.get("semantic_password_intelligence"),
            "semantic_pattern_attack_result": safe_report.get("semantic_pattern_attack_result"),
            "blocklist_intelligence": safe_report.get("blocklist_intelligence"),
            "feature_results": safe_report.get("feature_results"),
            "simulation_performance": safe_report.get("simulation_performance"),
            "theoretical_resistance": safe_report.get("theoretical_resistance"),
            "scenario": safe_report.get("scenario"),
            "attack_budget": safe_report.get("attack_budget"),
            "data_packs_used": safe_report.get("data_packs_used"),
            "plugins_used": safe_report.get("plugins_used"),
            "strict_safety_mode": safe_report.get("strict_safety_mode"),
            "audit_summary": safe_report.get("audit_summary"),
            "education_notes": {
                "reflection_questions": [
                    "Bu parola hangi insan davranışı kalıbını içeriyor?",
                    "Bulunamadı sonucu neden kesin güvenli anlamına gelmez?",
                    "Fast hash ve slow password hash farkı bu raporda nasıl görünüyor?",
                ],
                "key_takeaways": [
                    "Uzunluk tek başına yeterli değildir; pattern analizi gerekir.",
                    "Hash algoritması offline saldırı maliyetini doğrudan etkiler.",
                    "Canlı simülasyon sınırlıdır; büyük alanlar teorik analizle yorumlanır.",
                ],
            },
            "recommendations": safe_report.get("recommendations", []),
        }
    return {**common, "report_type": "technical", "report": safe_report, "result": safe_result}


def unwrap(payload: dict) -> tuple[dict, dict]:
    if "report" in payload:
        return payload.get("report", {}), payload.get("result", {})
    return payload, payload.get("result", {})


def to_text(payload: dict) -> str:
    report, result = unwrap(payload)
    if "executive_summary" in report and report.get("report_type") != "instructor":
        return ReportEngine().to_text(report, result)
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)


def to_markdown(payload: dict) -> str:
    report, result = unwrap(payload)
    summary = report.get("executive_summary", {})
    recommendations = "\n".join(f"- {item}" for item in report.get("recommendations", []))
    semantic = report.get("semantic_password_intelligence", {})
    semantic_attack = report.get("semantic_pattern_attack_result", {})
    timeline = "\n".join(
        f"- {stage.get('name')}: {stage.get('tested')} aday, {stage.get('why_it_failed_or_succeeded')}"
        for stage in report.get("attack_chain_timeline", [])
    )
    return f"""# Password Security Lab Report

## Security Verdict
{report.get("security_verdict", {}).get("summary", "")}

## Summary
- Risk: {report.get("risk_score", {}).get("risk")}
- Score: {summary.get("score")}/100
- Method: {summary.get("method")}
- Attempts: {result.get("attempts")}
- Found: {result.get("found")}

## Why Found / Not Found
{report.get("why_found_or_not_found", "")}

## Semantic Password Intelligence
- Semantic risk: {semantic.get("semantic_risk", "-")}
- Signals: {", ".join(str(item.get("type", "")) for item in semantic.get("signals", [])) or "-"}
- Semantic stage tested: {semantic_attack.get("tested", 0)}
- Note: {semantic.get("privacy_note_tr", "Bu analiz olasılıksaldır; raw parola içermez.")}

## Recommendations
{recommendations or "- Öneri bulunamadı."}

## Attack Chain
{timeline or "- Attack chain kaydı yok."}
"""


def to_html(payload: dict, request: ExportRequest) -> str:
    report, result = unwrap(payload)
    findings = "".join(f"<li>{html.escape(str(item))}</li>" for item in report.get("key_findings", []))
    recommendations = "".join(f"<li>{html.escape(str(item))}</li>" for item in report.get("recommendations", []))
    verdict = report.get("security_verdict", {})
    comparison = report.get("hash_algorithm_comparison") or report.get("theoretical_resistance", {}).get("algorithm_comparison", [])
    blocklist = report.get("blocklist_intelligence", {})
    feature_results = report.get("feature_results", {})
    token_structure = report.get("token_structure_analysis", {})
    token_attack = report.get("token_structure_attack_result", {})
    semantic = report.get("semantic_password_intelligence", {})
    semantic_attack = report.get("semantic_pattern_attack_result", {})
    rows = "".join(
        f"<tr><td>{html.escape(str(row.get('algorithm', '')))}</td><td>{html.escape(str(row.get('speed_class') or row.get('type', '')))}</td>"
        f"<td>{html.escape(str(row.get('cpu_time') or row.get('estimated_cpu_crack_time', '-')))}</td>"
        f"<td>{html.escape(str(row.get('gpu_time') or row.get('estimated_gpu_crack_time', '-')))}</td></tr>"
        for row in comparison[:8]
    )
    return f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><title>Password Security Lab Report</title>
<style>
body{{font-family:Arial,sans-serif;background:#f8fafc;color:#0f172a;line-height:1.55;max-width:980px;margin:32px auto;padding:0 18px}}
.cover{{background:#0b1020;color:#e5edf8;border-radius:18px;padding:28px;margin-bottom:18px}}
.card{{background:#fff;border:1px solid #cbd5e1;border-radius:14px;padding:18px;margin:14px 0;box-shadow:0 10px 30px rgba(15,23,42,.08)}}
.badge{{display:inline-block;padding:6px 10px;border-radius:999px;background:#0ea5e9;color:#fff;font-weight:700}}
table{{width:100%;border-collapse:collapse}}td,th{{border-bottom:1px solid #e2e8f0;padding:8px;text-align:left}}
</style></head><body>
<section class="cover"><p>Password Security Lab</p><h1>{html.escape(request.report_type.title())} Report</h1>
<p>Bu rapor eğitim ve savunma amaçlıdır. Raw parola içermez.</p></section>
<section class="card"><span class="badge">{html.escape(str(verdict.get("label", "Security Verdict")))}</span>
<h2>Security Verdict</h2><p>{html.escape(str(verdict.get("summary", "")))}</p></section>
<section class="card"><h2>Metrics</h2>
<p>Score: {html.escape(str(report.get("risk_score", {}).get("score", "-")))}/100</p>
<p>Entropy: {html.escape(str(report.get("entropy", {}).get("bits", "-")))} bit</p>
<p>Attempts: {html.escape(str(result.get("attempts", "-")))}</p>
<p>Found: {html.escape(str(result.get("found", "-")))}</p></section>
<section class="card"><h2>Hash Comparison</h2><table><tr><th>Algorithm</th><th>Type</th><th>CPU</th><th>GPU</th></tr>{rows}</table></section>
<section class="card"><h2>Official Feature Results</h2>
<p><strong>Pattern Intelligence:</strong> {html.escape(str(feature_results.get("pattern_intelligence", {}).get("summary_tr", "-")))}</p>
<p><strong>Human Behavior:</strong> {html.escape(str(feature_results.get("human_behavior_analysis", {}).get("likely_reason_tr", "-")))}</p>
<p><strong>Dataset Intelligence:</strong> {html.escape(str(feature_results.get("dataset_intelligence", {}).get("summary_tr", "-")))}</p></section>
<section class="card"><h2>Token Structure Attack</h2>
<p>Semantic structure: {html.escape(str(token_structure.get("semantic_structure", "-")))}</p>
<p>Character mask: {html.escape(str(token_structure.get("character_mask", "-")))}</p>
<p>Tested candidates: {html.escape(str(token_attack.get("tested", 0)))}</p>
<p>Found in token stage: {html.escape(str(token_attack.get("found", False)))}</p></section>
<section class="card"><h2>Anlamsal Parola Analizi</h2>
<p>Semantic risk: {html.escape(str(semantic.get("semantic_risk", "-")))}</p>
<p>Summary: {html.escape(str(semantic.get("summary_tr", "-")))}</p>
<p>Signals: {html.escape(", ".join(str(item.get("type", "")) for item in semantic.get("signals", [])) or "-")}</p>
<p>Semantic stage tested: {html.escape(str(semantic_attack.get("tested", 0)))}</p></section>
<section class="card"><h2>Blocklist ve Sızıntı Kontrolü</h2>
<p>Durum: {html.escape("Eşleşme var" if blocklist.get("compromised") else "Seçili kaynaklarda bulunamadı")}</p>
<p>Kaynaklar: {html.escape(", ".join(blocklist.get("sources_used", [])) or "-")}</p>
<p>Gizlilik modu: {html.escape(str(blocklist.get("privacy_mode", "-")))}</p></section>
<section class="card"><h2>Why Found / Not Found</h2><p>{html.escape(str(report.get("why_found_or_not_found", "")))}</p></section>
<section class="card"><h2>Recommendations</h2><ul>{recommendations}</ul></section>
<section class="card"><h2>Key Findings</h2><ul>{findings}</ul></section>
</body></html>"""


def professional_pdf_text(payload: dict, request: ExportRequest) -> str:
    report, result = unwrap(payload)
    verdict = report.get("security_verdict", {})
    summary = report.get("executive_summary", {})
    recommendations = report.get("recommendations", [])[:5]
    comparison = report.get("hash_algorithm_comparison") or report.get("theoretical_resistance", {}).get("algorithm_comparison", [])
    feature_results = report.get("feature_results", {})
    token_structure = report.get("token_structure_analysis", {})
    token_attack = report.get("token_structure_attack_result", {})
    semantic = report.get("semantic_password_intelligence", {})
    semantic_attack = report.get("semantic_pattern_attack_result", {})
    lines = [
        "PASSWORD SECURITY LAB",
        f"{request.report_type.upper()} REPORT",
        f"Tarih: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        "",
        "GIZLILIK NOTU",
        "Raw parola raporda yer almaz. Bu rapor egitim ve savunma amaclidir.",
        "",
        "SECURITY VERDICT",
        f"Karar: {verdict.get('label', '-')}",
        f"Risk: {verdict.get('risk', report.get('risk_score', {}).get('risk', '-'))}",
        f"Ozet: {verdict.get('summary', '-')}",
        "",
        "EXECUTIVE SUMMARY",
        f"Skor: {report.get('risk_score', {}).get('score', summary.get('score', '-'))}/100",
        f"Entropy: {report.get('entropy', {}).get('bits', '-')} bit",
        f"Yontem: {summary.get('method', result.get('attack_type', '-'))}",
        f"Denenen aday: {result.get('attempts', report.get('live_attempts_tested', '-'))}",
        "",
        "WHY FOUND / NOT FOUND",
        str(report.get("why_found_or_not_found", "-")),
        "",
        "OFFICIAL FEATURE RESULTS",
        f"Pattern Intelligence: {feature_results.get('pattern_intelligence', {}).get('summary_tr', '-')}",
        f"Human Behavior: {feature_results.get('human_behavior_analysis', {}).get('likely_reason_tr', '-')}",
        f"Dataset Intelligence: {feature_results.get('dataset_intelligence', {}).get('summary_tr', '-')}",
        f"Token Structure: {token_structure.get('semantic_structure', '-')} / tested {token_attack.get('tested', 0)} / found {token_attack.get('found', False)}",
        f"Semantic Password Intelligence: {semantic.get('semantic_risk', '-')} / signals {len(semantic.get('signals', []))} / tested {semantic_attack.get('tested', 0)}",
        "",
        "HASH ALGORITHM COMPARISON",
    ]
    for row in comparison[:6]:
        lines.append(f"- {row.get('algorithm')}: CPU {row.get('cpu_time') or row.get('estimated_cpu_crack_time')} / GPU {row.get('gpu_time') or row.get('estimated_gpu_crack_time')}")
    lines.extend(["", "TOP RECOMMENDATIONS"])
    lines.extend([f"- {item}" for item in recommendations] or ["- Oneri bulunamadi."])
    if request.report_type == "instructor":
        lines.extend(
            [
                "",
                "CLASSROOM REFLECTION QUESTIONS",
                "- Bu parola hangi insan davranisi kalibini iceriyor?",
                "- Bulunamadi sonucu neden kesin guvenli anlamina gelmez?",
                "- Fast hash ve slow password hash farki bu raporda nasil gorunuyor?",
            ]
        )
    lines.extend(["", "Sayfa 1 - Password Security Lab"])
    return "\n".join(lines)


def simple_pdf_bytes(text: str) -> bytes:
    safe = text.encode("latin-1", errors="replace").decode("latin-1")
    lines = safe.splitlines()[:70]
    content_lines = ["BT", "/F1 11 Tf", "50 790 Td"]
    for line in lines:
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        content_lines.append(f"({escaped}) Tj")
        content_lines.append("0 -14 Td")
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
    return b"".join(output + xref + [trailer])
