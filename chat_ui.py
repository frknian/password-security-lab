"""Floating AI Security Assistant UI for the Streamlit report screen."""

from __future__ import annotations

import hashlib
import html
import json

import streamlit as st

from core.ai_security_assistant import LocalSecurityAssistant, build_assistant_context


INTRO_MESSAGE = (
    "Yeni analiz hazır. Bu rapordaki riskleri, saldırı simülasyonunu ve önerileri açıklayabilirim."
)
NO_REPORT_MESSAGE = "Önce bir parola analizi başlat. Sonrasında raporu açıklayabilirim."

SUGGESTED_QUESTIONS = [
    "Bu raporu özetle",
    "Bu parola neden riskli?",
    "Entropy ne demek?",
    "Hybrid attack neden seçildi?",
    "Policy sonucu ne anlama geliyor?",
    "Hash algoritması güvenli mi?",
    "Bu parolayı nasıl güçlendirebilirim?",
    "Neden bulunamadı / neden bulundu?",
]


def make_report_id(analysis: dict | None, result: dict | None, report: dict | None) -> str:
    if report and report.get("report_id"):
        return str(report["report_id"])
    if not analysis or not result or not report:
        return "no-report"
    payload = {
        "analysis": {
            "length": analysis.get("length"),
            "risk": analysis.get("risk"),
            "score": analysis.get("score"),
            "entropy_bits": analysis.get("entropy_bits"),
            "pattern": analysis.get("pattern"),
        },
        "result": {
            "attack_type": result.get("attack_type"),
            "attempts": result.get("attempts"),
            "found": result.get("found"),
            "algorithm": result.get("algorithm"),
        },
        "report": {
            "coverage": report.get("coverage"),
            "deep_simulation": report.get("deep_simulation", {}),
            "simulation_recommendation": report.get("simulation_recommendation", {}),
        },
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def reset_chat_for_new_analysis(report_id: str, has_report: bool) -> None:
    previous_report_id = st.session_state.get("assistant_current_report_id")
    if previous_report_id == report_id:
        return
    st.session_state.assistant_current_report_id = report_id
    st.session_state.assistant_state = "closed"
    st.session_state.assistant_typing = False
    st.session_state.assistant_last_question = ""
    st.session_state.assistant_context_cache = {}
    st.session_state.assistant_messages = [
        {"role": "assistant", "content": INTRO_MESSAGE if has_report else NO_REPORT_MESSAGE}
    ]


def set_assistant_state(state: str) -> None:
    st.session_state.assistant_state = state


def render_message(message: dict) -> None:
    role = "user" if message.get("role") == "user" else "assistant"
    content = html.escape(str(message.get("content", ""))).replace("\n", "<br>")
    label = "Sen" if role == "user" else "AI Security Assistant"
    st.markdown(
        f"""
        <div class="psl-ai-message psl-ai-message-{role}">
            <div class="psl-ai-message-label">{label}</div>
            <div>{content}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def send_message(question: str, context: dict) -> None:
    text = (question or "").strip()
    if not text:
        return
    st.session_state.assistant_last_question = text
    st.session_state.assistant_typing = True
    st.session_state.assistant_messages.append({"role": "user", "content": text})
    answer = LocalSecurityAssistant().answer(text, context)
    st.session_state.assistant_messages.append({"role": "assistant", "content": answer})
    st.session_state.assistant_typing = False


def render_suggested_questions(context: dict, report_id: str, compact: bool = False) -> None:
    title = "Önerilen sorular" if compact else "Nereden başlamak istersin?"
    st.markdown(f'<div class="psl-ai-suggest-title">{title}</div>', unsafe_allow_html=True)
    for index, question in enumerate(SUGGESTED_QUESTIONS):
        if st.button(question, key=f"assistant-suggest-{report_id}-{index}-{compact}", width="stretch"):
            send_message(question, context)
            st.rerun()


def render_closed_state(has_report: bool, report_id: str) -> None:
    st.markdown(
        f"""
        <div class="psl-ai-closed">
            <div>
                <div class="psl-ai-closed-title">AI Asistan</div>
                <div class="psl-ai-closed-note">{'Yeni analiz hazır' if has_report else 'Rapor bekleniyor'}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if st.button("Raporu Sor", key=f"assistant-open-{report_id}", width="stretch", disabled=not has_report):
        set_assistant_state("open")
        st.rerun()


def render_minimized_state(report_id: str) -> None:
    left, right = st.columns([0.72, 0.28], vertical_alignment="center")
    with left:
        st.markdown(
            """
            <div class="psl-ai-minimized">
                <div class="psl-ai-minimized-title">AI Security Assistant</div>
                <div class="psl-ai-minimized-note">Devam etmek için aç</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with right:
        if st.button("Aç", key=f"assistant-restore-{report_id}", width="stretch"):
            set_assistant_state("open")
            st.rerun()


def render_open_panel(analysis: dict, result: dict, report: dict, report_id: str, expanded: bool) -> None:
    context = build_assistant_context(analysis, result, report)
    state_class = "psl-ai-panel-expanded" if expanded else "psl-ai-panel"
    st.markdown(f'<div class="{state_class}">', unsafe_allow_html=True)

    header_left, header_min, header_expand, header_close = st.columns([0.58, 0.14, 0.14, 0.14], vertical_alignment="center")
    with header_left:
        st.markdown(
            """
            <div class="psl-ai-header-title">AI Security Assistant</div>
            <div class="psl-ai-header-subtitle">Rapor context'i aktif</div>
            """,
            unsafe_allow_html=True,
        )
    with header_min:
        if st.button("Küçült", key=f"assistant-min-{report_id}", width="stretch"):
            set_assistant_state("minimized")
            st.rerun()
    with header_expand:
        next_state = "open" if expanded else "expanded"
        button_label = "Daralt" if expanded else "Büyüt"
        if st.button(button_label, key=f"assistant-expand-{report_id}", width="stretch"):
            set_assistant_state(next_state)
            st.rerun()
    with header_close:
        if st.button("Kapat", key=f"assistant-close-{report_id}", width="stretch"):
            set_assistant_state("closed")
            st.rerun()

    messages = st.session_state.get("assistant_messages", [])
    has_user_message = any(message.get("role") == "user" for message in messages)
    if not has_user_message:
        render_suggested_questions(context, report_id, compact=False)
    else:
        with st.expander("Önerilen sorular", expanded=False):
            render_suggested_questions(context, report_id, compact=True)

    st.markdown('<div class="psl-ai-messages">', unsafe_allow_html=True)
    for message in messages[-10:]:
        render_message(message)
    if st.session_state.get("assistant_typing"):
        st.markdown('<div class="psl-ai-typing">Yanıt hazırlanıyor...</div>', unsafe_allow_html=True)
    st.markdown("</div>", unsafe_allow_html=True)

    with st.form(f"assistant-form-{report_id}", clear_on_submit=True):
        question = st.text_input("Rapora dair soru sor", placeholder="Sorunu yaz...", label_visibility="collapsed")
        submitted = st.form_submit_button("Gönder", width="stretch")
        if submitted:
            send_message(question, context)
            st.rerun()

    st.markdown('<div class="psl-ai-footer">Sadece eğitim ve savunma amaçlıdır.</div>', unsafe_allow_html=True)
    st.markdown("</div>", unsafe_allow_html=True)


def render_floating_ai_assistant(analysis: dict | None, result: dict | None, report: dict | None) -> None:
    has_report = bool(analysis and result and report)
    report_id = make_report_id(analysis, result, report)
    reset_chat_for_new_analysis(report_id, has_report)

    state = st.session_state.get("assistant_state", "closed")
    container_key = "ai_assistant_shell_expanded" if state == "expanded" else "ai_assistant_shell"
    with st.container(border=True, key=container_key):
        if state == "closed":
            render_closed_state(has_report, report_id)
        elif state == "minimized":
            render_minimized_state(report_id)
        elif state == "expanded" and has_report:
            render_open_panel(analysis or {}, result or {}, report or {}, report_id, expanded=True)
        elif has_report:
            render_open_panel(analysis or {}, result or {}, report or {}, report_id, expanded=False)
        else:
            render_closed_state(has_report, report_id)
