import os
from datetime import time as dtime, timedelta

import altair as alt
import pandas as pd
import streamlit as st

from core.agent import DroneAgent
from core.index import build_index
from core.logs import VERBS
from core.pipeline import run_pipeline
from core.utils import cap, pretty

st.set_page_config(page_title="Drone Security Analyst", page_icon="🛰️", layout="wide")

SEV_COLORS = {"HIGH": "#e5484d", "MEDIUM": "#f5a623", "LOW": "#3b82f6"}

st.markdown("""
<style>
.card{border-radius:10px;padding:12px 16px;margin-bottom:10px;
      border-left:6px solid #888;background:rgba(128,128,128,0.10)}
.card.HIGH{border-left-color:#e5484d}
.card.MEDIUM{border-left-color:#f5a623}
.card.LOW{border-left-color:#3b82f6}
.badge{display:inline-block;padding:1px 9px;border-radius:999px;font-size:.75rem;
       font-weight:700;color:#fff;margin-right:8px}
.badge.HIGH{background:#e5484d}
.badge.MEDIUM{background:#f5a623}
.badge.LOW{background:#3b82f6}
.rec{opacity:.8;font-size:.9rem;margin-top:4px}
</style>
""", unsafe_allow_html=True)


def load_secrets():
    """On a deployed app the API key comes from Streamlit secrets; locally from .env."""
    try:
        key = st.secrets.get("GEMINI_API_KEY")
    except Exception:
        key = None
    if key and not os.environ.get("GEMINI_API_KEY"):
        os.environ["GEMINI_API_KEY"] = key


load_secrets()


@st.cache_resource(show_spinner="Running the pipeline...")
def load_system():
    frames, tracker, engine = run_pipeline()
    index = build_index(frames, engine.alerts)
    agent = DroneAgent(frames, tracker, engine, index)
    return frames, tracker, engine, index, agent


@st.cache_data(show_spinner=False)
def get_summary(use_llm: bool, _agent):
    text = _agent.summary(use_llm=use_llm)
    return text, _agent.last_error


frames, tracker, engine, idx, agent = load_system()
alerts = idx.alerts()

if "chat" not in st.session_state:
    st.session_state.chat = []

# ---------------- sidebar ----------------
with st.sidebar:
    st.header("Controls")
    has_key = bool(os.getenv("GEMINI_API_KEY"))
    use_llm = st.toggle("Phrase answers with Gemini", value=has_key, disabled=not has_key)
    if not has_key:
        st.caption("No API key found, so the agent runs in rule-based mode. "
                   "It is fully functional.")
    st.divider()
    st.markdown(
        "**Pipeline**\n\n"
        "1. Telemetry and frames in\n"
        "2. Parse into detections\n"
        "3. Entity tracker (memory)\n"
        "4. Alert rules engine\n"
        "5. SQLite frame index\n"
        "6. Q&A agent")

# ---------------- header ----------------
st.title("🛰️ Drone Security Analyst Agent")
st.caption("Docked-drone monitoring · simulated day of telemetry and frames · "
           "rule-based alerts · queryable frame index")

last = frames[-1].telemetry
k1, k2, k3, k4, k5 = st.columns(5)
k1.metric("Frames processed", len(frames))
k2.metric("Objects tracked", len(tracker.entities))
k3.metric("Alerts raised", len(alerts))
k4.metric("High severity", sum(a["severity"] == "HIGH" for a in alerts))
k5.metric("Battery (last frame)", f"{last.battery_pct:.0f}%")

tab_over, tab_logs, tab_alerts, tab_index, tab_chat = st.tabs(
    ["Overview", "Logs", "Alerts", "Frame index", "Ask the agent"])

# ---------------- overview ----------------
with tab_over:
    st.subheader("Day summary")
    summary, err = get_summary(use_llm, agent)
    st.info(summary)
    if use_llm and err is None:
        st.caption("Phrased by Gemini from the retrieved log and alerts.")
    elif use_llm:
        st.caption(f"Rule-based summary (Gemini unavailable: {err[:120]})")
    else:
        st.caption("Rule-based summary.")

    st.subheader("Event timeline")
    rows = [{"time": pd.to_datetime(r["ts"]), "lane": cap(r["name"]), "kind": "Sighting",
             "detail": f"{VERBS[r['action']]} {pretty(r['zone'])}"} for r in idx.by_object("")]
    rows += [{"time": pd.to_datetime(a["ts"]), "lane": "ALERTS", "kind": a["severity"],
              "detail": a["message"]} for a in alerts]
    tl = pd.DataFrame(rows)
    lanes = ["ALERTS"] + sorted(l for l in tl["lane"].unique() if l != "ALERTS")
    timeline = alt.Chart(tl).mark_circle(size=150, opacity=0.9).encode(
        x=alt.X("time:T", title="Time of day", axis=alt.Axis(format="%H:%M")),
        y=alt.Y("lane:N", sort=lanes, title=None),
        color=alt.Color("kind:N", title="Type", scale=alt.Scale(
            domain=["Sighting", "LOW", "MEDIUM", "HIGH"],
            range=["#14b8a6", SEV_COLORS["LOW"], SEV_COLORS["MEDIUM"], SEV_COLORS["HIGH"]])),
        tooltip=[alt.Tooltip("time:T", format="%H:%M", title="Time"),
                 alt.Tooltip("lane:N", title="Object"), "kind", "detail"],
    ).properties(height=280)
    st.altair_chart(timeline)

    st.subheader("Drone telemetry")
    tel = pd.DataFrame([{"time": f.ts, "Battery %": f.telemetry.battery_pct,
                         "Altitude m": f.telemetry.altitude_m} for f in frames]).set_index("time")
    t1, t2 = st.columns(2)
    t1.caption("Battery (%)")
    t1.line_chart(tel[["Battery %"]])
    t2.caption("Altitude (m)")
    t2.line_chart(tel[["Altitude m"]])

    st.subheader("Tracked objects (agent memory)")
    st.dataframe(pd.DataFrame([{
        "Object": cap(e.key), "Type": e.label,
        "First seen": e.first_seen.strftime("%H:%M"), "Last seen": e.last_seen.strftime("%H:%M"),
        "Sightings": e.sightings, "Entries": e.entries, "Exits": e.exits,
        "Zones": ", ".join(pretty(z) for z in sorted(e.zones_visited)),
    } for e in tracker.entities.values()]), hide_index=True)

# ---------------- logs ----------------
with tab_logs:
    det = pd.DataFrame(idx.by_object(""))
    det["Time"] = det["ts"].str[11:16]
    det["Log"] = [f"{cap(n)} {VERBS[a]} {pretty(z)}, {t}."
                  for n, a, z, t in zip(det["name"], det["action"], det["zone"], det["Time"])]
    types = sorted(det["label"].unique())
    chosen = st.multiselect("Object types", types, default=types)
    shown = det[det["label"].isin(chosen)]
    st.caption(f"{len(shown)} log entries")
    with st.container(height=450):
        for line in shown["Log"]:
            st.markdown(f"- {line}")

# ---------------- alerts ----------------
with tab_alerts:
    a1, a2, a3 = st.columns(3)
    for col, sev in zip((a1, a2, a3), ("HIGH", "MEDIUM", "LOW")):
        col.metric(sev.title(), sum(a["severity"] == sev for a in alerts))
    picked = st.multiselect("Severity", ["HIGH", "MEDIUM", "LOW"],
                            default=["HIGH", "MEDIUM", "LOW"])
    for a in alerts:
        if a["severity"] not in picked:
            continue
        st.markdown(
            f'<div class="card {a["severity"]}">'
            f'<span class="badge {a["severity"]}">{a["severity"]}</span>'
            f'<b>{a["ts"][11:16]}</b> · {a["rule"].replace("_", " ").title()}<br>'
            f'{a["message"]}'
            f'<div class="rec">➜ {a["recommendation"]}</div></div>',
            unsafe_allow_html=True)

# ---------------- frame index ----------------
with tab_index:
    mode = st.radio("Search by", ["Object", "Time window", "Description text"], horizontal=True)
    if mode == "Object":
        term = st.text_input("Object type or name", value="truck",
                             help="Try: person, truck, van, red car, F150")
        results = pd.DataFrame(idx.by_object(term.strip())) if term.strip() else pd.DataFrame()
        cols = ["frame_id", "time", "name", "action", "zone", "description"]
    elif mode == "Time window":
        start, end = st.slider("Time window", min_value=dtime(0, 0), max_value=dtime(23, 59),
                               value=(dtime(0, 0), dtime(1, 0)), step=timedelta(minutes=1),
                               format="HH:mm")
        results = pd.DataFrame(idx.by_time(start.strftime("%H:%M"), end.strftime("%H:%M")))
        cols = ["frame_id", "time", "description", "zone", "altitude_m", "battery_pct"]
    else:
        text = st.text_input("Text in frame description", value="fence")
        results = pd.DataFrame(idx.search_text(text.strip())) if text.strip() else pd.DataFrame()
        cols = ["frame_id", "time", "description", "zone", "altitude_m", "battery_pct"]

    if results.empty:
        st.warning("No frames matched.")
    else:
        results["time"] = results["ts"].str[11:16]
        st.caption(f"{len(results)} results")
        st.dataframe(results[cols], hide_index=True)

        fid = st.selectbox("Inspect a frame",
                           sorted(int(x) for x in results["frame_id"].unique()))
        frame = idx.get_frame(fid)
        st.markdown(f"**Frame {fid} · {frame['ts'][11:16]}** — {frame['description']}")
        st.caption(f"Telemetry: zone {pretty(frame['zone'])} · altitude "
                   f"{frame['altitude_m']:.0f} m · battery {frame['battery_pct']:.0f}%")
        if frame["detections"]:
            st.dataframe(pd.DataFrame(frame["detections"]), hide_index=True)
        else:
            st.caption("No objects detected in this frame.")
        for a in (x for x in alerts if x["frame_id"] == fid):
            st.warning(f"[{a['severity']}] {a['message']}")

# ---------------- chat ----------------
with tab_chat:
    history = st.container()
    samples = ["What objects were in the video?", "Show all truck events",
               "Any alerts at midnight?", "Anything suspicious near the fence?",
               "What happened between 08:00 and 09:00?", "Summarise the day"]
    st.caption("Try a sample question:")
    cols = st.columns(3)
    clicked = None
    for i, s in enumerate(samples):
        if cols[i % 3].button(s, key=f"sample_{i}"):
            clicked = s
    if st.button("Clear chat"):
        st.session_state.chat = []

    typed = st.chat_input("Ask about the footage...")
    question = typed or clicked
    if question:
        st.session_state.chat.append({"q": question, "r": agent.ask(question, use_llm=use_llm)})

    with history:
        if not st.session_state.chat:
            st.info("Ask a question below, or pick a sample.")
        for item in st.session_state.chat:
            res = item["r"]
            with st.chat_message("user"):
                st.markdown(item["q"])
            with st.chat_message("assistant"):
                if res["mode"] == "llm":
                    st.markdown(res["answer"])
                    with st.expander("Facts used"):
                        for fact in res["facts"]:
                            st.markdown(f"- {fact}")
                else:
                    for fact in res["facts"] or [res["answer"]]:
                        st.markdown(f"- {fact}")
                st.caption(f"intent: {res['intent']} · answered by "
                           f"{'Gemini' if res['mode'] == 'llm' else 'rules'}")

                