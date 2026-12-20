# 🚁 Drone Security Analyst Agent

An intelligent drone surveillance prototype that transforms simulated drone frames and telemetry into actionable security insights using stateful tracking, rule-based reasoning and Generative AI.

## 🎯 Key Features

- 🔍 Keyword-based person and vehicle detection
- 🧠 Stateful Entity Memory and dwell time tracking
- 🚨 Automated security alerts with recommended actions
- 🔋 Drone battery and altitude monitoring
- 🗃️ Searchable frame-by-frame SQLite index
- 🤖 Gemini-powered Q&A with rule-based fallback
- 📊 Interactive Streamlit dashboard
- 🛡️ Alert deduplication and evidence-based AI responses

## 🏗️ System Architecture

Simulated Drone Input
→ Perception Layer
→ Stateful Entity Tracker
→ Alert Rules Engine
→ SQLite Frame Index
→ Streamlit Dashboard & Q&A Agent

## 🛠️ Tech Stack

- **Language:** Python
- **Frontend:** Streamlit
- **Database:** SQLite
- **Generative AI:** Google Gemini API
- **Data Analysis:** Pandas, Altair
- **Testing:** Pytest
- **Deployment:** Streamlit Community Cloud

## 📈 Project Results

| Metric | Result |
|---|---:|
| Frames Processed | 17 |
| Objects Tracked | 4 |
| Activity Logs | 14 |
| Alerts Generated | 8 |
| High-Severity Alerts | 6 |
| Automated Tests Passed | 37/37 |
| Test Pass Rate | 100% |

## ⚙️ Installation & Setup

Install dependencies:

```bash
pip install -r requirements.txt
```

Launch the application:

```bash
streamlit run app.py
```

## 🧪 Automated Testing

```bash
pytest -v
```

✅ All 37 automated test cases passed successfully.

## 🌐 Live Demo

- **Application:** https://drone-security-agent-dprpdgcpvwzkteesfpnivt.streamlit.app/
- **Demo Video:** https://drive.google.com/drive/folders/1oMWds_TrmoDNzInir7lLGwR6nmIrrm5L

## 🚀 Future Enhancements

- Real-time video detection using YOLO
- Live drone telemetry integration
- Multi-drone surveillance
- Unique object tracking IDs
- Semantic search and scalable data storage

## 📌 Project Scope

The current implementation uses simulated text-based
frames. Real-world video processing and physical drone
integration are planned future enhancements.

## 👩‍💻 Developer

**Avani Mohite**

B.Tech – Artificial Intelligence & Data Science

Developed as part of the FlytBase technical assignment.

---

✨ Observe. Remember. Analyse. Alert.
