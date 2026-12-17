"""SafeWeb's presentation components. Only escaped text enters the HTML templates."""
from html import escape

import altair as alt
import streamlit as st


def percent(value, digits=2):
    return f"{float(value):.{digits}%}".replace(".", ",")


def banner(health, error):
    online = health and health.get("status") == "ok"
    status = "Đang hoạt động" if online else ("Hoạt động hạn chế" if health else "Mất kết nối")
    info = health or {}
    model = escape(str(info.get("model_name") or "Chưa nạp mô hình"))
    version = escape(str(info.get("model_version") or ""))
    st.html(f"""
    <div class="sw-header">
      <div class="sw-brand">
        <div class="sw-shield" aria-hidden="true"></div>
        <div>SafeWeb <span>AI</span></div>
      </div>
      <div class="sw-service"><b class="{'ok' if online else 'off'}">{status}</b>
      <span>{model} &nbsp; {version}</span></div>
    </div>""")
    if not online:
        st.warning(error or "Kiểm tra kết nối API, mô hình và cơ sở dữ liệu trước khi quét.")


def score_card(scan, risk, time):
    p = float(scan["probability"])
    threshold = scan.get("decision_threshold")
    level = scan["risk_level"]
    alert = scan["prediction_label"] == "Phishing"
    color = {"High": "#e64051", "Medium": "#db870c", "Low": "#079779"}[level]
    title = "Có dấu hiệu lừa đảo" if alert else "Mô hình phân loại hợp lệ"
    url = escape(scan["url"])
    marker = ""
    if threshold is not None:
        t = float(threshold)
        marker = f'<span class="sw-mark" style="left:{t:.2%}">Ngưỡng {percent(t, 0)}</span>'
    label = "Địa chỉ trong lịch sử" if "id" in scan else "Địa chỉ đã kiểm tra"
    st.html(f"""
      <section class="sw-result" style="--accent:{color}">
        <div class="sw-dial" style="--value:{p:.5%}">
          <div><strong>{percent(p)}</strong><small>Điểm phishing</small></div>
        </div>
        <div class="sw-summary">
          <div class="sw-kicker">RỦI RO {escape(risk.upper())}</div>
          <h3>{title}</h3>
          <div class="sw-scale">{marker}<i style="left:{p:.5%}"></i></div>
          <small>{label} · {escape(time)}</small>
          <div class="sw-url" dir="ltr">{url}</div>
        </div>
      </section>
    """)


def contributions(items, labels, formatter):
    if not items:
        st.info("Chưa có dữ liệu đóng góp cho lần quét này.")
        return
    rows = [dict(name=labels.get(i["feature"], ("", i["feature"]))[1],
                 value=formatter(i["feature"], i["value"]),
                 delta=float(i["contribution"])) for i in items]
    hover = alt.selection_point(on="pointerover", clear="pointerout", fields=["name"], empty=True)
    chart = alt.Chart(alt.Data(values=rows)).mark_bar(size=18, cornerRadius=3).encode(
        y=alt.Y("name:N", sort=None, title=None, axis=alt.Axis(labelLimit=145, labelFontSize=12)),
        x=alt.X("delta:Q", title="Đóng góp vào điểm gốc", axis=alt.Axis(tickCount=4)),
        color=alt.condition(alt.datum.delta > 0, alt.value("#ec5260"), alt.value("#4285ee")),
        opacity=alt.condition(hover, alt.value(1), alt.value(.52)),
        tooltip=[alt.Tooltip("name:N", title="Đặc trưng"), alt.Tooltip("value:N", title="Giá trị"),
                 alt.Tooltip("delta:Q", title="Đóng góp", format="+.5f")],
    ).add_params(hover).properties(height=280)
    st.altair_chart(chart, width="stretch", alt="Mức đóng góp của các đặc trưng vào điểm mô hình gốc")
    st.caption("Xanh làm giảm điểm, đỏ làm tăng điểm. Chạm hoặc rê chuột để xem giá trị.")


def version_chart(scores):
    rows = [{"version": name.replace(" · mặc định", " gốc").replace(" · điều chỉnh", " chỉnh"),
             "f1": score["f1"], "recall": score["recall"], "fpr": score["fpr"]}
            for name, score in scores]
    metric = st.radio("Chỉ số", ["F1", "Recall", "Tỷ lệ báo nhầm"], horizontal=True,
                      label_visibility="collapsed")
    field = {"F1": "f1", "Recall": "recall", "Tỷ lệ báo nhầm": "fpr"}[metric]
    chart = alt.Chart(alt.Data(values=rows)).mark_bar(size=16, cornerRadiusEnd=4).encode(
        y=alt.Y("version:N", sort=None, title=None, axis=alt.Axis(labelFontSize=12)),
        x=alt.X(field + ":Q", title=None, scale=alt.Scale(domain=[0, 1]),
                axis=alt.Axis(format=".0%", tickCount=5)),
        color=alt.condition(alt.datum.version == "RC11", alt.value("#079779"), alt.value("#568ff0")),
        tooltip=[alt.Tooltip("version:N", title="Phiên bản"),
                 alt.Tooltip("f1:Q", title="F1", format=".2%"),
                 alt.Tooltip("recall:Q", title="Recall", format=".2%"),
                 alt.Tooltip("fpr:Q", title="Báo nhầm", format=".2%")],
    ).properties(height=230)
    st.altair_chart(chart, width="stretch", alt=f"So sánh {metric} của các phiên bản Random Forest")
    st.caption("RC11 được tô xanh lá. F1 và Recall càng cao càng tốt. Tỷ lệ báo nhầm càng thấp càng tốt.")

