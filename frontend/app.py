"""Giao diện web Streamlit tiếng Việt (nền trắng tối giản) cho SafeWeb AI.

Nguyên tắc thiết kế:
- Nền trắng sạch, phân cấp thông tin rõ ràng, không dùng emoji/icon.
- Ngôn ngữ tiếng Việt chuẩn xác, tự nhiên, nhất quán thuật ngữ an ninh mạng.
- Định dạng thời gian theo múi giờ Việt Nam (GMT+7) và việt hóa thông báo lỗi từ API.
- Tuân thủ bảo mật Phần 10: không render HTML chưa sanitize, không khẳng định an toàn tuyệt đối.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import requests
import streamlit as st

API_BASE_URL = os.getenv("SAFEWEB_API_URL", "http://127.0.0.1:8000").rstrip("/")
FIGURES_DIR = Path(__file__).resolve().parents[1] / "reports" / "figures"
VN_TZ = timezone(timedelta(hours=7))

DEMO_CHIPS: dict[str, str] = {
    "Google (Hợp lệ)": "https://www.google.com",
    "YouTube (Hợp lệ)": "https://youtube.com",
    "Wikipedia (Hợp lệ)": "https://wikipedia.org",
    "Giả mạo PayPal (.xyz)": "http://paypal-verify-login.xyz/account/update",
    "Địa chỉ IP + chuyển hướng": "http://192.168.1.50:8080/login?redirect=http://evil.tk",
    "Nhiều subdomain + .tk": "https://secure-login.verify.apple-id.tk/confirm",
    "Giả mạo ký tự @": "http://bank.com@account-verify.cf/wallet",
    "Tên miền Punycode (xn--)": "https://xn--pypal-4ve.com/login/verify",
}

MODEL_OPTIONS: dict[str, str] = {
    "Decision Tree (Mặc định — nhanh, F1 97.44%)": "decision_tree",
    "Random Forest (200 cây — ROC-AUC 0.9971)": "random_forest",
    "Logistic Regression (Tuyến tính — 0.40 ms)": "logistic_regression",
    "Support Vector Machine — LinearSVC (Recall 99.42%)": "svm",
}

BINARY_FEATURES: frozenset[str] = frozenset(
    {
        "has_ip_address",
        "has_https",
        "has_custom_port",
        "suspicious_tld_indicator",
        "has_login_keyword",
        "has_verify_keyword",
        "has_account_keyword",
        "has_security_keyword",
        "has_at_symbol",
        "has_encoded_characters",
        "has_suspicious_redirect_pattern",
        "has_punycode",
    }
)

# (Nhóm, Tên hiển thị tiếng Việt, Giải thích ngắn gọn, dễ hiểu)
FEATURE_META_VI: dict[str, tuple[str, str, str]] = {
    "url_length": ("Cấu trúc URL", "Độ dài URL", "Tổng số ký tự của URL sau khi chuẩn hóa"),
    "hostname_length": ("Cấu trúc URL", "Độ dài tên máy chủ", "Số ký tự phần hostname (không gồm giao thức, cổng và đường dẫn)"),
    "domain_length": ("Cấu trúc URL", "Độ dài tên miền gốc", "Số ký tự của tên miền đăng ký chính (eTLD+1)"),
    "path_length": ("Cấu trúc URL", "Độ dài đường dẫn", "Số ký tự phần đường dẫn (path) phía sau tên miền"),
    "query_length": ("Cấu trúc URL", "Độ dài tham số truy vấn", "Số ký tự phần truy vấn (query) sau dấu '?'"),
    "num_dots": ("Cấu trúc URL", "Số dấu chấm (.)", "Tổng số dấu chấm xuất hiện trong chuỗi URL"),
    "num_hyphens": ("Cấu trúc URL", "Số dấu gạch nối (-)", "Thường tăng cao ở các tên miền giả mạo thương hiệu"),
    "num_underscores": ("Cấu trúc URL", "Số dấu gạch dưới (_)", "Ít xuất hiện trong tên miền hợp chuẩn"),
    "num_slashes": ("Cấu trúc URL", "Số dấu gạch chéo (/)", "Phản ánh mức độ phân cấp đường dẫn của URL"),
    "num_digits": ("Cấu trúc URL", "Số chữ số (0-9)", "Tổng số ký tự chữ số trong chuỗi URL"),
    "num_special_characters": ("Cấu trúc URL", "Số ký tự đặc biệt", "Số ký tự ?, =, &, %, @, :, #, ;, ~... ngoài dấu . - _ /"),
    "num_subdomains": ("Tên miền", "Số tầng tên miền phụ", "Số cấp subdomain trước tên miền gốc (đã chuẩn hóa bỏ tiền tố www.)"),
    "has_ip_address": ("Tên miền", "Sử dụng địa chỉ IP", "Máy chủ dùng địa chỉ IP (IPv4/IPv6/Hex/Số nguyên) thay vì tên miền"),
    "has_https": ("Tên miền", "Giao thức HTTPS", "URL khai báo tường minh https:// (chỉ riêng HTTPS không bảo đảm an toàn)"),
    "has_custom_port": ("Tên miền", "Cổng dịch vụ tùy chỉnh", "URL khai báo cổng khác cổng web mặc định (80/443)"),
    "domain_entropy": ("Tên miền", "Độ ngẫu nhiên tên miền", "Chỉ số Shannon Entropy (bit) đo mức độ phức tạp của hostname"),
    "suspicious_tld_indicator": ("Tên miền", "Phần mở rộng (TLD) rủi ro cao", "Tên miền cấp cao thuộc danh sách TLD thường bị lạm dụng"),
    "has_login_keyword": ("Từ khóa nhạy cảm", "Từ khóa đăng nhập", "Xuất hiện từ khóa liên quan đăng nhập (login)"),
    "has_verify_keyword": ("Từ khóa nhạy cảm", "Từ khóa xác minh", "Xuất hiện từ khóa yêu cầu xác minh (verify, confirm)"),
    "has_account_keyword": ("Từ khóa nhạy cảm", "Từ khóa tài khoản", "Xuất hiện từ khóa tài chính hoặc tài khoản (account, banking, wallet)"),
    "has_security_keyword": ("Từ khóa nhạy cảm", "Từ khóa bảo mật", "Xuất hiện từ khóa bảo mật (secure, password, authentication, update)"),
    "suspicious_keyword_count": ("Từ khóa nhạy cảm", "Số từ khóa nhạy cảm", "Số lượng từ khóa phân biệt khớp trong danh mục 10 từ khóa theo dõi"),
    "has_at_symbol": ("Kỹ thuật", "Chứa ký tự @", "Kỹ thuật chèn phần userinfo trước '@' nhằm che giấu tên miền đích"),
    "has_encoded_characters": ("Kỹ thuật", "Ký tự mã hóa (%XX)", "URL chứa chuỗi mã hóa phần trăm (percent-encoding)"),
    "has_suspicious_redirect_pattern": ("Kỹ thuật", "Mẫu chuyển hướng đáng ngờ", "Xuất hiện '//' sau giao thức, URL nhúng trong đường dẫn hoặc tham số chuyển hướng"),
    "url_entropy": ("Kỹ thuật", "Độ ngẫu nhiên toàn URL", "Chỉ số Shannon Entropy (bit) đo mức độ phức tạp của toàn chuỗi URL"),
    "has_punycode": ("Kỹ thuật", "Tên miền quốc tế (IDN/Punycode)", "Tên miền chứa ký tự ngoài ASCII hoặc tiền tố 'xn--' (nguy cơ giả mạo ký tự)"),
}

SIGNAL_VI_MAP: dict[str, tuple[str, str]] = {
    "IP Address Host": (
        "Dùng địa chỉ IP thay cho tên miền",
        "URL trỏ trực tiếp tới địa chỉ IP thay vì tên miền đăng ký thông thường.",
    ),
    "'@' Userinfo Symbol Detected": (
        "Xuất hiện ký tự '@' trong URL",
        "Ký tự '@' có thể che giấu tên miền thực sự mà trình duyệt sẽ truy cập.",
    ),
    "IDN / Punycode Domain": (
        "Tên miền quốc tế hóa (IDN / Punycode)",
        "Tên miền chứa ký tự ngoài ASCII hoặc nhãn 'xn--'; cần kiểm tra nguy cơ giả mạo ký tự gần giống (homograph).",
    ),
    "Redirect Pattern Observed": (
        "Phát hiện mẫu chuyển hướng đáng ngờ",
        "URL chứa dấu '//' phía sau phần giao thức, nhúng thêm đường dẫn khác hoặc có tham số chuyển hướng.",
    ),
    "Non-Standard Port": (
        "Sử dụng cổng dịch vụ không phổ biến",
        "URL khai báo cổng tường minh khác cổng tiêu chuẩn của web (80 hoặc 443).",
    ),
    "Higher-Abuse TLD Category": (
        "Phần mở rộng tên miền (TLD) có tần suất lạm dụng cao",
        "TLD nằm trong nhóm thường xuất hiện ở các chiến dịch lừa đảo; riêng yếu tố này chưa đủ để kết luận.",
    ),
    "No Explicit HTTPS Scheme": (
        "Không sử dụng giao thức HTTPS",
        "URL dùng HTTP hoặc không ghi rõ giao thức; tuy nhiên có HTTPS cũng không đồng nghĩa trang web an toàn.",
    ),
    "Percent-Encoded Characters": (
        "Chứa ký tự mã hóa phần trăm (%XX)",
        "URL có chuỗi mã hóa %XX, đôi khi được dùng để che giấu từ khóa hoặc đường dẫn.",
    ),
}

CALIBRATION_VI_MAP: dict[str, str] = {
    "isotonic_cv5_group": "Isotonic (5-fold nhóm tên miền)",
    "sigmoid_cv5_group": "Sigmoid / Platt (5-fold nhóm tên miền)",
    "native_verified": "Xác suất gốc (đã kiểm định)",
    "saved_record": "Từ bản ghi lịch sử",
    "none": "Không hiệu chỉnh",
}

EXPLAIN_METHOD_VI_MAP: dict[str, str] = {
    "SHAP TreeExplainer (base tree model)": "SHAP TreeExplainer",
    "Standardized Linear Attribution (exact linear SHAP)": "Phân bổ tuyến tính chuẩn hóa",
    "Feature Value Profile (model-agnostic fallback)": "Hồ sơ đặc trưng",
}

LABEL_VI: dict[str, str] = {
    "Phishing": "Lừa đảo (Phishing)",
    "Benign": "Hợp lệ (Benign)",
}

RISK_LABEL_VI: dict[str, str] = {
    "Low": "Thấp",
    "Medium": "Trung bình",
    "High": "Cao",
}

RISK_BADGE_COLOR: dict[str, str] = {
    "Low": "green",
    "Medium": "orange",
    "High": "red",
}

SEVERITY_VI: dict[str, tuple[str, str]] = {
    "high": ("Mức cảnh báo: Cao", "red"),
    "medium": ("Mức cảnh báo: Trung bình", "orange"),
    "low": ("Mức cảnh báo: Thấp", "blue"),
}

DISCLAIMER_VI: str = (
    "Lưu ý: Kết quả trên là ước lượng xác suất dựa hoàn toàn trên cấu trúc và từ vựng của chuỗi URL "
    "(hệ thống không truy cập trang web, không kiểm tra nội dung HTML, chứng chỉ TLS hay uy tín tên miền). "
    "Thông tin này chỉ hỗ trợ tham khảo và không khẳng định website an toàn tuyệt đối."
)


def _http_session() -> requests.Session:
    """Khởi tạo session HTTP bỏ qua proxy hệ thống khi gọi API trên localhost."""
    sess = requests.Session()
    if "127.0.0.1" in API_BASE_URL or "localhost" in API_BASE_URL:
        sess.trust_env = False
    return sess


def format_vn_timestamp(iso_ts: str) -> str:
    """Chuyển đổi chuỗi thời gian UTC ISO-8601 sang định dạng dễ đọc theo giờ Việt Nam (GMT+7)."""
    if not iso_ts:
        return "Không rõ"
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_vn = dt.astimezone(VN_TZ)
        return dt_vn.strftime("%d/%m/%Y %H:%M:%S (GMT+7)")
    except ValueError:
        return iso_ts


def translate_api_error_vi(raw_detail: str) -> str:
    """Việt hóa thông báo lỗi trả về từ REST API để hiển thị thân thiện hơn."""
    low = raw_detail.lower()
    if "cannot be empty" in low:
        return "Đường dẫn URL không được để trống."
    if "too short" in low:
        return "Đường dẫn URL quá ngắn (tối thiểu 4 ký tự)."
    if "maximum allowed length" in low:
        return "Đường dẫn URL vượt quá giới hạn tối đa 2.048 ký tự."
    if "control characters" in low:
        return "URL chứa ký tự điều khiển không hợp lệ."
    if "whitespace" in low:
        return "URL không được chứa khoảng trắng ở bên trong."
    if "disallowed url scheme" in low or "unsupported" in low:
        return "Giao thức URL không được hỗ trợ. Hệ thống chỉ chấp nhận giao thức http hoặc https."
    if "malformed url scheme" in low:
        return "Cú pháp giao thức không hợp lệ (cần có dạng http:// hoặc https://)."
    if "invalid port" in low:
        return "Số cổng (port) trong URL không hợp lệ (phải nằm trong khoảng 1–65535)."
    if "valid hostname" in low or "valid domain" in low or "empty domain labels" in low:
        return "URL phải chứa tên miền hoặc địa chỉ IP hợp lệ."
    if "invalid characters" in low:
        return "Tên miền chứa ký tự không hợp lệ."
    if "currently unavailable" in low:
        return "Dịch vụ dự đoán hiện chưa sẵn sàng (chưa nạp được tệp mô hình)."
    if "storage error" in low:
        return "Đã xảy ra lỗi khi lưu hoặc đọc dữ liệu lịch sử."
    return raw_detail


def translate_signal_vi(sig: dict[str, str]) -> tuple[str, str, str]:
    raw_title = sig.get("signal", "")
    sev = sig.get("severity", "low")
    if raw_title in SIGNAL_VI_MAP:
        title_vi, detail_vi = SIGNAL_VI_MAP[raw_title]
        return title_vi, detail_vi, sev
    if raw_title.startswith("Sensitive Lure Keywords"):
        return (
            raw_title.replace("Sensitive Lure Keywords", "Xuất hiện từ khóa nhạy cảm"),
            "URL chứa từ khóa trong danh mục theo dõi (có thể gặp ở cả trang đăng nhập hợp lệ lẫn trang lừa đảo).",
            sev,
        )
    if raw_title.startswith("Deep Subdomain Nesting"):
        return (
            raw_title.replace("Deep Subdomain Nesting", "Cấu trúc nhiều tầng tên miền phụ"),
            "Tên miền có từ 2 cấp subdomain trở lên đứng trước tên miền gốc.",
            sev,
        )
    if raw_title.startswith("Extended URL Length"):
        return (
            raw_title.replace("Extended URL Length", "Độ dài URL lớn").replace("chars", "ký tự"),
            "URL dài hơn mức thông thường của tên miền trang chủ; riêng độ dài không phải căn cứ kết luận lừa đảo.",
            sev,
        )
    return raw_title, sig.get("detail", ""), sev


def format_feature_value(feature_key: str, val: Any) -> str:
    """Định dạng giá trị đặc trưng dễ đọc cho người dùng."""
    if feature_key in BINARY_FEATURES:
        return "Có (1)" if int(val) == 1 else "Không (0)"
    if isinstance(val, float) and not val.is_integer():
        return f"{val:.3f}"
    return str(int(val) if isinstance(val, (int, float)) else val)


def api_get(path: str, params: dict[str, Any] | None = None) -> tuple[dict[str, Any] | None, str | None]:
    try:
        with _http_session() as sess:
            resp = sess.get(f"{API_BASE_URL}{path}", params=params, timeout=15)
        if resp.status_code == 200:
            return resp.json(), None
        err = resp.json().get("detail", f"Lỗi HTTP {resp.status_code}")
        return None, translate_api_error_vi(str(err))
    except requests.RequestException:
        return None, (
            f"Không thể kết nối tới API tại {API_BASE_URL}. "
            "Vui lòng kiểm tra máy chủ FastAPI đang chạy ở Terminal 1."
        )
    except ValueError:
        return None, "Phản hồi dữ liệu từ API không hợp lệ."


def api_post(path: str, payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    try:
        with _http_session() as sess:
            resp = sess.post(f"{API_BASE_URL}{path}", json=payload, timeout=20)
        if resp.status_code == 200:
            return resp.json(), None
        try:
            err = resp.json().get("detail", f"Lỗi HTTP {resp.status_code}")
        except ValueError:
            err = f"Lỗi HTTP {resp.status_code}"
        return None, translate_api_error_vi(str(err))
    except requests.RequestException:
        return None, (
            f"Không thể kết nối tới API tại {API_BASE_URL}. "
            "Vui lòng kiểm tra máy chủ FastAPI đang chạy ở Terminal 1."
        )
    except ValueError:
        return None, "Phản hồi dữ liệu từ API không hợp lệ."


def render_risk_gauge(probability: float, risk_level: str) -> None:
    """Vẽ đồng hồ bán nguyệt biểu thị xác suất Phishing trên nền trắng."""
    prob = float(np.clip(probability, 0.0, 1.0))
    accent = {"Low": "#16A34A", "Medium": "#D97706", "High": "#DC2626"}.get(risk_level, "#2563EB")

    fig, ax = plt.subplots(figsize=(4.2, 2.45), facecolor="#FFFFFF")
    ax.set_facecolor("#FFFFFF")

    bg_zones = [
        (180, 126, "#16A34A", 0.15),
        (126, 54, "#D97706", 0.15),
        (54, 0, "#DC2626", 0.15),
    ]
    for theta1, theta2, col, alpha in bg_zones:
        wedge = mpatches.Wedge(
            (0, 0), 1.0, theta2, theta1, width=0.22, facecolor=col, edgecolor="none", alpha=alpha
        )
        ax.add_patch(wedge)

    val_angle = 180.0 - prob * 180.0
    if prob > 0.002:
        fg_wedge = mpatches.Wedge(
            (0, 0), 1.0, val_angle, 180.0, width=0.22, facecolor=accent, edgecolor="none", alpha=0.92
        )
        ax.add_patch(fg_wedge)

    ax.text(
        0,
        0.27,
        f"{prob * 100:.1f}%",
        ha="center",
        va="center",
        fontsize=23,
        fontweight="bold",
        color="#0F172A",
    )
    ax.text(
        0,
        0.04,
        "Xác suất lừa đảo",
        ha="center",
        va="center",
        fontsize=9.5,
        color="#475569",
    )
    ax.text(-0.98, -0.11, "0%", ha="center", va="center", fontsize=8, color="#64748B")
    ax.text(0.0, 1.09, "50%", ha="center", va="center", fontsize=8, color="#64748B")
    ax.text(0.98, -0.11, "100%", ha="center", va="center", fontsize=8, color="#64748B")

    ax.set_xlim(-1.14, 1.14)
    ax.set_ylim(-0.18, 1.18)
    ax.set_aspect("equal")
    ax.axis("off")
    plt.tight_layout(pad=0.2)
    st.pyplot(fig, clear_figure=True)
    plt.close(fig)


def render_local_contribution_chart(top_contributors: list[dict[str, Any]], method: str) -> None:
    """Vẽ biểu đồ mức ảnh hưởng cục bộ của từng đặc trưng (SHAP) trên nền trắng."""
    if not top_contributors:
        st.info("Chưa có dữ liệu phân tích đóng góp đặc trưng cho URL này.")
        return

    df_c = pd.DataFrame(top_contributors).iloc[::-1]
    colors = ["#DC2626" if v > 0 else "#2563EB" for v in df_c["contribution"]]
    labels = []
    for _, row in df_c.iterrows():
        fname = str(row["feature"])
        vi_name = FEATURE_META_VI.get(fname, ("", fname, ""))[1]
        val_txt = format_feature_value(fname, row["value"])
        labels.append(f"{vi_name}: {val_txt}")

    method_vi = EXPLAIN_METHOD_VI_MAP.get(method, method)
    fig, ax = plt.subplots(figsize=(8.4, 4.5), facecolor="#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    bars = ax.barh(labels, df_c["contribution"], color=colors, height=0.6, alpha=0.9)
    ax.axvline(0.0, color="#64748B", linewidth=1.0)

    max_abs = max(float(df_c["contribution"].abs().max()), 0.05)
    pad = max_abs * 0.03
    for bar, val in zip(bars, df_c["contribution"]):
        offset = pad if val >= 0 else -pad
        ha = "left" if val >= 0 else "right"
        ax.text(
            val + offset,
            bar.get_y() + bar.get_height() / 2,
            f"{val:+.3f}",
            va="center",
            ha=ha,
            fontsize=8.5,
            color="#0F172A",
        )

    ax.set_xlabel(
        "Mức ảnh hưởng đến điểm dự đoán (+ tăng nguy cơ Phishing  |  - nghiêng về Hợp lệ)",
        color="#334155",
        fontsize=9.2,
    )
    ax.set_title(
        f"Ảnh hưởng của các đặc trưng đối với URL này ({method_vi})",
        fontweight="bold",
        fontsize=10.5,
        color="#0F172A",
        pad=10,
    )
    ax.tick_params(colors="#1E293B", labelsize=9)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color("#CBD5E1")
    ax.grid(axis="x", linestyle="--", alpha=0.45, color="#CBD5E1")
    ax.set_xlim(-max_abs * 1.32, max_abs * 1.32)
    plt.tight_layout()
    st.pyplot(fig, clear_figure=True)
    plt.close(fig)


def render_sidebar(health: dict[str, Any] | None, health_err: str | None) -> None:
    with st.sidebar:
        st.title("SafeWeb AI")
        st.caption("Hệ thống phát hiện URL lừa đảo bằng Học máy")
        st.divider()

        st.subheader("Trạng thái hệ thống")
        with st.container(border=True):
            if health_err or health is None:
                st.badge("API Ngoại tuyến", color="red")
                st.caption(health_err or "Không thể kết nối máy chủ API.")
                if st.button("Kiểm tra lại kết nối", width="stretch"):
                    st.rerun()
            else:
                if health.get("status") == "ok":
                    st.badge("Đang hoạt động", color="green")
                else:
                    st.badge("Hoạt động hạn chế", color="orange")
                st.write(f"**Mô hình mặc định:** {health.get('model_name', 'Chưa rõ')}")
                st.write(f"**Phiên bản:** `v{health.get('model_version', 'Chưa rõ')}`")
                avail_count = len(health.get("available_models", []))
                if avail_count > 0:
                    st.write(f"**Số mô hình sẵn sàng:** {avail_count}/4 thuật toán")
                st.write(
                    f"**Cơ sở dữ liệu:** {'Sẵn sàng' if health.get('database_ok') else 'Lỗi kết nối'}"
                )

        st.caption("Đồ án môn Học máy bảo mật — Chủ đề 4")


def render_top_banner(health: dict[str, Any] | None) -> None:
    col_title, col_badges = st.columns([3.2, 1.8], vertical_alignment="center")
    with col_title:
        st.title("SafeWeb AI")
        st.caption(
            "Phân tích cấu trúc và từ vựng URL bằng Học máy nhằm hỗ trợ phát hiện sớm đường dẫn lừa đảo (Phishing)"
        )
    with col_badges:
        with st.container(horizontal=True, horizontal_alignment="right"):
            if health and health.get("status") == "ok":
                st.badge("API Trực tuyến", color="green")
                st.badge(f"{health.get('model_name')} v{health.get('model_version')}", color="blue")
            else:
                st.badge("API Ngoại tuyến", color="red")


def render_scanner_tab() -> None:
    with st.container(border=True):
        st.subheader("Kiểm tra đường dẫn URL")
        st.caption(
            "Nhập đầy đủ đường dẫn kèm giao thức (ví dụ: https://youtube.com) hoặc chọn ví dụ bên dưới. "
            "Hệ thống chỉ phân tích cấu trúc chuỗi URL, không truy cập tới trang web đích."
        )

        selected_chip = st.pills(
            "Ví dụ thử nhanh",
            options=list(DEMO_CHIPS.keys()),
            selection_mode="single",
            key="demo_url_pill",
        )
        if selected_chip and st.session_state.get("last_applied_chip") != selected_chip:
            st.session_state.pop("latest_scan", None)
            st.session_state["scanner_url_text"] = DEMO_CHIPS[selected_chip]
            st.session_state["last_applied_chip"] = selected_chip
        elif not selected_chip:
            st.session_state.pop("last_applied_chip", None)

        with st.form("url_scan_form", clear_on_submit=False):
            save_history = st.checkbox(
                "Lưu URL đầy đủ và kết quả vào lịch sử trên máy này",
                value=True,
                help="Bỏ chọn nếu URL chứa thông tin riêng tư. Kết quả vẫn hiển thị trong phiên hiện tại.",
            )
            c_in, c_model, c_btn = st.columns([3.4, 2.0, 1.15], vertical_alignment="bottom")
            url_input = c_in.text_input(
                "Nhập địa chỉ URL",
                key="scanner_url_text",
                max_chars=2048,
                placeholder="Ví dụ: https://youtube.com hoặc http://paypal-verify-login.xyz/account",
            )
            chosen_model_label = c_model.selectbox(
                "Mô hình phân tích",
                options=list(MODEL_OPTIONS.keys()),
                index=0,
            )
            submitted = c_btn.form_submit_button(
                "Phân tích URL", type="primary", width="stretch"
            )

        if submitted:
            st.session_state.pop("latest_scan", None)
            if not url_input.strip():
                st.warning("Vui lòng nhập một địa chỉ URL trước khi phân tích.")
            else:
                payload = {
                    "url": url_input,
                    "save_history": save_history,
                    "model_key": MODEL_OPTIONS[chosen_model_label],
                }
                with st.spinner("Đang trích xuất đặc trưng và dự đoán bằng mô hình học máy..."):
                    res, err = api_post("/api/v1/scan", payload)
                if err or res is None:
                    st.error(f"Không thể phân tích URL: {err}")
                else:
                    st.session_state["latest_scan"] = res

    latest: dict[str, Any] | None = st.session_state.get("latest_scan")
    if latest is None:
        st.info(
            "Nhập một URL ở khung trên, chọn mô hình và nhấn Phân tích URL để xem kết quả phân loại, "
            "xác suất dự đoán và giải thích các yếu tố đóng góp."
        )
        return

    label = latest["prediction_label"]
    label_vi = LABEL_VI.get(label, label)
    prob = float(latest["probability"])
    risk = latest["risk_level"]
    risk_vi = RISK_LABEL_VI.get(risk, risk)
    risk_color = RISK_BADGE_COLOR.get(risk, "blue")
    cal_vi = CALIBRATION_VI_MAP.get(
        str(latest.get("calibration_method", "")),
        str(latest.get("calibration_method", "Không rõ")),
    )
    time_vn = format_vn_timestamp(str(latest.get("analysis_timestamp", "")))
    signals_count = len(latest.get("feature_explanation", {}).get("notable_signals", []))
    raw_url_str = str(latest["url"]).strip()
    missing_scheme = not raw_url_str.lower().startswith(("http://", "https://"))

    with st.container(border=True):
        col_gauge, col_verdict = st.columns([1.15, 2.45], vertical_alignment="center")

        with col_gauge:
            render_risk_gauge(prob, risk)

        with col_verdict:
            if label == "Phishing":
                st.error("Cảnh báo: Mô hình phân loại URL này có nguy cơ lừa đảo (Phishing)")
                features = latest.get("extracted_features", {})
                if features.get("path_length", 0) > 1 or features.get("query_length", 0):
                    st.warning(
                        "Mô hình có thể cảnh báo nhầm ngay cả khi điểm rất cao. "
                        "Các URL hợp lệ trong dữ liệu huấn luyện đều là trang chủ. "
                        "URL này có đường dẫn hoặc tham số truy vấn."
                    )
            elif risk == "Medium":
                st.warning("Cần thận trọng: Mô hình phân loại là Hợp lệ nhưng mức rủi ro ở ngưỡng trung bình")
            else:
                st.success("Hợp lệ (Benign): Không ghi nhận dấu hiệu cấu trúc lừa đảo đáng chú ý")

            with st.container(horizontal=True):
                st.badge(f"Phân loại: {label_vi}", color="red" if label == "Phishing" else "green")
                st.badge(f"Mức rủi ro: {risk_vi}", color=risk_color)
                if latest.get("scan_id") is not None:
                    st.badge(f"Mã quét #{latest['scan_id']}", color="gray")
                else:
                    st.badge("Không lưu vào lịch sử", color="gray")

            st.write("**Địa chỉ URL đã kiểm tra:**")
            st.code(raw_url_str, language=None)
            if latest.get("canonical_url") and latest["canonical_url"] != raw_url_str:
                st.caption(f"Chuỗi URL sau chuẩn hóa RFC 3986: `{latest['canonical_url']}`")

            if missing_scheme:
                st.warning(
                    f"URL bạn nhập đang thiếu giao thức `https://`. Trong tập dữ liệu huấn luyện PhiUSIIL, "
                    f"100% URL hợp lệ đều có `https://`, nên việc nhập thiếu giao thức làm tăng mạnh xác suất cảnh báo. "
                    f"Nếu trang web hỗ trợ HTTPS, hãy thử nhập đầy đủ `https://{raw_url_str}`."
                )

            m1, m2, m3 = st.columns(3)
            m1.metric("Xác suất Phishing", f"{prob * 100:.2f}%")
            m2.metric("Mức rủi ro", risk_vi)
            m3.metric("Dấu hiệu đáng chú ý", f"{signals_count} mục")

            st.write(
                f"**Mô hình:** {latest['model_name']} (`v{latest['model_version']}`)  |  "
                f"**Hiệu chỉnh:** {cal_vi}"
            )
            st.caption(f"Thời điểm kiểm tra: {time_vn}")

        st.info(DISCLAIMER_VI)


def render_threat_analysis_tab() -> None:
    st.subheader("Phân tích rủi ro và giải thích dự đoán")

    latest: dict[str, Any] | None = st.session_state.get("latest_scan")
    if latest is None:
        st.info(
            "Hãy kiểm tra một URL ở tab 1. Quét URL (hoặc chọn một bản ghi từ tab 4. Lịch sử quét) "
            "để xem biểu đồ phân tích đóng góp đặc trưng và bảng 27 thuộc tính chi tiết."
        )
        return

    label = latest["prediction_label"]
    risk = latest["risk_level"]
    risk_vi = RISK_LABEL_VI.get(risk, risk)
    risk_color = RISK_BADGE_COLOR.get(risk, "blue")

    with st.container(border=True):
        c_url, c_prob, c_risk = st.columns([3.0, 1.0, 1.0], vertical_alignment="center")
        with c_url:
            st.caption("Đường dẫn đang phân tích:")
            st.code(latest["url"], language=None)
        with c_prob:
            st.metric("Xác suất Phishing", f"{float(latest['probability']) * 100:.2f}%")
        with c_risk:
            st.caption("Kết quả và mức rủi ro")
            st.badge(LABEL_VI.get(label, label), color="red" if label == "Phishing" else "green")
            st.badge(f"Rủi ro: {risk_vi}", color=risk_color)

    exp = latest.get("feature_explanation", {})
    col_shap, col_signals = st.columns([1.45, 1.0])

    with col_shap:
        with st.container(border=True):
            st.markdown("#### Biểu đồ đóng góp đặc trưng cục bộ (SHAP)")
            st.caption(
                "Cho biết từng đặc trưng đã kéo xác suất dự đoán tăng hay giảm cho riêng URL này "
                "(khác với bảng độ quan trọng toàn cục của toàn mô hình)."
            )
            render_local_contribution_chart(
                exp.get("top_contributors", []),
                method=str(exp.get("method", "SHAP TreeExplainer")),
            )
            st.caption(
                "Lưu ý: Mức đóng góp cao chỉ phản ánh mối tương quan mà mô hình học được từ tập dữ liệu "
                "huấn luyện, không phải bằng chứng trực tiếp khẳng định đây là nguyên nhân gây ra hành vi lừa đảo."
            )

    with col_signals:
        with st.container(border=True):
            st.markdown("#### Dấu hiệu cấu trúc đáng chú ý")
            signals = exp.get("notable_signals", [])
            if not signals:
                st.success("Không ghi nhận dấu hiệu bất thường rõ rệt trên cấu trúc chuỗi URL.")
            else:
                for sig in signals:
                    title_vi, detail_vi, sev = translate_signal_vi(sig)
                    sev_text, sev_color = SEVERITY_VI.get(sev, ("Mức cảnh báo: Thấp", "blue"))
                    with st.container(border=True):
                        st.badge(sev_text, color=sev_color)
                        st.markdown(f"**{title_vi}**")
                        st.caption(detail_vi)

        with st.container(border=True):
            st.markdown("#### Thông tin kỹ thuật của lần phân tích")
            method_vi = EXPLAIN_METHOD_VI_MAP.get(
                str(exp.get("method", "")), str(exp.get("method", "SHAP"))
            )
            st.write(f"- **Mô hình:** {latest['model_name']} (`v{latest['model_version']}`)")
            st.write(f"- **Phương pháp giải thích:** {method_vi}")
            st.write("- **Phạm vi giải thích:** Cục bộ theo từng URL")
            st.write(f"- **Giá trị cơ sở (Base value):** `{exp.get('base_value', 0.0)}`")

    st.markdown("#### Chi tiết 27 đặc trưng đã trích xuất từ URL")
    feats = latest.get("extracted_features", {})
    if feats:
        groups = ["Cấu trúc URL", "Tên miền", "Từ khóa nhạy cảm", "Kỹ thuật"]
        g_tabs = st.tabs(
            [
                "Cấu trúc URL (11)",
                "Tên miền (6)",
                "Từ khóa nhạy cảm (5)",
                "Kỹ thuật (5)",
            ]
        )
        for g_tab, g_name in zip(g_tabs, groups):
            with g_tab:
                rows = []
                for k, v in feats.items():
                    meta = FEATURE_META_VI.get(k, ("Khác", k, ""))
                    if meta[0] == g_name:
                        rows.append(
                            {
                                "Đặc trưng": meta[1],
                                "Tên biến kỹ thuật": k,
                                "Giá trị trích xuất": format_feature_value(k, v),
                                "Mô tả ý nghĩa": meta[2],
                            }
                        )
                st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def render_version_comparison() -> None:
    root = Path(__file__).resolve().parents[1] / "experiments"
    try:
        rc3 = json.loads((root / "1.1.0-rc3/metrics.json").read_text(encoding="utf8"))
        rc4 = json.loads((root / "1.1.0-rc4/metrics.json").read_text(encoding="utf8"))
        extra = json.loads((root / "1.1.0-rc4/external.json").read_text(encoding="utf8"))
    except (OSError, ValueError):
        st.info("Chưa có đủ báo cáo so sánh phiên bản.")
        return
    st.subheader("So sánh các phiên bản Random Forest")
    source = st.radio("Tập kiểm thử", ["EdgePhish", "PhiUSIIL"], horizontal=True)
    key = "edge" if source == "EdgePhish" else "phi"
    old = rc3["models"]["random_forest"]
    scores = [("1.0.0", old["original"][key]), ("RC2", old["rc2"][key]),
              ("RC3", old["rc3"][key]), ("RC4 · mặc định", rc4[key]["default"]),
              ("RC4 · điều chỉnh", rc4[key]["tuned"])]
    rows = []
    for version, score in scores:
        cm = score["confusion_matrix"]
        rows.append({"Phiên bản": version, "Ngưỡng": score["threshold"],
                     "F1": f"{score['f1']:.2%}", "Recall": f"{score['recall']:.2%}",
                     "Tỷ lệ báo nhầm": f"{score['fpr']:.2%}", "Báo nhầm": cm["fp"],
                     "Bỏ sót": cm["fn"], "Brier": round(score["brier_score"], 4),
                     "ECE": round(score["ece_10bin"], 4)})
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    st.caption("RC3 và RC4 đã học từ phần huấn luyện của cả hai nguồn. Brier và ECE càng thấp càng tốt.")
    st.markdown("**Kiểm tra riêng trên URL HTTPS từ Zenodo 22054210**")
    for col, (name, field) in zip(st.columns(3), [
        ("RC3", "rc3"), ("RC4 · 0,50", "rc4_default"), ("RC4 · ngưỡng đã chọn", "rc4_tuned")
    ]):
        col.metric(name, f"{extra[field]}/{extra['kept']}")
    st.caption("Số URL bị cảnh báo trong tập nghi phishing. Nguồn này không có nhóm hợp lệ để đo báo nhầm.")
    st.info("Đây là kết quả thử nghiệm. Lựa chọn ở đây không thay đổi mô hình quét.")


def render_model_performance_tab() -> None:
    render_version_comparison()
    st.divider()
    st.subheader("Đánh giá hiệu năng mô hình")
    st.caption(
        "Toàn bộ chỉ số bên dưới được đánh giá độc lập trên tập kiểm thử gồm 35.165 URL "
        "thuộc 20.660 tên miền hoàn toàn mới (không trùng lặp với tập huấn luyện và tập kiểm định)."
    )

    models_data, err = api_get("/api/v1/models")
    if err or models_data is None:
        st.error(f"Không thể tải dữ liệu hiệu năng mô hình: {err}")
        return

    active = models_data.get("active_model", {})
    if active:
        test_m = active.get("test_metrics", {})
        st.write(
            f"**Mô hình triển khai mặc định:** {active.get('model_name', 'Chưa rõ')} "
            f"(`v{active.get('model_version', '1.0.0')}`) — lựa chọn dựa trên tập kiểm định (Validation)"
        )
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            with st.container(border=True):
                st.metric("Chỉ số F1 (Test)", f"{test_m.get('f1', 0.0) * 100:.2f}%")
                st.caption(f"Độ chính xác: {test_m.get('accuracy', 0.0) * 100:.2f}%")
        with c2:
            with st.container(border=True):
                st.metric("Độ phủ Recall", f"{test_m.get('recall', 0.0) * 100:.2f}%")
                st.caption(f"Precision: {test_m.get('precision', 0.0) * 100:.2f}%")
        with c3:
            with st.container(border=True):
                st.metric("ROC-AUC (Test)", f"{test_m.get('roc_auc', 0.0):.4f}")
                st.caption(f"PR-AUC: {test_m.get('pr_auc', 0.0):.4f}")
        with c4:
            with st.container(border=True):
                st.metric("Tốc độ suy luận", f"{active.get('test_inference_time_ms', 0.0):.2f} ms")
                st.caption(f"Sai số hiệu chỉnh ECE: {test_m.get('ece_10bin', 0.0):.4f}")

    comp = models_data.get("comparison", [])
    if comp:
        with st.container(border=True):
            st.markdown("#### Bảng so sánh 4 thuật toán học máy (Tập kiểm thử độc lập)")
            rows = []
            for item in comp:
                tm = item["test_metrics"]
                cm = tm["confusion_matrix"]
                cal_label = CALIBRATION_VI_MAP.get(
                    item["calibration_method"], item["calibration_method"]
                )
                rows.append(
                    {
                        "Thuật toán": item["model_name"],
                        "Đang dùng": "Có" if item["selected"] else "",
                        "Hiệu chỉnh xác suất": cal_label,
                        "Accuracy": f"{tm['accuracy']*100:.2f}%",
                        "Precision": f"{tm['precision']*100:.2f}%",
                        "Recall": f"{tm['recall']*100:.2f}%",
                        "F1-Score": f"{tm['f1']*100:.2f}%",
                        "ROC-AUC": round(tm["roc_auc"], 4),
                        "PR-AUC": round(tm["pr_auc"], 4),
                        "Brier": round(tm["brier_score"], 4),
                        "ECE": round(tm["ece_10bin"], 4),
                        "Báo nhầm (FP)": cm["fp"],
                        "Bỏ sót (FN)": cm["fn"],
                        "Huấn luyện (s)": round(item["train_time_sec"], 2),
                        "Suy luận (ms)": round(item["inference_time_ms"], 2),
                    }
                )
            st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

    st.markdown("#### Biểu đồ đánh giá thực nghiệm")
    fig_pairs = [
        ("eval_model_comparison.png", "So sánh 4 thuật toán theo các độ đo đánh giá chính"),
        ("eval_confusion_matrices.png", "Ma trận nhầm lẫn của 4 mô hình trên tập kiểm thử độc lập"),
        ("eval_roc_pr_curves.png", "Đường cong ROC và đường cong Precision-Recall"),
        ("eval_calibration_curves.png", "Đường cong kiểm định độ tin cậy xác suất (Calibration Curve)"),
        ("eval_feature_importance.png", "Độ quan trọng đặc trưng toàn cục (Permutation và SHAP)"),
        (
            "eval_ablation_comparison.png",
            "Thí nghiệm loại bỏ đặc trưng thiên lệch (27 đặc trưng đầy đủ so với 23 đặc trưng thuần tên miền/từ vựng)",
        ),
    ]
    for idx in range(0, len(fig_pairs), 2):
        cols = st.columns(2)
        for col, (fname, caption) in zip(cols, fig_pairs[idx : idx + 2]):
            fpath = FIGURES_DIR / fname
            with col:
                with st.container(border=True):
                    if fpath.exists():
                        st.image(str(fpath), caption=caption, width="stretch")
                    else:
                        st.warning(f"Chưa tìm thấy biểu đồ: {fname}")

    err_analysis = models_data.get("error_analysis")
    if err_analysis:
        with st.container(border=True):
            st.markdown("#### Phân tích lỗi báo nhầm (FP) và bỏ sót (FN) của mô hình đang dùng")
            counts = err_analysis.get("counts", {})
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Phát hiện đúng Phishing (TP)", f"{counts.get('tp', 0):,}")
            c2.metric("Phân loại đúng Hợp lệ (TN)", f"{counts.get('tn', 0):,}")
            c3.metric("Cảnh báo nhầm (FP)", f"{counts.get('fp', 0):,}")
            c4.metric("Bỏ sót Phishing (FN)", f"{counts.get('fn', 0):,}")

            fp_p = err_analysis.get("fp_patterns", {})
            fn_p = err_analysis.get("fn_patterns", {})
            st.write(
                f"- **Đặc điểm chính của các trường hợp bỏ sót (FN):** "
                f"{fn_p.get('https_root_no_subdomain_pct', 0)}% là tên miền gốc dùng HTTPS không có subdomain "
                f"và {fn_p.get('zero_suspicious_keywords_pct', 0)}% không chứa từ khóa nhạy cảm nào."
            )
            st.write(
                f"- **Đặc điểm chính của các trường hợp cảnh báo nhầm (FP):** "
                f"{fp_p.get('has_subdomain_pct', 0)}% là website hợp lệ có sử dụng tên miền phụ "
                f"(ví dụ `*.service.gov.uk`, `*.ed.ac.uk`), {fp_p.get('has_hyphens_or_digits_pct', 0)}% có dấu gạch nối "
                f"hoặc chữ số và {fp_p.get('has_suspicious_tld_pct', 0)}% dùng TLD thuộc nhóm rủi ro cao."
            )


def _change_history_page(delta: int) -> None:
    st.session_state["history_page"] += delta


def render_history_tab() -> None:
    st.subheader("Lịch sử kiểm tra URL")
    st.caption("Các lượt quét đã lưu, mới nhất trước. Thống kê phân loại và tệp CSV chỉ gồm trang đang xem.")

    with st.container(border=True):
        c1, c2, c3, c4 = st.columns([1.3, 1.2, 2.2, 1.0])
        label_opt = c1.selectbox(
            "Lọc theo phân loại",
            ["Tất cả", "Lừa đảo (Phishing)", "Hợp lệ (Benign)"],
        )
        risk_opt = c2.selectbox("Lọc theo mức rủi ro", ["Tất cả", "Cao", "Trung bình", "Thấp"])
        search_term = c3.text_input(
            "Tìm kiếm chuỗi trong URL",
            placeholder="Ví dụ: paypal, google, .xyz, 192.168...",
        )
        limit_val = c4.number_input("Số dòng hiển thị", min_value=10, max_value=500, value=50, step=10)

    label_to_api = {"Lừa đảo (Phishing)": "Phishing", "Hợp lệ (Benign)": "Benign"}
    risk_to_api = {"Cao": "High", "Trung bình": "Medium", "Thấp": "Low"}

    params: dict[str, Any] = {"limit": int(limit_val), "offset": 0}
    if label_opt in label_to_api:
        params["label"] = label_to_api[label_opt]
    if risk_opt in risk_to_api:
        params["risk_level"] = risk_to_api[risk_opt]
    if search_term.strip():
        params["search"] = search_term.strip()

    if st.session_state.get("history_filters") != params:
        st.session_state["history_filters"] = params.copy()
        st.session_state["history_page"] = 0
    page = st.session_state["history_page"]
    params["offset"] = page * int(limit_val)
    hist_data, err = api_get("/api/v1/history", params=params)
    if err or hist_data is None:
        st.error(f"Không thể tải lịch sử kiểm tra: {err}")
        return

    items = hist_data.get("items", [])
    total = hist_data.get("total", 0)
    pages = max(1, (total + limit_val - 1) // limit_val)
    if page >= pages:
        st.session_state["history_page"] = pages - 1
        st.rerun()
    if pages > 1:
        with st.container(horizontal=True):
            st.button("Trang trước", disabled=page == 0, on_click=_change_history_page, args=(-1,))
            st.write(f"Trang {page + 1}/{pages}")
            st.button("Trang sau", disabled=page + 1 >= pages, on_click=_change_history_page, args=(1,))

    n_phish = sum(1 for it in items if it["prediction_label"] == "Phishing")
    n_benign = sum(1 for it in items if it["prediction_label"] == "Benign")
    n_high = sum(1 for it in items if it["risk_level"] == "High")
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        with st.container(border=True):
            st.metric("Tổng lượt quét phù hợp", f"{total:,}")
    with k2:
        with st.container(border=True):
            st.metric("Phát hiện Phishing", n_phish)
    with k3:
        with st.container(border=True):
            st.metric("Phân loại Hợp lệ", n_benign)
    with k4:
        with st.container(border=True):
            st.metric("Mức rủi ro cao", n_high)

    if not items:
        st.info("Chưa có bản ghi nào phù hợp với bộ lọc hiện tại. Hãy kiểm tra URL ở tab 1. Quét URL.")
        return

    table_rows = [
        {
            "Mã": it["id"],
            "Địa chỉ URL": it["url"],
            "Phân loại": LABEL_VI.get(it["prediction_label"], it["prediction_label"]),
            "Xác suất Phishing": f"{float(it['probability']) * 100:.2f}%",
            "Mức rủi ro": RISK_LABEL_VI.get(it["risk_level"], it["risk_level"]),
            "Mô hình": f"{it['model_name']} v{it['model_version']}",
            "Thời điểm kiểm tra": format_vn_timestamp(str(it["analysis_timestamp"])),
        }
        for it in items
    ]
    df_hist = pd.DataFrame(table_rows)

    with st.container(border=True):
        st.dataframe(df_hist, width="stretch", hide_index=True)
        csv_bytes = df_hist.to_csv(index=False).encode("utf-8-sig")
        st.download_button(
            label="Tải trang hiện tại (.csv)",
            data=csv_bytes,
            file_name="safeweb_ai_lich_su_quet.csv",
            mime="text/csv",
        )

    with st.container(border=True):
        st.markdown("#### Xem lại phân tích chi tiết từ lịch sử")
        options = {
            f"#{it['id']} — [{LABEL_VI.get(it['prediction_label'], it['prediction_label'])} | {float(it['probability'])*100:.1f}%] {it['url'][:75]}": it
            for it in items
        }
        chosen_key = st.selectbox("Chọn bản ghi cần xem lại", list(options.keys()))
        if st.button("Mở chi tiết ở tab Phân tích mối đe dọa", type="primary"):
            chosen_item = options[chosen_key]
            st.session_state["latest_scan"] = {
                **chosen_item,
                "scan_id": chosen_item["id"],
                "calibration_method": "saved_record",
                "disclaimer": DISCLAIMER_VI,
            }
            st.session_state["history_loaded"] = True
            st.rerun()


def main() -> None:
    st.set_page_config(
        page_title="SafeWeb AI — Phát hiện URL lừa đảo bằng Học máy",
        layout="wide",
    )

    health, health_err = api_get("/api/v1/health")
    render_sidebar(health, health_err)
    render_top_banner(health)
    if st.session_state.pop("history_loaded", False):
        st.success("Đã tải bản ghi. Mở tab 2 để xem biểu đồ và đặc trưng.")

    tab_scan, tab_analysis, tab_perf, tab_hist = st.tabs(
        [
            "1. Quét URL",
            "2. Phân tích mối đe dọa",
            "3. Hiệu năng mô hình",
            "4. Lịch sử quét",
        ]
    )

    with tab_scan:
        render_scanner_tab()
    with tab_analysis:
        render_threat_analysis_tab()
    with tab_perf:
        render_model_performance_tab()
    with tab_hist:
        render_history_tab()


if __name__ == "__main__":
    main()
