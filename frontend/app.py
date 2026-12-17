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

import pandas as pd
import requests
import streamlit as st

from frontend.presentation import banner, contributions, percent, score_card, version_chart
from frontend.exports import csv_results, pdf_report, read_urls

API_BASE_URL = os.getenv("SAFEWEB_API_URL", "http://127.0.0.1:8000").rstrip("/")
FIGURES_DIR = Path(__file__).resolve().parents[1] / "reports" / "figures"
VN_TZ = timezone(timedelta(hours=7))

DEMO_CHIPS: dict[str, str] = {
    "Google": "https://www.google.com",
    "YouTube": "https://youtube.com",
    "Wikipedia": "https://wikipedia.org",
    "Giả mạo PayPal": "http://paypal-verify-login.xyz/account/update",
    "IP chuyển hướng": "http://192.168.1.50:8080/login?redirect=http://evil.tk",
    "Tên miền phụ": "https://secure-login.verify.apple-id.tk/confirm",
    "Ký tự @": "http://bank.com@account-verify.cf/wallet",
    "Punycode": "https://xn--pypal-4ve.com/login/verify",
}

RC11_MODELS = {
    "Random Forest": "forest_rc11", "Decision Tree": "tree_rc11",
    "Logistic Regression": "lr_rc11", "SVM (LinearSVC)": "svm_rc11",
}
BASELINES = {
    "Decision Tree": "decision_tree", "Random Forest": "random_forest",
    "Logistic Regression": "logistic_regression", "SVM (LinearSVC)": "svm",
}
RESEARCH_MODELS = {
    "Random Forest RC10": "forest_rc10",
    "Random Forest RC5": "forest_rc5",
    **{f"{label} 1.0.0": key for label, key in BASELINES.items()},
}
RC11_DIR = Path(__file__).resolve().parents[1] / "experiments" / "1.1.0-rc11"


def model_picker() -> str:
    label = st.selectbox(
        "Mô hình phân tích · RC11", list(RC11_MODELS), key="scan_model_rc11",
        format_func=lambda name: name + " · Mặc định" if name == "Random Forest" else name,
    )
    key = RC11_MODELS[label]
    detail = {"forest_rc11": "105 cây", "tree_rc11": "Độ sâu tối đa 24",
              "lr_rc11": "Hồi quy logistic chuẩn hóa", "svm_rc11": "SVM tuyến tính chuẩn hóa"}[key]
    st.caption(f"3 nguồn · 475.989 mẫu · 35 đặc trưng · {detail} · Hiệu chỉnh isotonic")
    return key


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
        "doc_section",
        "file_page",
    }
)

# (Nhóm, Tên hiển thị tiếng Việt, Giải thích ngắn gọn, dễ hiểu)
FEATURE_META_VI: dict[str, tuple[str, str, str]] = {
    "url_length": ("Cấu trúc URL", "Độ dài URL", "Tổng số ký tự của URL sau khi chuẩn hóa"),
    "hostname_length": ("Cấu trúc URL", "Độ dài tên máy chủ", "Số ký tự phần hostname (không gồm giao thức, cổng và đường dẫn)"),
    "domain_length": ("Cấu trúc URL", "Độ dài tên miền gốc", "Số ký tự của tên miền đăng ký chính (eTLD+1)"),
    "path_length": ("Cấu trúc URL", "Độ dài đường dẫn", "Số ký tự phần đường dẫn (path) phía sau tên miền"),
    "query_length": ("Cấu trúc URL", "Độ dài truy vấn", "Số ký tự phần truy vấn (query) sau dấu '?'"),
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
    "domain_entropy": ("Tên miền", "Độ ngẫu nhiên miền", "Chỉ số Shannon Entropy (bit) đo mức độ phức tạp của hostname"),
    "suspicious_tld_indicator": ("Tên miền", "TLD rủi ro cao", "Tên miền cấp cao thuộc danh sách TLD thường bị lạm dụng"),
    "has_login_keyword": ("Từ khóa nhạy cảm", "Từ khóa đăng nhập", "Xuất hiện từ khóa liên quan đăng nhập (login)"),
    "has_verify_keyword": ("Từ khóa nhạy cảm", "Từ khóa xác minh", "Xuất hiện từ khóa yêu cầu xác minh (verify, confirm)"),
    "has_account_keyword": ("Từ khóa nhạy cảm", "Từ khóa tài khoản", "Xuất hiện từ khóa tài chính hoặc tài khoản (account, banking, wallet)"),
    "has_security_keyword": ("Từ khóa nhạy cảm", "Từ khóa bảo mật", "Xuất hiện từ khóa bảo mật (secure, password, authentication, update)"),
    "suspicious_keyword_count": ("Từ khóa nhạy cảm", "Số từ khóa nhạy cảm", "Số lượng từ khóa phân biệt khớp trong danh mục 10 từ khóa theo dõi"),
    "has_at_symbol": ("Kỹ thuật", "Chứa ký tự @", "Kỹ thuật chèn phần userinfo trước '@' nhằm che giấu tên miền đích"),
    "has_encoded_characters": ("Kỹ thuật", "Ký tự mã hóa (%XX)", "URL chứa chuỗi mã hóa phần trăm (percent-encoding)"),
    "has_suspicious_redirect_pattern": ("Kỹ thuật", "Mẫu chuyển hướng đáng ngờ", "Xuất hiện '//' sau giao thức, URL nhúng trong đường dẫn hoặc tham số chuyển hướng"),
    "url_entropy": ("Kỹ thuật", "Độ ngẫu nhiên URL", "Chỉ số Shannon Entropy (bit) đo mức độ phức tạp của toàn chuỗi URL"),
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

FEATURE_META_VI.update({
    "doc_section": ("Cấu trúc URL", "Mục tài liệu", "Nhãn tên miền phụ hoặc thư mục thường gặp trên trang tài liệu."),
    "host_digits": ("Tên miền", "Chữ số trong máy chủ", "Số chữ số trong tên máy chủ."),
    "host_hyphens": ("Tên miền", "Gạch nối trong máy chủ", "Số dấu gạch nối trong tên máy chủ."),
    "longest_label": ("Tên miền", "Nhãn dài nhất", "Độ dài phần dài nhất giữa các dấu chấm."),
    "suffix_length": ("Tên miền", "Độ dài hậu tố", "Số ký tự trong hậu tố công cộng."),
    "path_digits": ("Cấu trúc URL", "Chữ số trong đường dẫn", "Số chữ số trong phần đường dẫn."),
    "file_page": ("Cấu trúc URL", "Đuôi tệp tài liệu", "Đường dẫn có đuôi HTML, HTM hoặc PDF."),
    "longest_segment": ("Cấu trúc URL", "Đoạn đường dẫn dài nhất", "Độ dài phần dài nhất giữa các dấu gạch chéo."),
})

CALIBRATION_VI_MAP: dict[str, str] = {
    "isotonic_group_holdout": "Isotonic trên tập miền riêng",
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
    "Lưu ý: Kết quả trên là điểm ước lượng dựa hoàn toàn trên cấu trúc và từ vựng của chuỗi URL "
    "(hệ thống không truy cập trang web, không kiểm tra nội dung HTML, chứng chỉ TLS hay uy tín tên miền). "
    "Thông tin này chỉ hỗ trợ tham khảo và không khẳng định website an toàn tuyệt đối."
)


def _http_session() -> requests.Session:
    """Khởi tạo session HTTP bỏ qua proxy hệ thống khi gọi API trên localhost."""
    sess = requests.Session()
    if "127.0.0.1" in API_BASE_URL or "localhost" in API_BASE_URL:
        sess.trust_env = False
    return sess


def format_vn_timestamp(iso_ts: str, *, milliseconds: bool = False) -> str:
    """Chuyển đổi chuỗi thời gian UTC ISO-8601 sang định dạng dễ đọc theo giờ Việt Nam (GMT+7)."""
    if not iso_ts:
        return "Không rõ"
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_vn = dt.astimezone(VN_TZ)
        stamp = dt_vn.strftime("%d/%m/%Y %H:%M:%S")
        if milliseconds:
            stamp += f".{dt_vn.microsecond // 1000:03d}"
        return stamp + " (GMT+7)"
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


SECTIONS = ["Quét URL", "Phân tích", "Hiệu năng", "Lịch sử", "Quét CSV"]


@st.cache_data(max_entries=16, show_spinner=False)
def _cached_pdf_bytes(scan_json: str) -> bytes:
    """Memoize rendered PDF bytes so unrelated Streamlit reruns avoid regenerating PDFs."""
    return pdf_report(json.loads(scan_json), {k: v[1] for k, v in FEATURE_META_VI.items()})


def build_scan_pdf(scan: dict[str, Any]) -> bytes:
    exp = scan.get("feature_explanation") or {}
    payload = {
        "url": scan["url"],
        "analysis_timestamp": scan["analysis_timestamp"],
        "model_name": scan["model_name"],
        "model_version": scan["model_version"],
        "prediction_label": scan["prediction_label"],
        "probability": scan["probability"],
        "decision_threshold": scan["decision_threshold"],
        "feature_explanation": {
            "score_space": exp.get("score_space"),
            "top_contributors": exp.get("top_contributors", [])[:8],
        },
    }
    return _cached_pdf_bytes(json.dumps(payload, sort_keys=True, ensure_ascii=False))


def _show_analysis():
    st.session_state["analysis_request"] = st.session_state.get("analysis_request", 0) + 1
    st.session_state["focus_analysis"] = True


def _example_changed():
    choice = st.session_state.get("demo_url_pill")
    if not choice:
        return
    # A form can hold an unsent browser draft. Remount both the form and the
    # text field, so that draft cannot replace the example during submission.
    st.session_state["scanner_revision"] = st.session_state.get("scanner_revision", 0) + 1
    st.session_state["example_url"] = DEMO_CHIPS[choice]
    st.session_state["demo_url_pill"] = None
    st.session_state.pop("latest_scan", None)
    st.session_state.pop("comparison_rows", None)


def render_scanner_tab() -> None:
    revision = st.session_state.get("scanner_revision", 0)
    suffix = f"_{revision}" if revision else ""
    with st.container(key="scanner"):
        st.markdown("## Kiểm tra nguy cơ lừa đảo")
        st.caption("Dán đường dẫn để phân tích. SafeWeb AI không mở trang đích.")
        with st.form("url_scan_form" + suffix, border=False):
            c_in, c_btn = st.columns([4.3, 1.15], vertical_alignment="center", gap="small")
            url_input = c_in.text_input(
                "Nhập địa chỉ URL", key="scanner_url_text" + suffix,
                value=st.session_state.get("example_url", ""),
                placeholder="https://example.com", icon=":material/link:",
                max_chars=2048, label_visibility="collapsed",
            )
            submitted = c_btn.form_submit_button("Phân tích URL", type="primary", width="stretch")
        st.pills("Thử nhanh", list(DEMO_CHIPS), key="demo_url_pill", on_change=_example_changed)
        save_history = st.checkbox("Lưu tên miền và kết quả trong 30 ngày", key="save_scan")
        with st.expander("Tùy chọn nâng cao", icon=":material/tune:"):
            selected_key = model_picker()
            save_full_url = st.checkbox(
                "Lưu cả URL đầy đủ (có thể chứa thông tin riêng tư)",
                disabled=not save_history, key="save_full",
            )
            st.caption("Lịch sử được dùng chung trên máy này. Tắt lưu nếu đường dẫn có thông tin riêng tư.")
        if submitted:
            st.session_state.pop("latest_scan", None)
            st.session_state.pop("comparison_rows", None)
            if not url_input.strip():
                st.warning("Vui lòng nhập địa chỉ URL.")
                return
            payload = dict(url=url_input.strip(), save_history=save_history,
                           save_full_url=save_history and save_full_url,
                           model_key=selected_key)
            with st.spinner("Đang phân tích đường dẫn…"):
                res, err = api_post("/api/v1/scan", payload)
            if err or res is None:
                st.error(f"Không thể phân tích URL. {err}")
            elif res.get("url") != payload["url"]:
                st.error("URL trả về không khớp với yêu cầu. Vui lòng quét lại.")
            else:
                st.session_state["latest_scan"] = res
                if res.get("scan_id"):
                    st.session_state["history_page"] = 0

    latest = st.session_state.get("latest_scan")
    if latest is None or "id" in latest:
        return
    with st.container(key="verdict"):
        risk = RISK_LABEL_VI[latest["risk_level"]]
        score_card(latest, risk, format_vn_timestamp(latest["analysis_timestamp"]))
        if not latest["url"].lower().startswith(("http://", "https://")):
            st.warning("URL thiếu giao thức. Hãy nhập địa chỉ đầy đủ để tránh làm sai lệch điểm.")
        if latest["prediction_label"] == "Benign" and latest["risk_level"] == "Medium":
            st.warning("Điểm dưới ngưỡng phân loại nhưng rủi ro ở mức trung bình. Hãy thận trọng.")
        saved = f"Đã lưu bản ghi #{latest['scan_id']}" if latest.get("scan_id") else "Không lưu lịch sử"
        st.caption(f"{latest['model_name']} {latest['model_version']} · {saved} · "
                   "Kết quả chỉ dựa trên chuỗi URL, không bảo đảm trang web an toàn.")
        with st.container(horizontal=True, gap="small"):
            st.button("Xem phân tích", on_click=_show_analysis, icon=":material/analytics:")
            compare = st.button("So sánh 4 mô hình RC11", icon=":material/compare_arrows:")
            st.download_button(
                "Tải báo cáo PDF", build_scan_pdf(latest),
                file_name="safeweb-report.pdf", mime="application/pdf", on_click="ignore",
                icon=":material/download:", help="Báo cáo chỉ hiển thị tên máy chủ và kết quả.",
            )
        with st.expander("Thông tin lần quét"):
            st.write("Hiệu chỉnh", CALIBRATION_VI_MAP.get(latest["calibration_method"], "Không rõ"))
            if latest.get("canonical_url") != latest["url"]:
                st.caption("URL chuẩn hóa")
                st.code(latest["canonical_url"], language=None, wrap_lines=True)
            if latest["model_name"] == "Random Forest" and latest["model_version"] == "1.1.0-rc11":
                st.caption("Random Forest dùng ngưỡng 34% cho HTTPS có đường dẫn, 51% cho các URL khác. "
                           "Trên PhreshPhish, 15,49% URL hợp lệ bị cảnh báo nhầm.")
            st.caption(DISCLAIMER_VI)
        if compare:
            st.session_state["comparison_rows"] = compare_models(latest["url"], RC11_MODELS)
        if st.session_state.get("comparison_rows"):
            st.dataframe(pd.DataFrame(st.session_state["comparison_rows"]), hide_index=True, width="stretch")
            st.caption("Cả bốn mô hình RC11 học trên cùng dữ liệu. Mỗi mô hình có ngưỡng riêng.")


def compare_models(url: str, models: dict[str, str]) -> list[dict]:
    rows = []
    for label, key in models.items():
        data, err = api_post(
            "/api/v1/scan",
            {"url": url, "model_key": key, "save_history": False, "include_explanation": False},
        )
        if err or not data or data.get("url") != url:
            st.warning(f"Không thể đối chiếu {label}. {err or 'URL trả về không khớp.'}")
            continue
        rows.append({"Mô hình": data["model_name"], "Phiên bản": data["model_version"],
                     "Điểm phishing": percent(data["probability"]),
                     "Ngưỡng": percent(data["decision_threshold"], 0),
                     "Kết quả": LABEL_VI[data["prediction_label"]]})
    return rows


def render_research() -> None:
    with st.expander("Chế độ nghiên cứu nâng cao", icon=":material/science:"):
        st.caption("Thử phiên bản cũ trên cùng URL. Kết quả chỉ hiện ở đây, không ghi lịch sử "
                   "và không thay đổi mô hình quét chính.")
        with st.form("research_form", border=False):
            url = st.text_input("URL nghiên cứu", placeholder="https://example.com/about",
                                max_chars=2048, key="research_url").strip()
            selected = st.multiselect("Mô hình đối chiếu", list(RESEARCH_MODELS),
                                      default=[label for label in RESEARCH_MODELS if label.endswith("1.0.0")],
                                      key="research_models")
            st.caption("RC10 dùng 35 đặc trưng từ 3 nguồn. RC5 dùng 27 đặc trưng từ 2 nguồn, "
                       "chưa hiệu chỉnh. Bản 1.0.0 chỉ học từ PhiUSIIL với 27 đặc trưng.")
            submitted = st.form_submit_button("Chạy đối chiếu", icon=":material/compare_arrows:")
        if submitted:
            st.session_state.pop("research_result", None)
            if not url or not selected:
                st.warning("Hãy nhập URL và chọn ít nhất một mô hình.")
            else:
                with st.spinner("Đang đối chiếu các mô hình…"):
                    rows = compare_models(url, {name: RESEARCH_MODELS[name] for name in selected})
                if rows:
                    st.session_state["research_result"] = (url, rows)
        if result := st.session_state.get("research_result"):
            st.caption("Kết quả lần đối chiếu gần nhất")
            st.code(result[0], language=None, wrap_lines=True)
            st.dataframe(pd.DataFrame(result[1]), hide_index=True, width="stretch")


def render_threat_analysis_tab() -> None:
    st.subheader("Phân tích rủi ro và giải thích dự đoán")

    latest: dict[str, Any] | None = st.session_state.get("latest_scan")
    if latest is None:
        st.info(
            "Quét URL hoặc mở một bản ghi trong Lịch sử "
            "để xem biểu đồ phân tích đóng góp đặc trưng và bảng thuộc tính chi tiết."
        )
        return

    label = latest["prediction_label"]
    risk = latest["risk_level"]
    risk_vi = RISK_LABEL_VI.get(risk, risk)
    risk_color = RISK_BADGE_COLOR.get(risk, "blue")

    with st.container(border=True):
        c_url, c_prob, c_risk = st.columns([3.0, 1.0, 1.0], vertical_alignment="center")
        with c_url:
            st.caption("Địa chỉ đang phân tích")
            st.code(latest["url"], language=None, wrap_lines=True)
        with c_prob:
            st.metric("Điểm phishing", percent(latest["probability"]))
        with c_risk:
            st.caption("Kết quả và mức rủi ro")
            st.badge(LABEL_VI.get(label, label), color="red" if label == "Phishing" else "green")
            st.badge(f"Rủi ro: {risk_vi}", color=risk_color)

    exp = latest.get("feature_explanation", {})
    col_shap, col_signals = st.columns([1.45, 1.0])

    with col_shap:
        with st.container(border=True):
            st.markdown("#### Đóng góp của từng đặc trưng")
            space = exp.get("score_space")
            unit = {"tree_probability": "xác suất của mô hình cây gốc (SHAP)",
                    "log_odds": "log-odds của hồi quy logistic",
                    "margin": "điểm quyết định của LinearSVC"}.get(space, "điểm mô hình cơ sở")
            st.caption(f"Biểu đồ giải thích {unit} trước bước hiệu chỉnh, nếu có. "
                       "Chỉ hiển thị 8 đặc trưng ảnh hưởng mạnh nhất.")
            if "base_score" in exp:
                st.caption(f"Điểm mô hình cơ sở với đủ {len(latest['extracted_features'])} đặc trưng: {exp['base_score']:.4f}")
            contributions(exp.get("top_contributors", []), FEATURE_META_VI, format_feature_value)
            st.caption(
                "Lưu ý: Mức đóng góp cao chỉ phản ánh mối tương quan mà mô hình học được từ tập dữ liệu "
                "huấn luyện, không phải bằng chứng trực tiếp khẳng định đây là nguyên nhân gây ra hành vi lừa đảo."
            )

    with col_signals:
        with st.container(border=True):
            st.markdown("#### Dấu hiệu đáng chú ý")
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
            st.markdown("#### Thông tin mô hình")
            method_vi = EXPLAIN_METHOD_VI_MAP.get(
                str(exp.get("method", "")), str(exp.get("method", "SHAP"))
            )
            st.write(f"- **Mô hình:** {latest['model_name']} (`v{latest['model_version']}`)")
            st.write(f"- **Phương pháp giải thích:** {method_vi}")
            st.write("- **Phạm vi giải thích:** Cục bộ theo từng URL")
            st.write(f"- **Giá trị cơ sở (Base value):** `{exp.get('base_value', 0.0)}`")

    st.markdown("#### Chi tiết đặc trưng đã trích xuất từ URL")
    feats = latest.get("extracted_features", {})
    if feats:
        groups = ["Cấu trúc URL", "Tên miền", "Từ khóa nhạy cảm", "Kỹ thuật"]
        g_tabs = st.tabs([f"{group} ({sum(FEATURE_META_VI[k][0] == group for k in feats if k in FEATURE_META_VI)})"
                          for group in groups])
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
        rc9 = json.loads((root / "1.1.0-rc9/tuned.json").read_text(encoding="utf8"))
        rc10 = json.loads((root / "1.1.0-rc10/tuned.json").read_text(encoding="utf8"))
        rc11 = json.loads((RC11_DIR / "forest_rc11/tuned.json").read_text(encoding="utf8"))
        independent = json.loads((root / "1.1.0-rc10/independent.json").read_text(encoding="utf8"))
        independent["1.1.0-rc11"] = rc11["test"]["phresh"]
        rc5 = json.loads((root / "1.1.0-rc5/tuned.json").read_text(encoding="utf8"))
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
              ("RC4 · điều chỉnh", rc4[key]["tuned"]), ("RC5", rc5["test"][key]),
              ("RC9", rc9["test"][key]), ("RC10", rc10["test"][key]), ("RC11", rc11["test"][key])]
    rows = []
    version_chart(scores)
    for version, score in scores:
        cm = score["confusion_matrix"]
        rows.append({"Phiên bản": version, "Ngưỡng": (f"{score['deep_threshold']:.0%} / {score['threshold']:.0%}"
                       if "deep_threshold" in score else f"{score['threshold']:.0%}"),
                     "F1": percent(score['f1']), "Recall": percent(score['recall']),
                     "Tỷ lệ báo nhầm": percent(score['fpr']), "Báo nhầm": cm["fp"],
                     "Bỏ sót": cm["fn"], "Brier": round(score["brier_score"], 4),
                     "ECE": round(score["ece_10bin"], 4)})
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    st.caption("Nếu có hai ngưỡng, số đầu áp dụng cho HTTPS có đường dẫn, số sau cho các URL còn lại. "
               "Các phiên bản từ RC3 đã học từ cả hai nguồn. Brier và ECE càng thấp càng tốt.")
    st.markdown("**Đánh giá riêng trên PhreshPhish**")
    st.caption(f"{independent['kept']:,} URL sau khi loại miền đã biết và làm sạch. "
               "RC10 và RC11 đã học từ phần train của PhreshPhish. Các miền test được giữ riêng. Kết quả RC9 trên tập này đã được xem trước khi phát triển RC10.")
    st.dataframe(pd.DataFrame([
        {"Phiên bản": key, "F1": percent(independent[key]['f1']),
         "Tỷ lệ báo nhầm": percent(independent[key]['fpr']),
         "Recall": percent(independent[key]['recall']),
         "Recall phishing HTTPS": percent(independent[key]['https_recall'])}
        for key in ("1.1.0-rc5", "1.1.0-rc9", "1.1.0-rc10", "1.1.0-rc11")]), hide_index=True, width="stretch")
    st.markdown("**Kiểm tra riêng trên URL HTTPS từ Zenodo 22054210**")
    for col, (name, field) in zip(st.columns(3), [
        ("RC3", "rc3"), ("RC4 · 0,50", "rc4_default"), ("RC4 · ngưỡng đã chọn", "rc4_tuned")
    ]):
        col.metric(name, f"{extra[field]}/{extra['kept']}")
    st.caption("Số URL bị cảnh báo trong tập nghi phishing. Nguồn này không có nhóm hợp lệ để đo báo nhầm.")
    st.info("Đổi tập kiểm thử ở đây không thay đổi mô hình quét.")


@st.fragment
def render_model_performance_tab() -> None:
    render_research()
    st.subheader("Bốn thuật toán trên cùng dữ liệu · RC11")
    st.caption("475.989 mẫu huấn luyện · 35 đặc trưng · Cùng cách chia miền và hiệu chỉnh isotonic")
    sources = {"Tất cả · 165.016 URL": None, "PhiUSIIL": "phi", "EdgePhish": "edge", "PhreshPhish": "phresh"}
    source = sources[st.radio("Dữ liệu đánh giá RC11", list(sources), horizontal=True)]
    rows = []
    for label, key in RC11_MODELS.items():
        try:
            report = json.loads((RC11_DIR / key / "tuned.json").read_text(encoding="utf8"))
        except (OSError, ValueError):
            st.warning(f"Thiếu báo cáo RC11 cho {label}.")
            continue
        m = report["test"][source] if source else report["pooled"]
        rows.append({"Thuật toán": label, "F1": percent(m["f1"]), "Recall": percent(m["recall"]),
                     "Precision": percent(m["precision"]), "Accuracy": percent(m["accuracy"]),
                     "Balanced Acc.": percent(m["balanced_accuracy"]), "MCC": round(m["mcc"], 4),
                     "ROC-AUC": m["roc_auc"], "PR-AUC": m["pr_auc"],
                     "Báo nhầm": m["confusion_matrix"]["fp"], "Bỏ sót": m["confusion_matrix"]["fn"],
                     "Trung vị (ms)": round(report["median_ms"], 3)})
    if rows:
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    st.caption("Kết quả gộp tính trên từng URL. Thời gian đo 50 lần dự đoán một vector và hiệu chỉnh, "
               "không gồm trích xuất, giải thích hay API. Các tập test đã được dùng ở phiên bản trước.")
    st.divider()
    render_version_comparison()
    st.divider()
    st.subheader("Đánh giá hiệu năng mô hình")
    st.caption(
        "Các chỉ số bên dưới dùng tập test PhiUSIIL gồm 35.165 URL "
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
            f"**Mô hình demo mặc định:** {active.get('model_name', 'Chưa rõ')} "
            f"(`v{active.get('model_version', '1.0.0')}`)"
        )
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            with st.container(border=True):
                st.metric("Chỉ số F1 (Test)", percent(test_m.get('f1', 0.0)))
                st.caption(f"Độ chính xác: {percent(test_m.get('accuracy', 0.0))}")
        with c2:
            with st.container(border=True):
                st.metric("Độ bao phủ (Recall)", percent(test_m.get('recall', 0.0)))
                st.caption(f"Precision: {percent(test_m.get('precision', 0.0))}")
        with c3:
            with st.container(border=True):
                st.metric("ROC-AUC (Test)", f"{test_m.get('roc_auc', 0.0):.4f}")
                st.caption(f"PR-AUC: {test_m.get('pr_auc', 0.0):.4f}")
        with c4:
            with st.container(border=True):
                st.metric("Tỷ lệ báo nhầm", percent(test_m.get('fpr', 0)))
                st.caption(f"Sai số hiệu chỉnh ECE: {test_m.get('ece_10bin', 0.0):.4f}")

    comp = models_data.get("comparison", [])
    if comp:
        with st.container(border=True):
            st.markdown("#### Bốn mô hình gốc 1.0.0 trên PhiUSIIL")
            rows = []
            show_selected = any(item.get("selected") for item in comp)
            for item in comp:
                tm = item["test_metrics"]
                cm = tm["confusion_matrix"]
                cal_label = CALIBRATION_VI_MAP.get(
                    item["calibration_method"], item["calibration_method"]
                )
                row = {"Thuật toán": item["model_name"]}
                if show_selected:
                    row["Đang dùng"] = "Có" if item["selected"] else ""
                row.update(
                    {
                        "Hiệu chỉnh xác suất": cal_label,
                        "Accuracy": percent(tm['accuracy']),
                        "Precision": percent(tm['precision']),
                        "Recall": percent(tm['recall']),
                        "F1-Score": percent(tm['f1']),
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
                rows.append(row)
            st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

    st.markdown("#### Biểu đồ đánh giá bản gốc 1.0.0")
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
            st.markdown("#### Phân tích lỗi báo nhầm (FP) và bỏ sót (FN) của Decision Tree 1.0.0")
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


def delete_history(scan_id: int | None) -> None:
    suffix = f"/{scan_id}" if scan_id is not None else "?confirm=DELETE"
    try:
        with _http_session() as session:
            result = session.delete(f"{API_BASE_URL}/api/v1/history{suffix}", timeout=10)
            result.raise_for_status()
    except requests.RequestException:
        st.error("Không thể xóa lịch sử. Hãy kiểm tra kết nối API.")
        return
    if scan_id is None or st.session_state.get("latest_scan", {}).get("scan_id") == scan_id:
        st.session_state.pop("latest_scan", None)
    st.session_state["history_page"] = 0
    st.rerun()


def _change_history_page(delta: int) -> None:
    st.session_state["history_page"] += delta


def render_history_tab() -> None:
    st.subheader("Lịch sử kiểm tra URL")
    latest = st.session_state.get("latest_scan")
    if latest and "id" not in latest and not latest.get("scan_id"):
        stamp = format_vn_timestamp(latest["analysis_timestamp"], milliseconds=True)
        st.info(f"Lượt quét lúc {stamp} không được lưu nên không có trong bảng. "
                "Để lưu lượt tiếp theo, bật “Lưu tên miền và kết quả trong 30 ngày” ở tab Quét URL.")
    elif not st.session_state.get("save_scan"):
        st.caption("Đang tắt lưu lịch sử. Bạn có thể bật lưu ở tab Quét URL trước khi quét.")
    st.button("Làm mới lịch sử", icon=":material/refresh:")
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
            "Điểm phishing": percent(float(it['probability'])),
            "Mức rủi ro": RISK_LABEL_VI.get(it["risk_level"], it["risk_level"]),
            "Mô hình": f"{it['model_name']} v{it['model_version']}",
            "Thời điểm kiểm tra": format_vn_timestamp(str(it["analysis_timestamp"]), milliseconds=True),
        }
        for it in items
    ]
    df_hist = pd.DataFrame(table_rows)

    with st.container(border=True):
        st.dataframe(df_hist, width="stretch", hide_index=True)
        csv_bytes = csv_results(table_rows)
        st.download_button(
            label="Tải trang hiện tại (.csv)",
            data=csv_bytes,
            file_name="safeweb_ai_lich_su_quet.csv",
            mime="text/csv",
        )

    with st.container(border=True):
        st.markdown("#### Xem lại phân tích chi tiết từ lịch sử")
        options = {
            f"#{it['id']} — [{LABEL_VI.get(it['prediction_label'], it['prediction_label'])} | {percent(it['probability'], 1)}] {it['url'][:75]}": it
            for it in items
        }
        chosen_key = st.selectbox("Chọn bản ghi cần xem lại", list(options.keys()))
        if st.button("Xem phân tích bản ghi", type="primary"):
            chosen_item = options[chosen_key]
            st.session_state["latest_scan"] = {
                **chosen_item,
                "scan_id": chosen_item["id"],
                "calibration_method": "saved_record",
                "disclaimer": DISCLAIMER_VI,
            }
            st.session_state["open_history"] = True
            st.rerun()
        with st.expander("Xóa lịch sử"):
            selected_id = options[chosen_key]["id"]
            confirmed = st.checkbox(f"Xác nhận xóa bản ghi #{selected_id}", key=f"delete_{selected_id}")
            if st.button("Xóa bản ghi đã chọn", disabled=not confirmed):
                delete_history(selected_id)
            clear = st.checkbox("Xác nhận xóa toàn bộ lịch sử, kể cả các trang và bản ghi ngoài bộ lọc")
            if st.button("Xóa toàn bộ lịch sử", disabled=not clear):
                delete_history(None)


def render_batch_tab() -> None:
    st.subheader("Quét hàng loạt")
    st.caption("CSV UTF-8 có cột url, tối đa 500 dòng và 2 MB. Dùng mô hình mặc định, "
               "không lưu lịch sử. Tệp kết quả chứa URL đầy đủ.")
    st.download_button("Tải CSV mẫu", b"url\nhttps://example.com/about\nhttps://docs.python.org/\n",
                       file_name="safeweb-sample.csv", mime="text/csv", on_click="ignore")
    upload = st.file_uploader("Chọn tệp CSV", type=["csv"], key="batch_upload", max_upload_size=2,
                              on_change=lambda: st.session_state.pop("batch_result", None))
    if upload is None:
        return
    if upload.size > 2 * 1024 * 1024:
        st.error("Tệp vượt quá 2 MB.")
        return
    if st.button("Quét tệp CSV", type="primary"):
        st.session_state.pop("batch_result", None)
        try:
            urls = read_urls(upload.getvalue())
        except ValueError as exc:
            st.error(str(exc))
            return
        data, err = api_post("/api/v1/scan/batch", {"urls": urls})
        if err or not data:
            st.error(err or "Không thể quét tệp.")
            return
        st.session_state["batch_result"] = data
    data = st.session_state.get("batch_result")
    if not data:
        return
    rows = [{"STT": v["row"], "URL": v["url"],
             "Kết quả": LABEL_VI.get(v["prediction_label"], "URL không hợp lệ"),
             "Điểm phishing": v["probability"], "Rủi ro": RISK_LABEL_VI.get(v["risk_level"], ""),
             "Phiên bản": data["model_version"], "Ngưỡng": v.get("decision_threshold")}
            for v in data["items"]]
    st.caption(f"{data['model_name']} {data['model_version']} · {len(rows)} dòng · "
               f"{sum(v['prediction_label'] == 'Phishing' for v in data['items'])} cảnh báo · "
               f"{sum(bool(v.get('error')) for v in data['items'])} URL không hợp lệ")
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    st.download_button("Tải kết quả CSV", csv_results(rows), file_name="safeweb-results.csv",
                       mime="text/csv", on_click="ignore")


def main() -> None:
    st.set_page_config(
        page_title="SafeWeb AI — Phát hiện URL lừa đảo bằng Học máy",
        layout="wide",
    )

    health, health_err = api_get("/api/v1/health")
    st.html(Path(__file__).with_name("style.css"))
    banner(health, health_err)
    if st.session_state.pop("open_history", False):
        _show_analysis()
    # Keep panels mounted. Ordinary navigation must not trigger Python or HTTP.
    scan, analysis, performance, history, batch = st.tabs(SECTIONS)
    with scan:
        render_scanner_tab()
    with analysis:
        render_threat_analysis_tab()
    with performance:
        render_model_performance_tab()
    with history:
        render_history_tab()
    with batch:
        render_batch_tab()
    with st.expander("Trạng thái hệ thống", icon=":material/dns:"):
        if health:
            st.write(f"**Mô hình mặc định** · {health.get('model_name')} {health.get('model_version')}")
            st.write(f"**Số mô hình sẵn sàng** · {len(health.get('available_models', []))}")
            st.write("**Cơ sở dữ liệu** · " + ("Sẵn sàng" if health.get("database_ok") else "Mất kết nối"))
        st.button("Kiểm tra lại kết nối")
        st.caption("Đổi chế độ sáng hoặc tối trong menu ⋮ ở góc trên bên phải.")

    # Stateless tabs ignore changes to default after mounting. Only explicit
    # analysis shortcuts need this one-shot action. Never interpolate scan data.
    if st.session_state.pop("focus_analysis", False):
        # A new request number makes consecutive clicks distinct to React.
        request_id = int(st.session_state["analysis_request"])
        st.html(
            f'<script data-request="{request_id}">' + """
            (() => {
              const bar = document.querySelector('[data-testid="stTabs"] [role="tablist"]');
              const target = bar?.querySelectorAll('[role="tab"]')[1];
              if (!target) return;
              target.click();
              target.focus({preventScroll: true});
              bar.scrollIntoView({block: "nearest", behavior: "instant"});
            })();
            </script>""",
            unsafe_allow_javascript=True,
        )


if __name__ == "__main__":
    main()
