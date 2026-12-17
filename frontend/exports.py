"""Bounded CSV imports and in-memory, non-clickable PDF reports."""
import csv
import io
from pathlib import Path
from threading import Lock

import matplotlib
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

PDF_LOCK = Lock()
LIMIT = 500


def read_urls(data):
    if len(data) > 2 * 1024 * 1024:
        raise ValueError("Tệp vượt quá 2 MB.")
    try:
        text = data.decode("utf-8-sig")
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        header = [v.strip().lower() for v in next(reader, [])]
        if header.count("url") != 1:
            raise ValueError("CSV cần đúng một cột tên url, phân cách bằng dấu phẩy.")
        index = header.index("url")
        result = []
        for row in reader:
            if not row:
                continue
            if len(row) != len(header):
                raise ValueError(f"Số cột không khớp ở dòng {reader.line_num}.")
            result.append(row[index])
            if len(result) > LIMIT:
                raise ValueError(f"Chỉ nhận tối đa {LIMIT} URL mỗi lượt.")
    except (UnicodeDecodeError, csv.Error) as exc:
        raise ValueError("Hãy dùng CSV UTF-8 có dấu phẩy và dấu ngoặc kép đúng định dạng.") from exc
    if not result:
        raise ValueError("Tệp chưa có URL.")
    return result


def csv_results(rows):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
    writer.writerow(rows[0].keys())
    columns = list(rows[0])
    for row in rows:
        values = []
        for key in columns:
            v = row.get(key)
            if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")):
                v = "'" + v
            values.append(v)
        writer.writerow(values)
    return stream.getvalue().encode("utf-8-sig")


def pdf_report(scan, names):
    with PDF_LOCK:
        return _render(scan, names)


def _render(scan, names):
    fonts = Path(matplotlib.get_data_path()) / "fonts/ttf"
    for face in ["DejaVuSans", "DejaVuSans-Bold"]:
        if face not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(face, str(fonts / (face + ".ttf"))))
    buf = io.BytesIO()
    c = Canvas(buf, pagesize=A4)
    c.setTitle("SafeWeb AI | Phân tích URL")
    ink, muted, teal, red = "#102B41", "#466174", "#00766D", "#B1392B"

    def label(x, y, value, size=10, color=ink, bold=False, right=False):
        c.setFont("DejaVuSans-Bold" if bold else "DejaVuSans", size)
        c.setFillColor(HexColor(color))
        (c.drawRightString if right else c.drawString)(x, y, str(value))

    def bar(x, y, w, h, color):
        c.setFillColor(HexColor(color))
        c.rect(x, y, w, h, stroke=0, fill=1)

    bar(0, 833, A4[0], 9, teal)
    label(42, 789, "SafeWeb AI", 15, teal, True)
    label(553, 790, "PHÂN TÍCH URL   /   01", 9, muted, True, True)
    label(42, 742, "Kết quả kiểm tra đường dẫn", 23, ink, True)
    label(42, 716, scan["analysis_timestamp"][:19].replace("T", " ") + " UTC", 10, muted)
    label(553, 716, scan["model_name"] + "  /  " + scan["model_version"], 10, muted, right=True)
    bar(42, 594, 511, 97, "#F0F5F7")
    alert = scan["prediction_label"] == "Phishing"
    for x, title, value in [(57, "Phân loại", "Nghi lừa đảo" if alert else "Hợp lệ"),
                            (254, "Điểm phishing", f"{scan['probability']:.2%}"),
                            (421, "Ngưỡng", f"{scan['decision_threshold']:.0%}")]:
        label(x, 660, title, 10, muted)
        label(x, 620, value, 18, red if alert else teal, True)
    label(42, 564, "Địa chỉ đã kiểm tra", 12, ink, True)
    # Keep credentials, path parameters, queries and fragments out of the report.
    from src.features.url_parser import parse_url
    host = parse_url(scan["url"], strict=True).hostname
    max_lines, line_len = 4, 76
    host_lines = [host[i:i + line_len] for i in range(0, len(host), line_len)]
    if len(host_lines) > max_lines:
        host_lines = host_lines[:max_lines]
        host_lines[-1] = host_lines[-1][:line_len - 1] + "…"
    for idx, line in enumerate(host_lines):
        label(42, 541 - 13 * idx, line, 8.5)
    label(42, 482, "Chỉ hiển thị tên máy chủ để bảo vệ thông tin riêng tư.", 9, muted)
    label(42, 442, "Đặc trưng ảnh hưởng mạnh nhất", 14, ink, True)
    space = scan["feature_explanation"].get("score_space")
    unit = {"log_odds": "log-odds", "margin": "điểm quyết định"}.get(space, "điểm cây gốc")
    label(42, 420, f"Đóng góp vào {unit} trước hiệu chỉnh", 9, muted)
    items = scan["feature_explanation"]["top_contributors"][:8]
    limit = max([abs(v["contribution"]) for v in items] + [1e-6])
    for i, item in enumerate(items):
        y = 389 - 28 * i
        val = item["contribution"]
        label(42, y, names.get(item["feature"], item["feature"]), 9)
        width = 91 * val / limit
        bar(378 + min(0, width), y, abs(width), 8, red if val > 0 else teal)
        bar(377.6, y-3, .8, 14, "#81929E")
        label(553, y, f"{val:+.4f}", 10, ink, right=True)
    bar(42, 164, 511, 1, "#BBCBD5")
    label(42, 137, "Cách đọc kết quả", 11, ink, True)
    label(42, 115, "Giá trị dương làm tăng điểm nghi vấn. Giá trị âm làm giảm điểm.", 9.5, muted)
    label(42, 97, "Hệ thống chỉ phân tích chuỗi URL và không kiểm tra nội dung website.", 9.5, muted)
    label(42, 79, "Kết quả có thể sai và không bảo đảm website an toàn.", 9.5, muted)
    c.showPage()
    c.save()
    return buf.getvalue()
