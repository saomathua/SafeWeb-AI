# ARCHITECTURE — SafeWeb AI

## 1. Tổng quan kiến trúc

SafeWeb AI sử dụng kiến trúc **Modular Monolith** nhằm tối ưu độ đơn giản, khả năng kiểm thử, dễ bảo trì và đảm bảo tính nhất quán tuyệt đối giữa quá trình nghiên cứu/huấn luyện (offline ML pipeline) và triển khai suy luận (online inference API & UI).

```
┌──────────────────────────────────────────────────────────────────────┐
│                        FRONTEND (Streamlit)                          │
│  [1. URL Scanner] [2. Threat Analysis] [3. Model Performance]        │
│  [4. Scan History]                                                   │
└────────────────────────────────┬─────────────────────────────────────┘
                                 │ HTTP/JSON (localhost REST API)
                                 ▼
┌──────────────────────────────────────────────────────────────────────┐
│                       BACKEND API (FastAPI)                          │
│  POST /api/v1/scan    GET /api/v1/history                            │
│  GET  /api/v1/models  GET /api/v1/health                             │
│                                                                      │
│  • Pydantic Input Validation & Length/Scheme/Control-Char Guards     │
│  • Sanitized Error Handling (No Stack Traces / Internal Paths)       │
└───────────────┬──────────────────────────────────────┬───────────────┘
                │                                      │
                ▼                                      ▼
┌────────────────────────────────────┐  ┌──────────────────────────────┐
│           ML ENGINE                │  │          STORAGE             │
│  1. URL Parser & Normalizer        │  │  • SQLite (scan_history.db)  │
│     (src/features/url_parser.py)   │  │    - scans table             │
│  2. Unified Feature Extractor      │  │    - parameterized SQL only  │
│     (src/features/url_extractor.py)│  │                              │
│  3. Model Predictor & Calibrator   │  │  • Artifacts (artifacts/)    │
│     (src/models/predictor.py)      │  │    - best_model.joblib       │
│  4. Local & Global Explainer       │  │    - model_metadata.json     │
│     (src/models/explainer.py)      │  │    - feature_schema.json     │
└────────────────────────────────────┘  └──────────────────────────────┘
                ▲
                │ Shared Feature Extractor (Zero Training-Serving Skew)
┌───────────────┴──────────────────────────────────────────────────────┐
│                    OFFLINE TRAINING & EVALUATION                     │
│  data/raw/ (read-only) -> src/data/preprocess.py (Group Split)       │
│  -> src/features/url_extractor.py -> src/models/train.py             │
│  -> src/models/evaluate.py -> artifacts/ & reports/                  │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 2. Luồng xử lý suy luận (Inference Dataflow)

Mọi yêu cầu phân tích URL đều tuân thủ đúng 10 bước tuần tự:

1. **User Input**: Người dùng nhập URL từ Streamlit UI hoặc gọi trực tiếp `POST /api/v1/scan`.
2. **Input Validation**: Kiểm tra kiểu chuỗi, không rỗng, độ dài `<= 2048` ký tự, không chứa ký tự điều khiển (`\r`, `\n`, `\x00`...), từ chối các scheme thực thi nguy hiểm (`javascript:`, `data:`, `file:`, `vbscript:`).
3. **URL Parsing (Offline)**: Phân tách scheme, userinfo (`@`), hostname, port, path, query, fragment; xử lý Unicode / IDN / Punycode (`idna`) và nhận diện registered domain / subdomain / TLD bằng `tldextract` ở chế độ offline (`suffix_list_urls=()`). Không thực hiện DNS lookup hay HTTP fetch.
4. **Feature Extraction**: Sinh từ điển & vector số học cố định gồm 27 đặc trưng thuộc 4 nhóm (Structure, Domain, Keyword, Technical) từ cùng module `src/features/url_extractor.py` dùng khi huấn luyện.
5. **Feature Validation**: Kiểm tra đầy đủ tên cột, đúng thứ tự schema (`feature_schema.json`), không có `NaN` hay `Inf`.
6. **Model Prediction**: Đưa vector qua scikit-learn `Pipeline` (đã lưu và nạp sẵn khi khởi động API) để thu nhãn dự đoán (`Benign` / `Phishing`) và xác suất ước lượng $P(\text{Phishing} \mid x)$ đã được đánh giá/hiệu chỉnh (calibration).
7. **Risk Interpretation**: Ánh xạ xác suất đã hiệu chỉnh sang mức độ rủi ro ước lượng:
   - `Low` ($p < 0.30$): Không phát hiện dấu hiệu cấu trúc đáng ngờ mạnh (lưu ý: *không khẳng định an toàn tuyệt đối*).
   - `Medium` ($0.30 \le p < 0.70$): Xuất hiện các dấu hiệu bất thường cần người dùng thận trọng và xác minh thêm.
   - `High` ($p \ge 0.70$): Nguy cơ phishing cao theo mẫu cấu trúc URL.
8. **Feature Explanation**: Tính đóng góp cục bộ (local feature contribution — SHAP hoặc đóng góp đặc trưng tương thích với mô hình được chọn) cùng danh sách các dấu hiệu đáng chú ý (notable URL indicators) theo ngôn ngữ rõ ràng, trung lập khoa học.
9. **API Response**: Trả về JSON chuẩn hóa gồm `url`, `prediction_label`, `probability`, `calibrated`, `risk_level`, `model_name`, `model_version`, `feature_explanation`, `extracted_features`, `analysis_timestamp`, `disclaimer`.
10. **History Storage**: Lưu bản ghi kết quả phân tích vào SQLite (`artifacts/scan_history.db`) với truy vấn tham số hóa.

---

## 3. Thiết kế chi tiết các module

| Module / Thư mục | Trách nhiệm chính |
| :--- | :--- |
| `src/utils/` | Cấu hình tập trung (`config.py`), logging, đường dẫn chuẩn |
| `src/data/` | Tải dữ liệu nguyên bản, kiểm tra chất lượng, làm sạch, khử trùng lặp, chia tập dữ liệu theo nhóm domain (`Group Split`) |
| `src/features/` | Cấu hình từ khóa & TLD (`config.py`), bộ phân tích URL an toàn (`url_parser.py`), bộ trích xuất đặc trưng thống nhất (`url_extractor.py`) |
| `src/models/` | Huấn luyện & tuning 4 thuật toán (`train.py`), hiệu chỉnh xác suất & đánh giá độc lập (`evaluate.py`), suy luận (`predictor.py`), giải thích (`explainer.py`) |
| `api/` | Ứng dụng FastAPI (`main.py`), lược đồ Pydantic (`schemas.py`), lớp truy cập SQLite (`database.py`), quản lý dịch vụ dự đoán (`service.py`) |
| `frontend/` | Ứng dụng Streamlit 4 khu vực (`app.py`), giao tiếp API qua HTTP (tách biệt hoàn toàn giao diện với lớp lưu trữ/ML) |
| `artifacts/` | Mô hình tốt nhất, các mô hình đã huấn luyện, metadata, feature schema, file SQLite lịch sử quét |
| `reports/` | Biểu đồ (`figures/`), chỉ số JSON/CSV (`metrics/`), báo cáo thực nghiệm (`experiment_report.md`), báo cáo kiểm thử (`TEST_REPORT.md`) |
| `tests/` | Bộ kiểm thử Pytest bao phủ URL parser, feature extractor, preprocessing, model load/predict, database, API và integration |

---

## 4. Hợp đồng REST API

### 4.1. `POST /api/v1/scan`
- **Request**: `{"url": "http://example-login-verify.xyz/account"}`
- **Response (`200 OK`)**:
  - `scan_id`: ID bản ghi lịch sử (nếu lưu thành công)
  - `url`: URL đầu vào đã chuẩn hóa khoảng trắng (không thực thi)
  - `prediction_label`: `"Phishing"` hoặc `"Benign"`
  - `probability`: float trong $[0.0, 1.0]$ — xác suất dự đoán lớp Phishing
  - `probability_calibrated`: boolean (cho biết mô hình đã qua kiểm định/hiệu chỉnh xác suất)
  - `risk_level`: `"Low"` | `"Medium"` | `"High"`
  - `model_name`: tên thuật toán được chọn
  - `model_version`: phiên bản mô hình (VD: `v1.0.0`)
  - `feature_explanation`: đối tượng chứa phương pháp giải thích (`method`), `base_value`, danh sách `top_contributors` (feature, value, contribution, direction), và `notable_signals`
  - `extracted_features`: từ điển 27 đặc trưng số học
  - `analysis_timestamp`: ISO-8601 UTC timestamp
  - `disclaimer`: khuyến cáo khoa học về giới hạn URL-only
- **Error Responses**: `400`/`422` cho URL không hợp lệ; `503` nếu mô hình chưa nạp; `500` lỗi nội bộ đã che giấu chi tiết.

### 4.2. `GET /api/v1/history`
- Query params: `limit` (mặc định 50, tối đa 500), `offset` (mặc định 0), `label` (`Benign` | `Phishing`), `risk_level` (`Low` | `Medium` | `High`), `search` (lọc chuỗi con an toàn trên URL).
- Trả về danh sách lịch sử quét mới nhất trước và tổng số bản ghi.

### 4.3. `GET /api/v1/models`
- Trả về thông tin mô hình đang kích hoạt (active model), danh sách các mô hình đã thực nghiệm, bảng so sánh chỉ số trên tập validation và tập test độc lập, thông tin calibration và feature importance toàn cục.

### 4.4. `GET /api/v1/health`
- Trả về trạng thái hệ thống (`status`, `model_loaded`, `model_name`, `model_version`, `database_ok`, `timestamp`).

---

## 5. Thiết kế cơ sở dữ liệu SQLite

Bảng duy nhất `scan_history` (tối giản theo Scope Control):

| Cột | Kiểu dữ liệu | Mô tả |
| :--- | :--- | :--- |
| `id` | `INTEGER PRIMARY KEY AUTOINCREMENT` | Mã định danh bản ghi |
| `url` | `TEXT NOT NULL` | Chuỗi URL đã quét (độ dài kiểm soát <= 2048) |
| `prediction_label` | `TEXT NOT NULL` | `Benign` hoặc `Phishing` |
| `probability` | `REAL NOT NULL` | Xác suất lớp Phishing |
| `risk_level` | `TEXT NOT NULL` | `Low`, `Medium`, `High` |
| `model_name` | `TEXT NOT NULL` | Tên mô hình dự đoán |
| `model_version` | `TEXT NOT NULL` | Phiên bản mô hình |
| `explanation_json` | `TEXT NOT NULL` | Chuỗi JSON giải thích dự đoán |
| `features_json` | `TEXT NOT NULL` | Chuỗi JSON đặc trưng trích xuất |
| `created_at` | `TEXT NOT NULL` | Thời điểm phân tích (UTC ISO-8601) |

Chỉ mục: `idx_scan_history_created_at`, `idx_scan_history_label`, `idx_scan_history_risk`.

---

## 6. Thiết kế bảo mật ở mức kiến trúc

1. **Zero Outbound Network Calls during Inference**: Bộ trích xuất đặc trưng và mô hình ML hoạt động hoàn toàn offline. Không mở socket tới URL người dùng nhập.
2. **Defense-in-Depth Input Validation**: Xác thực tại cả Pydantic API layer và `src/features/url_parser.py`.
3. **Read-Only Raw Data**: `data/raw/` chỉ đọc; mọi bước biến đổi xuất ra `data/processed/`.
4. **Safe Visualization & Rendering**: Streamlit tuyệt đối không dùng `unsafe_allow_html=True` với dữ liệu URL hay chuỗi từ người dùng; sử dụng component chuẩn (`st.dataframe`, `st.metric`, `st.text`, `st.code`) để ngăn XSS.
5. **Strict Error Boundary**: Exception handler tập trung trong FastAPI trả về thông báo lỗi chung an toàn, ghi log chi tiết phía server mà không để lộ stack trace hay đường dẫn file.
