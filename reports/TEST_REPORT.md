# TEST REPORT — SafeWeb AI

- **Ngày thực thi**: 2026-12-05
- **Môi trường kiểm thử**: Windows 11 Pro, Python 3.12.10 (`.venv`), `pytest 8.4.2`, `httpx 0.29.0`
- **Lệnh thực thi**: `.\.venv\Scripts\pytest.exe tests/ -v --tb=short`
- **Kết quả tổng quan**: **85 / 85 PASSED (100%)** trong **5.39 giây** (`0 failed`, `0 errors`).

---

## 1. Phân bố kết quả theo 8 nhóm kiểm thử bắt buộc (Phần 12)

| Nhóm kiểm thử | File test | Số test case | Kết quả | Nội dung xác minh chính |
| :--- | :--- | :---: | :---: | :--- |
| 1. URL Parser & Validation | `tests/test_url_parser.py` | 41 | **41 PASSED** | URL hợp lệ, thiếu scheme, IPv4/IPv6/decimal/hex IP, Unicode/IDN, Punycode, `@` userinfo, custom/default port, multi-level public suffix, RFC-3986 & `www.` canonicalization; từ chối URL rỗng, quá ngắn, quá dài (`>2048`), control chars, khoảng trắng, scheme nguy hiểm (`javascript:`, `data:`, `file:`, `vbscript:`, `ftp:`), port lỗi, hostname lỗi |
| 2. Feature Extractor | `tests/test_feature_extractor.py` | 8 | **8 PASSED** | Khớp 27 đặc trưng chuẩn, không trùng lặp, công thức Shannon entropy, trích xuất chính xác trên URL benign & phishing phức tạp (bao gồm percent-encoded keyword), redirect pattern `//` & query redirect, nhất quán vector vs DataFrame, bắt lỗi `NaN`/thiếu cột |
| 3. Preprocessing & Anti-Leakage | `tests/test_preprocessing.py` | 3 | **3 PASSED** | Chuẩn hóa nhãn (`raw 1 -> 0 Benign`, `raw 0 -> 1 Phishing`), khử trùng lặp URL gốc & URL chuẩn hóa, loại bỏ xung đột nhãn, từ chối nhãn bất hợp lệ, xác minh `0` trùng URL và `0` trùng `registered_domain` giữa Train/Val/Test |
| 4. Model Loading & Prediction | `tests/test_model_predictor.py` | 6 | **6 PASSED** | Ánh xạ ngưỡng Risk Level (`Low`/`Medium`/`High`), nạp thành công `artifacts/best_model.joblib`, dự đoán thực tế với xác suất hợp lệ $[0, 1]$ + giải thích SHAP cục bộ + disclaimer; xử lý lỗi khi **model không tồn tại**, file model hỏng, bundle thiếu thành phần, từ chối scheme nguy hiểm |
| 5. Database (SQLite) | `tests/test_database.py` | 3 | **3 PASSED** | Khởi tạo schema, ghi & truy vấn lịch sử, lọc theo `label`/`risk_level`/`search`, escape wildcard `%`/`_`, miễn nhiễm SQL injection (`' OR 1=1 --`); xử lý sạch `DatabaseError` khi **database lỗi** (đường dẫn không hợp lệ hoặc file DB bị hỏng) |
| 6 & 7. API & Integration E2E | `tests/test_api.py` | 21 | **21 PASSED** | `GET /api/v1/health` + security headers; `POST /api/v1/scan` với 7 loại URL hợp lệ đa dạng và 9 đầu vào lỗi/nguy hiểm (`400`/`422`); luồng E2E quét -> lưu SQLite -> lọc trên `GET /api/v1/history`; `GET /api/v1/models` trả bảng so sánh 4 mô hình thật; trả `503 MODEL_UNAVAILABLE` khi thiếu model và `500 STORAGE_ERROR` khi DB lỗi mà **không lộ stack trace hay đường dẫn file** |
| 8. Security Audit Tests | `tests/test_security.py` | 3 | **3 PASSED** | Chứng minh `0` outbound network calls khi dự đoán (chặn `socket` & `urllib`), xử lý an toàn payload Path Traversal / XSS / command-chars, AST audit toàn bộ runtime code xác nhận `0` lệnh shell / `eval` / `exec` / `unsafe_allow_html=True` |
| **Tổng cộng** | **7 test modules** | **85** | **85 PASSED** | **100% Pass Rate** |

---

## 2. Xác minh vận hành thực tế (Live Runtime Smoke Verification)

Ngoài bộ unit/integration test với `TestClient`, hệ thống đã được khởi chạy song song hai tiến trình thật (`uvicorn api.main:app` trên cổng `8000` và `streamlit run frontend/app.py` trên cổng `8501`):

- `GET http://127.0.0.1:8000/api/v1/health` $\to$ `200 OK`, `status="ok"`, `model_loaded=True`, `model_name="Decision Tree"`, `model_version="1.0.0"`, `database_ok=True`.
- `POST http://127.0.0.1:8000/api/v1/scan` (`https://www.google.com`) $\to$ `200 OK`, `Benign`, `probability=0.017768`, `risk_level="Low"`, `scan_id=1`.
- `POST http://127.0.0.1:8000/api/v1/scan` (`http://paypal-verify-login.xyz/account/update`) $\to$ `200 OK`, `Phishing`, `probability=0.999843`, `risk_level="High"`, `scan_id=2`.
- `GET http://127.0.0.1:8000/api/v1/history` $\to$ `200 OK`, `total=2`.
- `GET http://127.0.0.1:8000/api/v1/models` $\to$ `200 OK`, `active_model="Decision Tree"`, `4` models compared.
- `GET http://127.0.0.1:8501/_stcore/health` $\to$ `200 OK` (`ok`).
- `streamlit.testing.v1.AppTest` chạy toàn bộ `frontend/app.py` kết nối API sống: **4 tabs hiển thị sạch, 0 exception, 0 deprecation warning**.

---

## 3. Lưu ý cảnh báo bên thứ ba

Pytest ghi nhận 2 `DeprecationWarning` phát sinh bên trong gói phụ thuộc `fastapi 0.165.1` (`opentelemetry._logs`) và `starlette` (`httpx` -> `httpx2` trong `TestClient`), không phát sinh từ mã nguồn SafeWeb AI và không ảnh hưởng tới hành vi runtime.
