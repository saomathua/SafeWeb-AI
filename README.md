# SafeWeb AI — Machine Learning-Based Phishing URL Detection System

[Thực nghiệm RC11 · 13/12/2026](docs/EXPERIMENT_RC11.md) bổ sung bốn mô hình cùng 35 đặc trưng. Tab Quét URL có bốn mô hình RC11. Sáu mô hình cũ nằm trong Hiệu năng → Chế độ nghiên cứu nâng cao. Random Forest RC11 là mặc định cho quét đơn và quét CSV.

**Bản demo dùng Random Forest 1.1.0-rc11** với 35 đặc trưng và hiệu chỉnh isotonic. Trên EdgePhish, 11,96% URL hợp lệ bị cảnh báo nhầm và 33/298 mẫu phishing HTTPS bị bỏ sót. Trên PhreshPhish, tỷ lệ báo nhầm là 15,49%. Không dùng điểm số để xác nhận một trang an toàn.

[Lịch sử RC10](docs/EXPERIMENT_RC10.md) · [Đối chiếu trọng số & tập mù 12/2026](docs/EXPERIMENT_GROUP4.md) · [Quy trình RC5 và kết quả hai nguồn](docs/EXPERIMENT_RC5.md) · [RC3](docs/EXPERIMENT_RC3.md) · [RC1](docs/EXPERIMENT_RC1.md). Bốn mô hình 1.0.0 có trong chế độ nghiên cứu nâng cao.

> **Đồ án cuối môn Học máy bảo mật — Chủ đề 4: Học máy trong bảo vệ website (*Protecting the Consumer Web*)**

SafeWeb AI là hệ thống phát hiện URL có nguy cơ phishing dựa hoàn toàn trên các đặc trưng cấu trúc và từ vựng của chuỗi URL (URL-only, 100% offline), áp dụng quy trình nghiên cứu khoa học chống rò rỉ dữ liệu (*anti-leakage*), kiểm định hiệu chỉnh xác suất (*probability calibration*), giải thích dự đoán mức toàn cục & cục bộ (*SHAP TreeExplainer*), và đóng gói thành ứng dụng hoàn chỉnh chạy thực tế trên máy tính cá nhân.

---

## 1. Mục tiêu & Phạm vi

### Mục tiêu
- Tiếp nhận URL từ người dùng, kiểm tra hợp lệ đầu vào an toàn mà **không thực thi hay gửi yêu cầu mạng tới URL mục tiêu**.
- Trích xuất đồng nhất **27 đặc trưng gốc và 8 đặc trưng bổ sung cho mô hình mới** giữa huấn luyện và suy luận (`src/features/url_extractor.py`, `src/features/extended.py`).
- Huấn luyện, tinh chỉnh và so sánh công bằng **4 thuật toán Machine Learning** (Logistic Regression, Decision Tree, Random Forest, Support Vector Machine) theo phương pháp chia dữ liệu không trùng tên miền (*Group-based Split by registered domain*).
- Trả về phân loại (`Benign` / `Phishing`), điểm dự đoán và trạng thái hiệu chỉnh, mức độ rủi ro (`Low` / `Medium` / `High`) và giải thích đóng góp đặc trưng cục bộ.
- Lưu lịch sử quét bằng SQLite và cung cấp dashboard đánh giá mô hình thực nghiệm.

### Phạm vi & Ngoài phạm vi
- **Trong phạm vi**: Phishing URL Detection (URL-only), URL Feature Engineering, Binary Classification, Model Evaluation & Calibration, Explainability, Website Security Risk Analysis.
- **Ngoài phạm vi**: Không triển khai SQLi/XSS/DDoS/NIDS, Malware Sandbox, Browser Extension, Deep Learning, hay web crawling/HTML parsing thời gian thực.

---

## 2. Kiến trúc hệ thống & Công nghệ

SafeWeb AI sử dụng kiến trúc **Modular Monolith**:

```text
Streamlit UI (5 tabs)  ──HTTP/JSON──▶  FastAPI REST API (/api/v1/*)
                                          ├── ML Engine (url_parser -> url_extractor -> predictor -> SHAP explainer)
                                          └── SQLite Storage (artifacts/scan_history.db) + Model Artifacts (.joblib/.json)
```

| Thành phần | Công nghệ sử dụng |
| :--- | :--- |
| Ngôn ngữ | Python 3.12 |
| Dữ liệu & Học máy | Pandas, NumPy, SciPy, Scikit-learn, Joblib |
| Phân tách tên miền (offline) | `tldextract` (bundled Public Suffix List, `suffix_list_urls=()`) |
| Giải thích & Trực quan hóa | SHAP, Matplotlib, Seaborn |
| Backend REST API | FastAPI, Uvicorn, Pydantic v2 |
| Frontend Web UI | Streamlit, Requests |
| Cơ sở dữ liệu | SQLite (`sqlite3`) |
| Kiểm thử | Pytest, HTTPX |

Chi tiết kiến trúc: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 3. Dữ liệu và mô hình RC11

Random Forest đạt F1 gộp **88,86%**, Accuracy **88,93%** và MCC **0,7787** trên 165.016 URL. [Bảng so sánh RC11](docs/EXPERIMENT_RC11.md) có kết quả của cả bốn thuật toán. Các chỉ số dưới đây thuộc Random Forest.

| Nguồn | Dòng gốc | Dùng để học cây | Test | F1 test |
|---|---:|---:|---:|---:|
| PhiUSIIL | 235.795 | 145.604 | 35.165 | 96,23% |
| EdgePhish-5G | 340.000 | 179.187 | 43.617 | 94,02% |
| PhreshPhish | 666.315 | 122.953 | 86.234 | 83,20% |

Sau lọc và tách miền, thêm 28.000 URL mô phỏng và 245 URL tham chiếu vào train. Trong 475.989 mẫu học cây, phishing chiếm 46,31% số dòng và 50,06% tổng trọng số. Calibration dùng 60.289 mẫu riêng, validation dùng 103.942 mẫu. Test đã được dùng lại qua nhiều phiên bản.

[Biểu đồ và phân bố nhãn](docs/DATASET.md) · [Kết quả và giới hạn](reports/experiment_report.md) · [Đầu vào](data/README.md) · [Tái lập RC11](docs/EXPERIMENT_RC11.md#tái-lập-và-sử-dụng)

## 4. Cài đặt môi trường

```powershell
# 1. Tạo và kích hoạt môi trường ảo Python 3.12
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Cài đặt các thư viện phụ thuộc
pip install -r requirements.txt
```

---

## 5. Quy trình tái lập bản gốc 1.0.0 (Data → Features → Training → Evaluation)

Nếu chưa có file CSV gốc trong `data/raw/`, tải dữ liệu chính thức từ UCI và chạy lần lượt pipeline:

```powershell
# Bước 1: Tải dataset gốc từ UCI (chỉ đọc, giữ nguyên bản)
python -m src.data.download_dataset

# Bước 2: Làm sạch, khử trùng lặp & chia nhóm domain Train/Val/Test
python -m src.data.preprocess
python -m src.data.eda

# Bước 3: Trích xuất ma trận 27 đặc trưng URL-only
python -m src.features.build_features

# Bước 4: Huấn luyện, 5-fold Group CV tuning, calibration & lưu artifacts
python -m src.models.train

# Bước 5: Đánh giá độc lập một lần duy nhất trên tập Test + biểu đồ + phân tích lỗi
python -m src.models.evaluate
```

---

## 6. Chạy ứng dụng thực tế

Có thể chạy nhanh bằng `docker compose up -d --build --wait` khi đã có các tệp mô hình. Để chạy trực tiếp bằng Python, mở **2 cửa sổ terminal** tại thư mục dự án (đã kích hoạt `.venv`):

### Terminal 1 — Khởi chạy FastAPI Backend (`http://127.0.0.1:8000`)

```powershell
.\.venv\Scripts\python.exe -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

- Tài liệu Swagger UI tự động: `http://127.0.0.1:8000/docs`
- Các endpoint chính:
  - `POST /api/v1/scan`
    - Nếu bỏ qua `model_key`, API dùng `forest_rc11`. Ngưỡng là 0,34 cho HTTPS có đường dẫn và 0,51 cho trường hợp khác. Có thể chọn `forest_rc10` hoặc `forest_rc5` để so sánh. Chọn `decision_tree` để chạy lại mô hình mặc định 1.0.0. Kết quả trả thêm `decision_threshold`. Điểm RC5 chưa hiệu chỉnh.
    - Mặc định không ghi SQLite (`scan_id: null`). Gửi `{"url":"https://example.com/about","save_history":true}` để lưu tên miền đăng ký, đặc trưng và kết quả. Thêm `"save_full_url":true` để lưu cả đường dẫn, truy vấn và các thông tin có thể nhạy cảm.
    - Bản ghi mới hết hạn sau 30 ngày, được dọn khi khởi động API, ghi hoặc đọc lịch sử. Bản ghi cũ không tự hết hạn. Giới hạn ứng dụng ở máy cá nhân vì lịch sử dùng chung, chưa có xác thực.
  - `DELETE /api/v1/history/{scan_id}` xóa một bản ghi. `DELETE /api/v1/history?confirm=DELETE` xóa toàn bộ, kể cả ngoài bộ lọc.
  - `POST /api/v1/scan/batch` nhận `{"urls":["https://example.com"]}` với 1–500 URL, giữ thứ tự và không lưu lịch sử.
  - `GET /api/v1/history`
  - `GET /api/v1/models`
  - `GET /api/v1/health`

### Terminal 2 — Khởi chạy Streamlit Frontend (`http://localhost:8501`)

```powershell
.\.venv\Scripts\python.exe -m streamlit run frontend/app.py --server.port 8501
```

Truy cập `http://localhost:8501` để sử dụng đủ 5 khu vực:
1. **Quét URL**
2. **Phân tích**
3. **Hiệu năng**
4. **Lịch sử**
5. **Quét CSV** nhận tệp UTF-8 có cột `url`, tối đa 500 bản ghi và 2 MB. URL lỗi được đánh dấu theo dòng. Lượt quét này không ghi lịch sử. CSV kết quả có URL gốc, hãy giữ riêng nếu có tham số nhạy cảm.

Trong **Quét URL → Tùy chọn nâng cao**, chọn một trong bốn thuật toán RC11. Để đối chiếu phiên bản cũ, mở **Hiệu năng → Chế độ nghiên cứu nâng cao**, nhập URL, chọn mô hình rồi bấm **Chạy đối chiếu**. Kết quả riêng không ghi lịch sử. Quét CSV luôn dùng Random Forest RC11.

Trong **Quét URL**, bật **Lưu tên miền và kết quả trong 30 ngày** trước khi quét nếu muốn ghi lịch sử. Đổi mô hình ở **Tùy chọn nâng cao**. Mở menu ⋮ để chọn giao diện sáng, tối hoặc theo hệ thống.

Sau khi quét một URL, bấm **Tải báo cáo PDF** để nhận bản phân tích gồm tên máy chủ, phiên bản, điểm, ngưỡng và biểu đồ đóng góp. PDF bỏ đường dẫn, thông tin đăng nhập và tham số truy vấn.

---

## 7. Chạy bộ kiểm thử (Pytest)

```powershell
.\.venv\Scripts\pytest.exe tests/ -v
```

Bộ kiểm thử gồm kiểm tra ngưỡng RC11, quét CSV, tạo PDF, SHAP, lịch sử, API và tương tác Streamlit. Có thể kiểm tra ngoại tuyến trong Docker sau khi dựng ảnh.

```powershell
docker build --target test -t safeweb-tests .
docker run --rm --network none safeweb-tests
```

---

## 8. Kết quả gốc 1.0.0 (PhiUSIIL, $n = 35{,}165$, $20{,}660$ unseen domains)

| Mô hình | Calibration | Accuracy | Precision | Recall | **F1** | ROC-AUC | PR-AUC | Brier | ECE | Latency (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Decision Tree** *(Chọn trên Val)* | `isotonic_cv5_group` | **0.9779** | 0.9580 | **0.9914** | **0.9744** | 0.9967 | 0.9963 | 0.0181 | 0.0248 | **6.75** |
| **Random Forest** | `native_verified` | **0.9779** | **0.9581** | 0.9912 | **0.9744** | **0.9971** | **0.9972** | **0.0166** | **0.0246** | 42.39 |
| **Logistic Regression** | `native_verified` | 0.9742 | 0.9477 | **0.9942** | 0.9704 | 0.9967 | 0.9968 | 0.0200 | 0.0305 | **0.40** |
| **SVM (LinearSVC)** | `sigmoid_cv5_group` | 0.9580 | 0.9143 | **0.9942** | 0.9526 | 0.9961 | 0.9958 | 0.0277 | 0.0389 | 7.98 |

- **Ablation Study (23 đặc trưng thuần từ vựng/domain, bỏ `has_https`, `path_length`, `query_length`, `num_slashes`)**: Random Forest vẫn đạt Test F1 = `0.9335`, ROC-AUC = `0.9904`, PR-AUC = `0.9887` trên 20,660 tên miền mới.
- Xem phân tích đầy đủ 12 mục học thuật tại [báo cáo 1.0.0](reports/experiment_1.0.0.md).

---

## 9. Hạn chế khoa học

1. **Giới hạn URL-only**: Hệ thống không phân tích nội dung trang web, chứng chỉ TLS thực tế hay tuổi tên miền WHOIS; do đó **không bao giờ khẳng định website an toàn tuyệt đối**. Các tên miền phishing HTTPS sạch không chứa từ khóa hay subdomain (VD: `amaz0nn.asia`, `qatarpostalservice.net`) có thể tạo ra False Negative.
2. **Thiên lệch thu thập của PhiUSIIL**: Toàn bộ 134,850 mẫu Benign gốc của PhiUSIIL chỉ chứa URL trang chủ HTTPS (`path == ""`, `query == ""`). Dù SafeWeb AI đã trung hòa triệt để thiên lệch `www.` và dấu `/` gốc (ADR-006), các URL hợp lệ thực tế có đường dẫn sâu (VD: `https://github.com/scikit-learn/scikit-learn`) vẫn có thể bị gán xác suất phishing cao do lệch phân phối (*distribution shift*) so với tập huấn luyện PhiUSIIL.
3. **Subdomain hợp lệ**: Trong phân tích lỗi Decision Tree 1.0.0, `94.77%` False Positive thuộc các trang tổ chức/chính phủ dùng subdomain (VD: `*.service.gov.uk`, `*.ed.ac.uk`, `*.marines.mil`).

---

## 10. Tài liệu dự án

- [PROJECT_SPEC.md](PROJECT_SPEC.md) — Đặc tả phạm vi và tiêu chí nghiệm thu
- [PROGRESS.md](PROGRESS.md) — Nhật ký tiến độ 8 Milestone
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Kiến trúc hệ thống & hợp đồng API
- [docs/DATASET.md](docs/DATASET.md) — Xác minh dữ liệu & kiểm soát leakage
- [docs/METHODOLOGY.md](docs/METHODOLOGY.md) — Đặc tả 35 đặc trưng & phương pháp ML
- [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) — Kế hoạch triển khai
- [docs/DECISIONS.md](docs/DECISIONS.md) — Quyết định kỹ thuật (ADR-001 đến ADR-012)
- [docs/SECURITY.md](docs/SECURITY.md) — Rà soát bảo mật & Threat Model
- [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md) — Kịch bản demo & câu hỏi bảo vệ đồ án
- [reports/experiment_report.md](reports/experiment_report.md) — Báo cáo RC11 và liên kết bản gốc
- [docs/EXPERIMENT_GROUP4.md](docs/EXPERIMENT_GROUP4.md) — Đối chiếu 3 phương án trọng số & Đánh giá mù theo thời gian 12/2026
- [reports/TEST_REPORT.md](reports/TEST_REPORT.md) — Báo cáo kiểm thử Pytest
