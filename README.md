# SafeWeb AI

[Thử nghiệm RC4 và giới hạn sử dụng](docs/EXPERIMENT_RC4.md) · [Docker CI](https://github.com/saomathua/SafeWeb-AI/actions/workflows/check.yml)

Chạy `docker compose up --build --wait` rồi mở http://127.0.0.1:8501. Bản Docker huấn luyện lại bốn mô hình từ PhiUSIIL đã kiểm tra SHA-256 trong giai đoạn build. Cần mạng trong lần build. Khi quét, hệ thống chỉ xử lý chuỗi URL. Dừng bằng `docker compose down`.

Kho chứa mã nguồn, cấu hình và số liệu nghiên cứu. Các mô hình Windows, ảnh báo cáo, dữ liệu thô và lịch sử cá nhân không nằm trong Git. Các phép thử yêu cầu đúng tệp nhị phân Windows sẽ được đánh dấu skip nếu thiếu tệp. Dashboard hiển thị báo cáo gốc, không phải phép đo lại trên image Linux. Các hướng dẫn bên dưới mô tả dự án gốc.

# SafeWeb AI — Machine Learning-Based Phishing URL Detection System

**Thử nghiệm đa nguồn RC3** · [So sánh bốn thuật toán trên PhiUSIIL và EdgePhish](docs/EXPERIMENT_RC3.md). Các bản thử nghiệm nằm riêng trong experiments. Ứng dụng vẫn nạp 1.0.0.

**Cập nhật thử nghiệm** · [So sánh 1.0.0 và 1.1.0-rc1, cách chạy bằng PowerShell và Docker](docs/EXPERIMENT_RC1.md). Ứng dụng giữ mô hình 1.0.0. Bản thử nghiệm giảm cảnh báo trên liên kết tài liệu nhưng tăng số mẫu phishing bị bỏ sót trong tập kiểm thử gốc.

> **Đồ án cuối môn Học máy bảo mật — Chủ đề 4: Học máy trong bảo vệ website (*Protecting the Consumer Web*)**

SafeWeb AI là hệ thống phát hiện URL có nguy cơ phishing dựa hoàn toàn trên các đặc trưng cấu trúc và từ vựng của chuỗi URL (URL-only, 100% offline), áp dụng quy trình nghiên cứu khoa học chống rò rỉ dữ liệu (*anti-leakage*), kiểm định hiệu chỉnh xác suất (*probability calibration*), giải thích dự đoán mức toàn cục & cục bộ (*SHAP TreeExplainer*), và đóng gói thành ứng dụng hoàn chỉnh chạy thực tế trên máy tính cá nhân.

---

## 1. Mục tiêu & Phạm vi

### Mục tiêu
- Tiếp nhận URL từ người dùng, kiểm tra hợp lệ đầu vào an toàn mà **không thực thi hay gửi yêu cầu mạng tới URL mục tiêu**.
- Trích xuất đồng nhất **27 đặc trưng URL-only** giữa huấn luyện và suy luận (`src/features/url_extractor.py`).
- Huấn luyện, tinh chỉnh và so sánh công bằng **4 thuật toán Machine Learning** (Logistic Regression, Decision Tree, Random Forest, Support Vector Machine) theo phương pháp chia dữ liệu không trùng tên miền (*Group-based Split by registered domain*).
- Trả về phân loại (`Benign` / `Phishing`), xác suất ước lượng đã hiệu chỉnh, mức độ rủi ro (`Low` / `Medium` / `High`) và giải thích đóng góp đặc trưng cục bộ.
- Lưu lịch sử quét bằng SQLite và cung cấp dashboard đánh giá mô hình thực nghiệm.

### Phạm vi & Ngoài phạm vi
- **Trong phạm vi**: Phishing URL Detection (URL-only), URL Feature Engineering, Binary Classification, Model Evaluation & Calibration, Explainability, Website Security Risk Analysis.
- **Ngoài phạm vi**: Không triển khai SQLi/XSS/DDoS/NIDS, Malware Sandbox, Browser Extension, Deep Learning, hay web crawling/HTML parsing thời gian thực.

---

## 2. Kiến trúc hệ thống & Công nghệ

SafeWeb AI sử dụng kiến trúc **Modular Monolith**:

```text
Streamlit UI (4 tabs)  ──HTTP/JSON──▶  FastAPI REST API (/api/v1/*)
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

## 3. Dataset

- **Nguồn chính thức**: [PhiUSIIL Phishing URL Dataset — UCI Machine Learning Repository (ID 967)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)
- **Tác giả**: Arvind Prasad & Shalini Chandra (*Computers & Security*, 2024, DOI: `10.1016/j.cose.2023.103545`)
- **Giấy phép**: Creative Commons Attribution 4.0 International (**CC BY 4.0**)
- **Quy mô gốc**: `235,795` mẫu (`134,850` Legitimate `raw=1`, `100,945` Phishing `raw=0`).
- **Quy mô sau làm sạch & khử trùng lặp**: `234,434` mẫu (`134,849` Benign `0`, `99,585` Phishing `1`) thuộc `175,508` `registered_domain` duy nhất.
- **Chống Data Leakage**:
  - Loại bỏ toàn bộ 53 cột đặc trưng HTML/DOM/target-derived có sẵn của PhiUSIIL (bao gồm `URLSimilarityIndex`, `TLDLegitimateProb`, `URLCharProb`, `FILENAME`).
  - Chia dữ liệu theo nhóm `registered_domain` (`70% Train = 164,104` / `15% Val = 35,165` / `15% Test = 35,165`) với **`0` URL trùng** và **`0` registered domain trùng** giữa 3 tập.

Chi tiết kiểm chứng dataset: [docs/DATASET.md](docs/DATASET.md).

---

## 4. Cài đặt môi trường

```powershell
# 1. Tạo và kích hoạt môi trường ảo Python 3.12
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Cài đặt các thư viện phụ thuộc
pip install -r requirements.txt
```

---

## 5. Quy trình tái lập đầy đủ (Data → Features → Training → Evaluation)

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

Mở **2 cửa sổ terminal** tại thư mục dự án (đã kích hoạt `.venv`):

### Terminal 1 — Khởi chạy FastAPI Backend (`http://127.0.0.1:8000`)

```powershell
.\.venv\Scripts\python.exe -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

- Tài liệu Swagger UI tự động: `http://127.0.0.1:8000/docs`
- Các endpoint chính:
  - `POST /api/v1/scan`
    - Mặc định lưu URL đầy đủ và kết quả vào SQLite. Gửi `{"url":"https://example.com","save_history":false}` để bỏ qua bước ghi lịch sử và nhận `scan_id: null`.
    - Trên Streamlit, bỏ chọn **Lưu URL đầy đủ và kết quả vào lịch sử trên máy này** trước khi quét. Kết quả vẫn hiển thị trong phiên hiện tại. Khởi động lại cả API và giao diện sau khi cập nhật.
  - `GET /api/v1/history`
  - `GET /api/v1/models`
  - `GET /api/v1/health`

### Terminal 2 — Khởi chạy Streamlit Frontend (`http://localhost:8501`)

```powershell
.\.venv\Scripts\python.exe -m streamlit run frontend/app.py --server.port 8501
```

Truy cập `http://localhost:8501` để sử dụng đủ 4 khu vực:
1. **URL Scanner**
2. **Threat Analysis**
3. **Model Performance**
4. **Scan History**

---

## 7. Chạy bộ kiểm thử (Pytest)

```powershell
.\.venv\Scripts\pytest.exe tests/ -v
```

Kết quả kiểm chứng mới nhất: **85 / 85 tests passed (100%)** bao phủ URL Parser, Feature Extractor, Preprocessing, Model Loading/Prediction, SQLite Database, REST API, E2E Integration và Security Audit. Chi tiết: [reports/TEST_REPORT.md](reports/TEST_REPORT.md).

---

## 8. Kết quả thực nghiệm chính (Independent Test Set, $n = 35{,}165$, $20{,}660$ unseen domains)

| Mô hình | Calibration | Accuracy | Precision | Recall | **F1** | ROC-AUC | PR-AUC | Brier | ECE | Latency (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Decision Tree** *(Chọn trên Val)* | `isotonic_cv5_group` | **0.9779** | 0.9580 | **0.9914** | **0.9744** | 0.9967 | 0.9963 | 0.0181 | 0.0248 | **6.75** |
| **Random Forest** | `native_verified` | **0.9779** | **0.9581** | 0.9912 | **0.9744** | **0.9971** | **0.9972** | **0.0166** | **0.0246** | 42.39 |
| **Logistic Regression** | `native_verified` | 0.9742 | 0.9477 | **0.9942** | 0.9704 | 0.9967 | 0.9968 | 0.0200 | 0.0305 | **0.40** |
| **SVM (LinearSVC)** | `sigmoid_cv5_group` | 0.9580 | 0.9143 | **0.9942** | 0.9526 | 0.9961 | 0.9958 | 0.0277 | 0.0389 | 7.98 |

- **Ablation Study (23 đặc trưng thuần từ vựng/domain, bỏ `has_https`, `path_length`, `query_length`, `num_slashes`)**: Random Forest vẫn đạt Test F1 = `0.9335`, ROC-AUC = `0.9904`, PR-AUC = `0.9887` trên 20,660 tên miền mới.
- Xem phân tích đầy đủ 12 mục học thuật tại [reports/experiment_report.md](reports/experiment_report.md).

---

## 9. Hạn chế khoa học

1. **Giới hạn URL-only**: Hệ thống không phân tích nội dung trang web, chứng chỉ TLS thực tế hay tuổi tên miền WHOIS; do đó **không bao giờ khẳng định website an toàn tuyệt đối**. Các tên miền phishing HTTPS sạch không chứa từ khóa hay subdomain (VD: `amaz0nn.asia`, `qatarpostalservice.net`) có thể tạo ra False Negative.
2. **Thiên lệch thu thập của PhiUSIIL**: Toàn bộ 134,850 mẫu Benign gốc của PhiUSIIL chỉ chứa URL trang chủ HTTPS (`path == ""`, `query == ""`). Dù SafeWeb AI đã trung hòa triệt để thiên lệch `www.` và dấu `/` gốc (ADR-006), các URL hợp lệ thực tế có đường dẫn sâu (VD: `https://github.com/scikit-learn/scikit-learn`) vẫn có thể bị gán xác suất phishing cao do lệch phân phối (*distribution shift*) so với tập huấn luyện PhiUSIIL.
3. **Subdomain hợp lệ**: Trong phân tích lỗi Test set, `94.77%` False Positive thuộc các trang tổ chức/chính phủ dùng subdomain (VD: `*.service.gov.uk`, `*.ed.ac.uk`, `*.marines.mil`).

---

## 10. Tài liệu dự án

- [PROJECT_SPEC.md](PROJECT_SPEC.md) — Đặc tả phạm vi và tiêu chí nghiệm thu
- [PROGRESS.md](PROGRESS.md) — Nhật ký tiến độ 8 Milestone
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Kiến trúc hệ thống & hợp đồng API
- [docs/DATASET.md](docs/DATASET.md) — Xác minh dữ liệu & kiểm soát leakage
- [docs/METHODOLOGY.md](docs/METHODOLOGY.md) — Đặc tả 27 đặc trưng & phương pháp ML
- [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) — Kế hoạch triển khai
- [docs/DECISIONS.md](docs/DECISIONS.md) — Quyết định kỹ thuật (ADR-001 đến ADR-009)
- [docs/SECURITY.md](docs/SECURITY.md) — Rà soát bảo mật & Threat Model
- [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md) — Kịch bản demo & câu hỏi bảo vệ đồ án
- [reports/experiment_report.md](reports/experiment_report.md) — Báo cáo nghiên cứu thực nghiệm đầy đủ 12 phần
- [reports/TEST_REPORT.md](reports/TEST_REPORT.md) — Báo cáo kiểm thử Pytest
