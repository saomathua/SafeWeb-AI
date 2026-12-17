# PROJECT SPECIFICATION — SafeWeb AI

## Hiện trạng RC11 · 13/12/2026

Đặc tả và tiêu chí nghiệm thu bên dưới thuộc 1.0.0. Các thay đổi đã triển khai sau mốc đó được tóm tắt dưới đây.

- [Random Forest RC11](docs/EXPERIMENT_RC11.md) dùng 35 đặc trưng, ba nguồn và hiệu chỉnh isotonic. Bốn mô hình RC11 dùng chung dữ liệu. Web, API và quét CSV mặc định dùng forest_rc11. Để thử RC10, RC5 hoặc bốn mô hình 1.0.0, mở Hiệu năng → Chế độ nghiên cứu nâng cao.
- [Ứng dụng](docs/ARCHITECTURE.md) có 5 tab, quét CSV, tải PDF và tùy chọn lưu lịch sử với hạn 30 ngày cho bản ghi mới.
- [Kiểm thử](reports/TEST_REPORT.md) và [báo cáo thực nghiệm](reports/experiment_report.md) ghi kết quả riêng. Thực nghiệm [đối chiếu 3 phương án trọng số và đánh giá mù 12/2026](docs/EXPERIMENT_GROUP4.md) đã hoàn tất (800 URL thuộc 800 tên miền mới hoàn toàn, `0` miền trùng).

## Đặc tả và tiêu chí nghiệm thu 1.0.0

## 1. Thông tin chung

- **Tên dự án**: SafeWeb AI
- **Tên kỹ thuật**: Machine Learning-Based Phishing URL Detection System
- **Môn học / Chủ đề**: Học máy bảo mật — Chủ đề 4: Học máy trong bảo vệ website (*Protecting the Consumer Web*)
- **Mục tiêu cốt lõi**: Xây dựng hệ thống phát hiện URL có nguy cơ phishing sử dụng Machine Learning dựa hoàn toàn trên đặc trưng trích xuất từ chuỗi URL (URL-only), có cơ sở khoa học, kiểm soát chặt chẽ data leakage, giải thích được dự đoán, và chạy thực tế trên máy tính cá nhân.

---

## 2. Mục tiêu kỹ thuật & Chức năng

Hệ thống phải thực hiện đầy đủ các năng lực sau:

1. Tiếp nhận chuỗi URL từ người dùng qua giao diện web hoặc REST API.
2. Kiểm tra hợp lệ đầu vào (Input Validation) và xử lý an toàn Unicode / IDN / Punycode / Percent-encoding mà **không thực thi hay gửi HTTP request tới URL đích**.
3. Phân tích cấu trúc URL và trích xuất vector đặc trưng cố định (`src/features/url_extractor.py`) thống nhất hoàn toàn giữa quá trình huấn luyện (training) và suy luận (inference).
4. Đưa vector đặc trưng vào mô hình Machine Learning đã được huấn luyện (tải từ artifact, tuyệt đối không hardcode, không giả lập, không huấn luyện lại khi nhận request).
5. Phân loại URL thành **Benign** hoặc **Phishing**, kèm xác suất dự đoán (đã kiểm tra calibration) và mức độ rủi ro ước lượng (Risk Level).
6. Giải thích các yếu tố đóng góp vào dự đoán cụ thể (local feature contribution) và cung cấp độ quan trọng đặc trưng toàn cục (global feature importance).
7. Lưu trữ lịch sử quét vào SQLite và hỗ trợ lọc/xem lại.
8. Cung cấp dashboard so sánh hiệu quả mô hình trên tập kiểm thử độc lập (metrics, confusion matrix, ROC curve, PR curve, feature importance).

---

## 3. Phạm vi dự án (Scope Control)

### 3.1. Trong phạm vi (In-Scope)

- Phishing URL Detection (URL-only, offline lexical/structural/domain/keyword/technical analysis).
- URL Feature Engineering chuẩn hóa, có tài liệu hóa công thức và unit test đầy đủ.
- Binary Classification với tối thiểu 4 thuật toán ML bắt buộc:
  1. Logistic Regression
  2. Decision Tree
  3. Random Forest
  4. Support Vector Machine (SVM)
  *(XGBoost chỉ xem xét mở rộng nếu có lý do thực nghiệm rõ ràng).*
- Đánh giá mô hình chặt chẽ: chia dữ liệu theo nhóm domain (Group-based split), cross-validation, kiểm tra calibration, phân tích lỗi False Positive / False Negative.
- Giải thích mô hình: Feature Importance toàn cục + SHAP / phương pháp tương thích ở mức từng dự đoán.
- Ứng dụng Modular Monolith: FastAPI + Streamlit + SQLite + Pytest.

### 3.2. Ngoài phạm vi (Out-of-Scope)

Không triển khai trong phiên bản này:

- SQL Injection Detection, XSS Detection, DDoS Detection, Malware Sandbox, Network Intrusion Detection.
- Browser Extension.
- Deep Learning.
- Real-time web crawling, HTTP fetching, hay phân tích mã nguồn HTML/DOM của website mục tiêu.
- Hệ thống Threat Intelligence quy mô lớn hoặc microservices phân tán.

---

## 4. Giới hạn khoa học bắt buộc

1. Mô hình chỉ phân tích đặc trưng có thể trích xuất tĩnh từ chuỗi URL đầu vào — **không** có thông tin về nội dung trang web, chứng chỉ TLS thực tế, tuổi tên miền WHOIS hay hành vi runtime.
2. Hệ thống **không bao giờ** khẳng định một website là "an toàn tuyệt đối" (100% safe).
3. Mọi kết quả và tài liệu phải phân biệt rõ:
   - **Dự đoán của mô hình** (model prediction & calibrated score).
   - **Bằng chứng thực tế về website** (nằm ngoài phạm vi quan sát của mô hình URL-only).
   - **Mức độ rủi ro ước lượng** (risk tier dùng cho cảnh báo hỗ trợ quyết định).
4. Không diễn giải một thuộc tính đơn lẻ (như URL dài, có/không có HTTPS, hay chứa từ khóa `login`) là bằng chứng đủ để kết luận phishing, và không tuyên bố feature đóng góp cao đồng nghĩa quan hệ nhân quả.

---

## 5. Yêu cầu bảo mật hệ thống

- Validate chặt chẽ URL đầu vào, giới hạn độ dài tối đa (mặc định 2048 ký tự), từ chối control characters và scheme nguy hiểm (`javascript:`, `file:`, `data:`, `vbscript:`).
- Xử lý Unicode / IDN / Punycode an toàn, phòng chống lỗi parsing hoặc ReDoS.
- Tuyệt đối không gửi HTTP/DNS request tới URL người dùng nhập, không thực thi URL, không gọi shell/subprocess với dữ liệu đầu vào.
- Sử dụng `tldextract` ở chế độ offline hoàn toàn (`suffix_list_urls=()`), không tự động tải Public Suffix List từ Internet lúc chạy.
- Không để dữ liệu người dùng ảnh hưởng đường dẫn file (path traversal) hay câu lệnh SQL (dùng parameterized queries).
- Không render HTML chưa sanitize trên giao diện Streamlit.
- Xử lý lỗi API chuẩn hóa, tuyệt đối không trả về stack trace hay đường dẫn hệ thống nội bộ cho client.

---

## 6. Công nghệ phê duyệt

| Thành phần | Công nghệ |
| :--- | :--- |
| Ngôn ngữ | Python 3.12 |
| Xử lý dữ liệu & ML | Pandas, NumPy, SciPy, Scikit-learn, Joblib |
| Trích xuất tên miền (offline) | `tldextract` (bundled Public Suffix List) |
| Giải thích & Trực quan hóa | SHAP, Matplotlib, Seaborn |
| Backend API | FastAPI, Uvicorn, Pydantic |
| Frontend UI | Streamlit, Requests |
| Lưu trữ | SQLite (`sqlite3`) + Model Artifacts (`.joblib` / `.json`) |
| Kiểm thử | Pytest, HTTPX |

---

## 7. Quy trình 8 Milestone & Tiêu chí nghiệm thu cuối cùng

### Các Milestone
- **M1**: Research & Project Setup
- **M2**: Data Exploration & Preprocessing
- **M3**: Feature Engineering
- **M4**: Machine Learning
- **M5**: Evaluation
- **M6**: Application Development
- **M7**: Testing & Security Review
- **M8**: Finalization

### Checklist Nghiệm thu cuối cùng (Definition of Done)

- [x] Dataset có nguồn gốc, license và nhãn được xác minh trực tiếp từ nguồn chính thức (`docs/DATASET.md`, `data/raw/uci_metadata.json`).
- [x] Có báo cáo EDA đầy đủ (`notebooks/01_data_exploration.ipynb`, `reports/figures/eda_*.png`, `docs/DATASET.md`).
- [x] Có kiểm soát data leakage rõ ràng (loại bỏ 53 cột HTML/DOM & target-derived, group split theo `registered_domain` với `0` overlap, pipeline chống leakage).
- [x] Feature extraction thống nhất giữa training và inference (`src/features/url_extractor.py`, `artifacts/feature_schema.json`).
- [x] Có ít nhất 4 thuật toán ML được thực nghiệm và so sánh công bằng (Logistic Regression, Decision Tree, Random Forest, SVM LinearSVC).
- [x] Có kết quả đánh giá trên tập test độc lập (chưa từng dùng để tune — `reports/metrics/evaluation_summary.json`, `model_comparison.csv`).
- [x] Có phân tích lỗi False Positive và False Negative (`reports/experiment_report.md` Mục 10.3).
- [x] Có mô hình được lưu (artifact) và nạp lại thành công (`artifacts/best_model.joblib`, `tests/test_model_predictor.py`).
- [x] Có giải thích dự đoán phù hợp (global Permutation/SHAP + local `SHAP TreeExplainer` — `src/models/explainer.py`).
- [x] API FastAPI hoạt động đầy đủ 4 endpoint bắt buộc (`api/main.py`, `tests/test_api.py`).
- [x] Frontend Streamlit hoạt động với đủ 4 khu vực chức năng (`frontend/app.py`, đã kiểm chứng sống với `AppTest`).
- [x] Nhập URL thực tế và nhận dự đoán từ mô hình thật (không hardcode/mock).
- [x] Lịch sử phân tích SQLite hoạt động và lọc được (`api/database.py`, `tests/test_database.py`).
- [x] Các kiểm thử quan trọng (unit, API, DB, integration, security, edge/error cases) đạt 100% (`85/85 PASSED` — `reports/TEST_REPORT.md`).
- [x] Có tài liệu cài đặt, chạy dự án, kiến trúc và bảo mật (`README.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`).
- [x] Có báo cáo thực nghiệm khoa học và hướng dẫn demo (`reports/experiment_report.md`, `docs/DEMO_GUIDE.md`).
