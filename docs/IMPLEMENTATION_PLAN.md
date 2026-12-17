# IMPLEMENTATION PLAN — SafeWeb AI

## Hiện trạng RC11 · 13/12/2026

Kế hoạch triển khai bên dưới thuộc 1.0.0. Các thay đổi đã triển khai sau mốc đó được tóm tắt dưới đây.

- [Random Forest RC11](../docs/EXPERIMENT_RC11.md) dùng 35 đặc trưng, ba nguồn và hiệu chỉnh isotonic. Bốn mô hình RC11 dùng chung dữ liệu. Web, API và quét CSV mặc định dùng forest_rc11. Để thử RC10, RC5 hoặc bốn mô hình 1.0.0, mở Hiệu năng → Chế độ nghiên cứu nâng cao.
- [Ứng dụng](../docs/ARCHITECTURE.md) có 5 tab, quét CSV, tải PDF và tùy chọn lưu lịch sử với hạn 30 ngày cho bản ghi mới.
- [Kiểm thử](../reports/TEST_REPORT.md) và [báo cáo thực nghiệm](../reports/experiment_report.md) ghi kết quả riêng. So sánh ba cách đặt trọng số và đánh giá trên dữ liệu mới theo thời gian vẫn chưa thực hiện.

## Kế hoạch triển khai 1.0.0

Kế hoạch triển khai tuần tự theo 8 Milestone dành cho mô hình thực thi Single-Agent, gắn kèm tiêu chí nghiệm thu (Quality Gate) cho từng chặng.

---

## Tổng quan lộ trình

| Milestone | Tên chặng | Sản phẩm bàn giao (Deliverables) | Tiêu chí vượt qua (Quality Gate) |
| :--- | :--- | :--- | :--- |
| **M1** | Research & Project Setup | Cấu trúc thư mục, `.venv`, `requirements.txt`, raw dataset + SHA-256 + UCI metadata, `PROJECT_SPEC.md`, `ARCHITECTURE.md`, `IMPLEMENTATION_PLAN.md`, `DECISIONS.md`, `PROGRESS.md`, `data/README.md` | Môi trường Python & thư viện cài đặt thành công; dataset tải từ nguồn UCI chính thức; nguồn, license, schema & label mapping được xác minh thực tế |
| **M2** | Data Exploration & Preprocessing | `src/data/preprocess.py`, `notebooks/01_data_exploration.ipynb`, `docs/DATASET.md`, `data/processed/` (splits sạch + thống kê), biểu đồ EDA | Xác minh nhãn chuẩn (`is_phishing`: 1=Phishing, 0=Benign); 0 giá trị null/lỗi; 0 trùng lặp URL giữa train/val/test; 0 trùng registered domain giữa các tập; phân tích rõ ràng collection bias & rủi ro leakage |
| **M3** | Feature Engineering | `src/features/config.py`, `src/features/url_parser.py`, `src/features/url_extractor.py`, `notebooks/02_feature_engineering.ipynb`, `docs/METHODOLOGY.md`, `tests/test_url_parser.py`, `tests/test_feature_extractor.py` | 27 đặc trưng chuẩn hóa, không trùng chức năng, có tài liệu công thức/trường hợp biên, 100% offline, unit test pass hoàn toàn (bao gồm Unicode, Punycode, IP, `@`, port, malformed URL) |
| **M4** | Machine Learning | `src/models/train.py`, `notebooks/03_model_experiments.ipynb`, `artifacts/` (4 mô hình + mô hình tốt nhất + metadata + schema + experiment config) | Huấn luyện & tuning 4 thuật toán bắt buộc (Logistic Regression, Decision Tree, Random Forest, SVM) qua Pipeline + Group CV; lưu và load lại được artifact; test set hoàn toàn chưa bị đụng chạm |
| **M5** | Evaluation | `src/models/evaluate.py`, `src/models/explainer.py`, `reports/metrics/`, `reports/figures/` (Confusion Matrix, ROC, PR, Calibration, Feature Importance), phân tích FP/FN, kiểm tra calibration | Đánh giá đầy đủ trên tập test độc lập; so sánh 4 thuật toán đa tiêu chí (Recall, Precision, F1, ROC-AUC, PR-AUC, Brier/Calibration, tốc độ); phân tích FP/FN thực tế; chọn mô hình có cơ sở thực nghiệm |
| **M6** | Application Development | `src/models/predictor.py`, `api/` (`main.py`, `schemas.py`, `database.py`, `service.py`), `frontend/app.py` | API FastAPI hoạt động 4 endpoint; Streamlit hiển thị đủ 4 khu vực; dự đoán hoàn toàn từ mô hình thật; lưu và lọc được lịch sử SQLite; không có dữ liệu mock |
| **M7** | Testing & Security Review | Toàn bộ suite `tests/` (parser, extractor, preprocessing, model load/predict, DB, API, integration), `docs/SECURITY.md`, `reports/TEST_REPORT.md` | Tất cả test Pytest pass; kiểm thử đầy đủ happy-path & error/edge-case; rà soát bảo mật đạt toàn bộ mục Phần 10 |
| **M8** | Finalization | `README.md`, `reports/experiment_report.md`, `docs/DEMO_GUIDE.md`, cập nhật cuối `PROGRESS.md` & `DECISIONS.md` | Toàn bộ 16 tiêu chí nghiệm thu Phần 17 được kiểm chứng có bằng chứng thực tế; tài liệu nhất quán với số liệu thực nghiệm thật |

---

## Chi tiết kỹ thuật từng chặng

### M1 — Research & Project Setup
1. Kiểm tra hệ thống (OS, CPU, RAM, ổ cứng, Python 3.12) và thiết lập `.venv`.
2. Tải trực tiếp dataset PhiUSIIL (UCI ID 967) từ `archive.ics.uci.edu`, lưu metadata JSON và kiểm tra hàm băm SHA-256.
3. Khảo sát nhanh file CSV gốc: số dòng, số cột, kiểu dữ liệu, kiểm chứng thực nghiệm ý nghĩa của `label=0` và `label=1` dựa trên danh sách URL thật.
4. Hoàn thiện bộ tài liệu nền tảng.

### M2 — Data Exploration & Preprocessing
1. EDA toàn diện: phân bố lớp, kiểm tra null/trùng/mâu thuẫn nhãn, thống kê URL gốc (scheme, domain, path, TLD, độ dài).
2. Phân tích **Data Leakage** và **Dataset Construction Bias**:
   - Liệt kê tường minh ~30 cột HTML/DOM và các cột suy dẫn toàn cục (`URLSimilarityIndex`, `TLDLegitimateProb`, `URLCharProb`, `FILENAME`) buộc phải loại bỏ.
   - Kiểm tra đặc điểm phân bố URL gốc giữa lớp Benign và Phishing (ví dụ: tỷ lệ HTTPS, tỷ lệ đường dẫn rỗng/root path, tiền tố `www.`) để ghi nhận trung thực giới hạn dữ liệu.
3. Thiết kế pipeline tiền xử lý:
   - Giữ nguyên bản `data/raw/PhiUSIIL_Phishing_URL_Dataset.csv`.
   - Chuẩn hóa nhãn sang chuẩn bài toán phát hiện tấn công (`is_phishing`: `1` = Phishing, `0` = Benign).
   - Loại bỏ URL null/rỗng, loại bỏ URL trùng lặp chính xác (và xử lý xung đột nhãn nếu có).
   - Trích xuất `registered_domain` làm nhóm (group key) bằng `tldextract` offline.
   - Thực hiện **Stratified Group Split** (~70% Train / ~15% Validation / ~15% Test) sao cho giao điểm `registered_domain` giữa 3 tập bằng rỗng (`0` overlap).
4. Tạo notebook `notebooks/01_data_exploration.ipynb` có chạy thật và lưu kết quả.

### M3 — Feature Engineering
1. Quản lý tập trung từ khóa nhạy cảm (10 từ khóa chuẩn theo spec) và danh sách TLD rủi ro cao trong `src/features/config.py`.
2. Xây dựng `src/features/url_parser.py`:
   - Validation an toàn (độ dài `<= 2048`, cấm control char, cấm scheme nguy hiểm).
   - Chuẩn hóa URL thiếu scheme (ví dụ `example.com/login` -> xử lý rõ ràng và ghi nhận `has_https = 0`).
   - Xử lý Unicode, IDN/Punycode (`idna`), địa chỉ IPv4/IPv6, cổng tùy chỉnh, ký tự `@` và percent-encoding.
3. Xây dựng `src/features/url_extractor.py` với 27 đặc trưng cố định (Structure 11, Domain 6, Keyword 5, Technical 5), tránh trùng chức năng (`has_ip_host` hợp nhất với `has_ip_address`; `has_unusual_port` hợp nhất với `has_custom_port`).
4. Viết unit test toàn diện và notebook `notebooks/02_feature_engineering.ipynb`.

### M4 — Machine Learning
1. Trích xuất ma trận đặc trưng 27 chiều cho Train / Val / Test (từ cùng `url_extractor.py`), lưu cache sạch trong `data/processed/`.
2. Xây dựng baseline (DummyClassifier + Logistic Regression mặc định).
3. Triển khai & tuning 4 thuật toán bắt buộc bên trong `sklearn.pipeline.Pipeline` với `StratifiedGroupKFold(n_splits=5)` trên tập Train và đánh giá chọn cấu hình trên tập Validation (tuyệt đối không chạm tập Test):
   - **Logistic Regression** (`StandardScaler` + `LogisticRegression`, tune `C`, `class_weight`).
   - **Decision Tree** (`DecisionTreeClassifier`, tune `max_depth`, `min_samples_leaf`, `class_weight`).
   - **Random Forest** (`RandomForestClassifier`, tune `n_estimators`, `max_depth`, `min_samples_leaf`, `max_features`).
   - **Support Vector Machine** (`StandardScaler` + `LinearSVC` với `CalibratedClassifierCV` để phù hợp quy mô ~165k mẫu huấn luyện và xuất xác suất đáng tin cậy; đánh giá rõ ràng lý do chọn `LinearSVC` thay vì kernel `SVC` $O(n^2\text{--}n^3)$ trong `DECISIONS.md` — đồng thời có thể kiểm chứng nhanh xem có cần bổ sung thí nghiệm RBF-SVM/Nystroem hay XGBoost dựa trên kết quả thực tế hay không).
4. Kiểm tra **Probability Calibration** (Brier Score, Expected Calibration Error — ECE, Calibration Curve) trên Validation; áp dụng `CalibratedClassifierCV` (isotonic hoặc sigmoid) nếu cần cải thiện độ tin cậy xác suất.
5. Lưu toàn bộ artifacts mô hình, cấu hình thực nghiệm, random seed (`42`) và feature schema.

### M5 — Evaluation
1. Chạy đánh giá một lần duy nhất trên tập **Test độc lập** cho cả 4 mô hình.
2. Tính đầy đủ: Accuracy, Precision, Recall, F1-score, ROC-AUC, PR-AUC, Brier Score, ECE, Confusion Matrix (TP, TN, FP, FN), Training Time, Inference Time (ms/URL).
3. Sinh biểu đồ chất lượng cao lưu vào `reports/figures/`:
   - Biểu đồ so sánh 4 mô hình.
   - Confusion Matrix cho các mô hình.
   - ROC Curve & Precision-Recall Curve (overlay 4 mô hình).
   - Calibration Curve (Reliability Diagram).
   - Global Feature Importance & SHAP summary.
4. Phân tích chuyên sâu **False Positives** và **False Negatives** trên tập Test (phân loại các mẫu URL bị dự đoán sai, tìm nguyên nhân gốc và giới hạn của tiếp cận URL-only).
5. Chọn mô hình triển khai cuối cùng dựa trên bằng chứng thực nghiệm đa tiêu chí.

### M6 — Application Development
1. Xây dựng `src/models/predictor.py` và `src/models/explainer.py` (hỗ trợ local feature contribution theo từng URL với SHAP/TreeExplainer hoặc LinearExplainer tùy mô hình được chọn).
2. Xây dựng FastAPI backend (`api/`) với 4 endpoint chuẩn, SQLite repository an toàn, xử lý lỗi chuẩn hóa, không rò rỉ stack trace.
3. Xây dựng Streamlit frontend (`frontend/app.py`) gồm 4 tab/khu vực: URL Scanner, Threat Analysis, Model Performance, Scan History.
4. Kiểm chứng end-to-end khi chạy cả FastAPI và Streamlit thực tế.

### M7 — Testing & Security Review
1. Viết và chạy toàn bộ bộ test Pytest (`tests/`): URL Parser, Feature Extractor, Preprocessing, Model Load & Prediction, Database (bao gồm lỗi DB), API (bao gồm model missing, malformed input, oversized URL, dangerous scheme), Integration E2E.
2. Rà soát bảo mật từng yêu cầu trong Phần 10 và ghi nhận vào `docs/SECURITY.md`.
3. Xuất `reports/TEST_REPORT.md` từ kết quả chạy Pytest thực tế.

### M8 — Finalization
1. Hoàn thiện `README.md` (cài đặt, huấn luyện, chạy API, chạy frontend, chạy test, kết quả thực tế, hạn chế).
2. Hoàn thiện báo cáo nghiên cứu khoa học `reports/experiment_report.md` đủ 12 mục theo Phần 13.2.
3. Hoàn thiện tài liệu hướng dẫn demo `docs/DEMO_GUIDE.md` và rà soát 16/16 tiêu chí nghiệm thu Phần 17.
