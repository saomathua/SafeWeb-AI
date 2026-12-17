# PROGRESS TRACKER — SafeWeb AI

[Thực nghiệm RC11 · 13/12/2026](docs/EXPERIMENT_RC11.md) bổ sung bốn mô hình cùng 35 đặc trưng. Tab Quét URL có bốn mô hình RC11. Sáu mô hình cũ nằm trong Hiệu năng → Chế độ nghiên cứu nâng cao. Random Forest RC11 là mặc định cho quét đơn và quét CSV.

## Hiện trạng RC11 · 13/12/2026

Nhật ký 8 mốc bên dưới thuộc 1.0.0. Các thay đổi đã triển khai sau mốc đó được tóm tắt dưới đây.

- [Random Forest RC11](docs/EXPERIMENT_RC11.md) dùng 35 đặc trưng, ba nguồn và hiệu chỉnh isotonic. Bốn mô hình RC11 dùng chung dữ liệu. Web, API và quét CSV mặc định dùng forest_rc11. Để thử RC10, RC5 hoặc bốn mô hình 1.0.0, mở Hiệu năng → Chế độ nghiên cứu nâng cao.
- [Ứng dụng](docs/ARCHITECTURE.md) có 5 tab, quét CSV, tải PDF và tùy chọn lưu lịch sử với hạn 30 ngày cho bản ghi mới.
- [Kiểm thử](reports/TEST_REPORT.md) và [báo cáo thực nghiệm](reports/experiment_report.md) ghi kết quả riêng. Đã hoàn tất [đối chiếu 3 phương án trọng số và kiểm định mù theo thời gian 12/2026](docs/EXPERIMENT_GROUP4.md) trên 800 tên miền mới hoàn toàn (`0` trùng miền).

## Nhật ký 8 mốc 1.0.0

Tất cả 8 Milestone đã hoàn thành và vượt qua tiêu chí nghiệm thu thực tế (Quality Gates).

| Milestone | Tên chặng | Trạng thái | Tóm tắt sản phẩm đã kiểm chứng |
| :--- | :--- | :---: | :--- |
| **M1** | Research & Project Setup | `Done` | Kiểm tra môi trường Windows/Python 3.12, tạo `.venv`, tải & xác minh SHA-256 + CC BY 4.0 + label mapping của PhiUSIIL (UCI 967), tạo bộ tài liệu nền tảng |
| **M2** | Data Exploration & Preprocessing | `Done` | `src/data/preprocess.py`, `src/data/eda.py`, `notebooks/01_data_exploration.ipynb`, `docs/DATASET.md`, 3 biểu đồ EDA, Group Split 70/15/15 với `0` overlap URL & domain |
| **M3** | Feature Engineering | `Done` | `src/features/config.py`, `url_parser.py`, `url_extractor.py`, `build_features.py`, `notebooks/02_feature_engineering.ipynb`, `docs/METHODOLOGY.md`, 27 đặc trưng chuẩn hóa (9,043 URLs/s), 49 unit test PASS |
| **M4** | Machine Learning | `Done` | `src/models/train.py`, `calibration_utils.py`, huấn luyện & 5-fold domain-group CV tuning 4 thuật toán (LR, DT, RF, SVM), kiểm định calibration, lưu `artifacts/best_model.joblib` & kiểm chứng reload |
| **M5** | Evaluation | `Done` | `src/models/evaluate.py`, `explainer.py`, `notebooks/03_model_experiments.ipynb`, đánh giá độc lập Test set (`n=35,165`, 20,660 unseen domains), 6 biểu đồ, Artifact Ablation Study, phân tích FP/FN & OOD probes |
| **M6** | Application Development | `Done` | `src/models/predictor.py`, `api/` (`main.py`, `schemas.py`, `database.py`), `frontend/app.py` (4 khu vực), xác minh vận hành thật song song FastAPI + Streamlit + SQLite |
| **M7** | Testing & Security Review | `Done` | 7 module Pytest (**85/85 PASSED** trong 5.39s), xác minh zero outbound network calls & AST audit bảo mật, `docs/SECURITY.md`, `reports/TEST_REPORT.md` |
| **M8** | Finalization | `Done` | `README.md`, báo cáo nghiên cứu 12 phần `reports/experiment_report.md`, `docs/DEMO_GUIDE.md`, nghiệm thu 16/16 tiêu chí Phần 17 |

---

## Nhật ký nghiệm thu chi tiết từng Milestone

- **M1**: Xác minh PhiUSIIL (UCI ID 967, CC BY 4.0, `235,795` dòng, `56` cột, SHA-256 `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`). Phát hiện và ghi nhận rủi ro leakage (53 cột HTML/DOM/target-derived) và collection bias (`100%` Benign gốc là `https://www.<domain>`).
- **M2**: Làm sạch còn `234,434` mẫu (`134,849` Benign / `99,585` Phishing, `175,508` registered domains). LPT Stratified Group Split chia đúng `164,104` / `35,165` / `35,165` với tỷ lệ phishing đồng nhất `42.48%` và `0 / 0 / 0` overlap.
- **M3**: Triển khai 27 đặc trưng URL-only offline (hợp nhất trùng chức năng theo ADR-004, chuẩn hóa RFC-3986 & `www.` theo ADR-006). 49/49 unit test parser & extractor PASS.
- **M4**: Huấn luyện & tinh chỉnh 4 thuật toán bắt buộc bên trong Pipeline + 5-fold domain-disjoint Group CV. Chọn **Decision Tree (`max_depth=8, min_samples_leaf=20`, isotonic CV5 calibration)** hoàn toàn dựa trên tập Validation (`Val F1 = 0.9691, ECE = 0.0166, Latency = 5.84 ms`).
- **M5**: Đánh giá một lần duy nhất trên tập Test độc lập: Decision Tree đạt `F1 = 0.9744, Acc = 0.9779, Prec = 0.9580, Rec = 0.9914, ROC-AUC = 0.9967, PR-AUC = 0.9963, Brier = 0.0181, ECE = 0.0248, 6.75 ms/URL` (ngang Random Forest `F1 = 0.9744` nhưng nhanh hơn 6.3 lần). Ablation 23 đặc trưng lexical/domain-only vẫn đạt `0.9335 F1 / 0.9904 ROC-AUC`.
- **M6**: FastAPI (`POST /api/v1/scan`, `GET /api/v1/history`, `GET /api/v1/models`, `GET /api/v1/health`) + SQLite + Streamlit 4 tabs chạy thực tế không lỗi, không cảnh báo deprecation, không mock data.
- **M7**: `85/85` Pytest PASS (100%), hoàn thiện `docs/SECURITY.md` và `reports/TEST_REPORT.md`.
- **M8**: Hoàn thiện toàn bộ tài liệu triển khai, báo cáo thực nghiệm 12 mục và hướng dẫn demo bảo vệ đồ án.
