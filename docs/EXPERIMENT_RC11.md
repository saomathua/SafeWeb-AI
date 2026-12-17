# RC11 · So sánh bốn thuật toán ngày 13/12/2026

Bốn mô hình được huấn luyện mới từ cùng ma trận 475.989 × 35. Dùng [cách chia RC10](DATASET.md), seed 42, 23.821 mẫu phishing HTTPS của PhiUSIIL và EdgePhish có trọng số 2,5. Các mẫu khác có trọng số 1. Tập hiệu chỉnh gồm 60.289 URL, validation 103.942 URL, test 165.016 URL. Kiểm tra miền đăng ký không giao nhau.

- Random Forest có 105 cây. Hai thuật toán cây giới hạn độ sâu 24 và tối thiểu 3 mẫu mỗi lá.
- Logistic Regression và LinearSVC dùng StandardScaler học trên train. Cả hai dùng C=1. Isotonic học từ margin của LinearSVC hoặc xác suất của ba thuật toán còn lại.
- Chọn ngưỡng riêng cho từng mô hình trên validation theo [quy tắc RC10](EXPERIMENT_RC10.md). Các ngưỡng dưới đây lần lượt áp dụng cho HTTPS có đường dẫn sau chuẩn hóa và các trường hợp còn lại.

## Test gộp theo URL

| Mô hình | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | Balanced Accuracy | MCC | FP | FN | ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| [Random Forest](../experiments/1.1.0-rc11/forest_rc11/tuned.json) | 88,93% | 87,87% | 89,88% | 88,86% | 0.9506 | 0.9542 | 88,94% | 0.7787 | 10067 | 8207 | 26.463 |
| [Decision Tree](../experiments/1.1.0-rc11/tree_rc11/tuned.json) | 86,35% | 86,46% | 85,65% | 86,05% | 0.8952 | 0.8753 | 86,34% | 0.7270 | 10879 | 11639 | 0.359 |
| [Logistic Regression](../experiments/1.1.0-rc11/lr_rc11/tuned.json) | 84,99% | 82,39% | 88,34% | 85,26% | 0.9241 | 0.9287 | 85,04% | 0.7018 | 15317 | 9458 | 0.188 |
| [Support Vector Machine (LinearSVC)](../experiments/1.1.0-rc11/svm_rc11/tuned.json) | 84,22% | 80,83% | 89,01% | 84,73% | 0.9237 | 0.9292 | 84,30% | 0.6883 | 17120 | 8912 | 0.742 |

Thời gian là trung vị 50 lần dự đoán và hiệu chỉnh một vector sau 5 lượt làm nóng trên máy huấn luyện. Không bao gồm phân tích URL, SHAP hay HTTP. Kết quả có thể thay đổi theo tải máy.

## F1 theo nguồn

| Khóa API | PhiUSIIL | EdgePhish | PhreshPhish | Ngưỡng HTTPS có đường dẫn | Còn lại |
|---|---:|---:|---:|---:|---:|
| forest_rc11 | 96,23% | 94,02% | 83,20% | 34,00% | 51,00% |
| tree_rc11 | 93,57% | 91,75% | 79,66% | 30,00% | 30,00% |
| lr_rc11 | 96,38% | 89,55% | 78,75% | 30,00% | 46,00% |
| svm_rc11 | 95,94% | 88,10% | 78,68% | 30,00% | 41,00% |

Random Forest dẫn đầu về F1 gộp, EdgePhish và PhreshPhish. Logistic Regression có F1 cao nhất trên PhiUSIIL. Random Forest RC11 thay RC10 làm mặc định cho quét đơn và quét CSV. Hai phiên bản dùng cùng cấu hình. Các mô hình dùng chung dữ liệu, nhưng chưa tối ưu siêu tham số với ngân sách ngang nhau. Test đã được xem ở các phiên bản trước. Kết quả chỉ áp dụng cho cấu hình và dữ liệu đã đo.

## Tái lập và sử dụng

Chuẩn bị [CSV và báo cáo RC10](EXPERIMENT_RC10.md#tái-lập) trong bản sao có thư mục đầu ra experiments/1.1.0-rc11 chưa tồn tại. Chạy `python -m src.models.rc11` từ thư mục gốc. [Mã huấn luyện](../src/models/rc11.py) kiểm tra đầu vào, ghi model.joblib và tuned.json theo khóa API. Khởi động lại API sau khi thêm mô hình.

Trong Quét URL → Tùy chọn nâng cao, chọn một trong bốn thuật toán RC11. **Random Forest · Mặc định** được chọn sẵn. RC10, RC5 và bốn mô hình gốc nằm trong **Hiệu năng → Chế độ nghiên cứu nâng cao**. Sau khi quét, dùng **So sánh 4 mô hình RC11**. Các lượt so sánh không lưu lịch sử. Tab Hiệu năng cho phép xem theo từng nguồn hoặc toàn bộ test.
