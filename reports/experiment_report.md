# SafeWeb AI · Báo cáo thực nghiệm 1.1.0-rc11

[Thực nghiệm RC11 · 13/12/2026](../docs/EXPERIMENT_RC11.md) bổ sung bốn mô hình cùng 35 đặc trưng. Tab Quét URL có bốn mô hình RC11. Sáu mô hình cũ nằm trong Hiệu năng → Chế độ nghiên cứu nâng cao. Random Forest RC11 là mặc định cho quét đơn và quét CSV.

**Câu hỏi nghiên cứu**. Khi chỉ quan sát chuỗi URL, mô hình có duy trì khả năng nhận diện phishing trên nhiều nguồn có phân bố khác nhau không?

## Thiết kế

Random Forest học 35 đặc trưng trên 475.989 mẫu, gồm 46,31% phishing theo số dòng và 50,06% theo tổng trọng số. Tách miền giữa các tập. Dùng 60.289 mẫu để hiệu chỉnh isotonic và 103.942 mẫu để chọn hai ngưỡng. Xem [phân bố và biểu đồ](../docs/DATASET.md) cùng [phương pháp](../docs/METHODOLOGY.md).

## Kết quả trên 165.016 URL test

F1 gộp của Random Forest đạt **88,86%**, Decision Tree 86,05%, Logistic Regression 85,26% và LinearSVC 84,73%. Random Forest có Accuracy 88,93%, Precision 87,87%, Recall 89,88% và MCC 0,7787. Mô hình báo nhầm 10.067 URL và bỏ sót 8.207 URL. Tỷ lệ gộp phụ thuộc số URL của từng nguồn.

### Random Forest RC11 theo nguồn

| Nguồn | F1 | Balanced Accuracy | MCC | PR-AUC | FP | FN |
|---|---:|---:|---:|---:|---:|---:|
| PhiUSIIL | 96,23% | 96,94% | 0.9340 | 0.9919 | 911 | 242 |
| EdgePhish | 94,02% | 92,87% | 0.8667 | 0.9913 | 2.391 | 545 |
| PhreshPhish | 83,20% | 83,54% | 0.6710 | 0.9131 | 6.765 | 7.420 |

FP là cảnh báo nhầm, FN là bỏ sót. Balanced Accuracy là trung bình của recall hai lớp. MCC = (TP × TN − FP × FN) / √((TP + FP)(TP + FN)(TN + FP)(TN + FN)). Hai chỉ số này được tính từ ma trận nhầm lẫn tại ngưỡng triển khai. PR-AUC lấy từ kết quả đánh giá theo điểm trong [tuned.json](../experiments/1.1.0-rc11/forest_rc11/tuned.json).

## Diễn giải

PhreshPhish khó nhất trong ba nguồn. F1 tăng từ 74,16% ở RC5 lên 83,20% ở RC11 nhưng mô hình vẫn bỏ sót 7.420 URL. Trên EdgePhish, số cảnh báo nhầm giảm 453 và số bỏ sót tăng 223. Riêng nhóm phishing HTTPS giảm từ 52 xuống 33 lần bỏ sót. Trong lần đánh giá lịch sử trên 200 URL tham chiếu giả định hợp lệ, RC10 cảnh báo 29 lần. Xem [so sánh RC5 và RC10, ECE và cách tái lập](../docs/EXPERIMENT_RC10.md).

## Giới hạn và thực nghiệm tiếp theo

Các phiên bản đã dùng lại test. Kết quả RC9 ảnh hưởng tới quyết định thêm PhreshPhish. Việc tách miền chưa chứng minh khả năng tổng quát hóa theo thời gian. Không thể quy mức cải thiện riêng cho trọng số khi dữ liệu và đặc trưng cũng thay đổi.

Để đo tác động của trọng số, cần giữ nguyên dữ liệu, miền, seed, cấu hình cây và quy trình chọn ngưỡng cho ba phương án gồm trọng số đều, class_weight="balanced" và trọng số RC11. So sánh từng nguồn theo MCC, Balanced Accuracy, PR-AUC, FP và FN trên tập mới sau khi chốt mô hình. Đây là đề xuất chưa có kết quả.

[Báo cáo 12 phần của bản 1.0.0](experiment_1.0.0.md) · [Kiểm thử ứng dụng](TEST_REPORT.md)
