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

## Đối chiếu trọng số & Kiểm định mù theo thời gian (17/12/2026)

Hai thực nghiệm mở rộng đề xuất sau khi chốt RC11 đã được triển khai đầy đủ tại [docs/EXPERIMENT_GROUP4.md](../docs/EXPERIMENT_GROUP4.md) (mã tái lập: [src/models/rc11_ablation.py](../src/models/rc11_ablation.py), dữ liệu mù: [data/prospective-2026-12.csv](../data/prospective-2026-12.csv)).

- **Đối chiếu 3 phương án trọng số** (giữ nguyên dữ liệu, miền, `seed=42`, cấu hình rừng `105` cây, hiệu chỉnh isotonic và quy tắc chọn ngưỡng): trên test gộp `165.016` URL, trọng số RC11 (`2,5×` phishing HTTPS nguồn cũ) đạt MCC `0,7787` và Balanced Accuracy `88,94%`, cao hơn nhẹ so với `class_weight="balanced"` (`0,7773` / `88,87%`) và trọng số đều `1,0` (`0,7747` / `88,73%`). Tuy nhiên mức chênh lệch giữa ba phương án khá hẹp (`uniform` nhỉnh nhẹ trên PhiUSIIL, `balanced` nhỉnh nhẹ trên PhreshPhish), cho thấy đóng góp chính vẫn đến từ dữ liệu đa nguồn, 35 đặc trưng và hiệu chỉnh hai ngưỡng.
- **Đánh giá mù theo thời gian trên 800 URL miền mới hoàn toàn (`17/12/2026`, `0` trùng miền với 494.324 miền cũ)**: `Random Forest RC11` dẫn đầu toàn bộ 6 mô hình đã đóng băng với F1 **81,49%**, Balanced Accuracy **82,62%**, MCC **0,6575** và PR-AUC **0,8913** (giảm tỷ lệ báo nhầm trên URL hợp lệ đường dẫn sâu từ **100,00%** ở Decision Tree 1.0.0 xuống **13,50%**, đồng thời tăng Recall phishing HTTPS từ **59,87%** ở RC5 lên **70,07%**). Dù vậy, mô hình vẫn bỏ sót **29,93% (`91/304`)** mẫu phishing HTTPS mới và `ECE` tăng lên `0,1055` do dịch chuyển phân bố, khẳng định giới hạn bản chất của phương pháp URL-only.

## Giới hạn còn lại

- Các tập test cũ (`PhiUSIIL`, `EdgePhish`, `PhreshPhish`) đã được xem lại qua nhiều phiên bản; kết quả tổng quát hóa độc lập cần tham chiếu kèm tập mù 12/2026 (`n = 800`).
- Tập mù 12/2026 dùng nhãn ước lượng *proxy-benign* (Tranco Top 100k + trích dẫn Wikipedia) và feed phishing công khai (OpenPhish + Phishing.Database), chưa thay thế được kiểm định dài hạn trên lưu lượng doanh nghiệp có kiểm duyệt thủ công.

[Chi tiết đối chiếu trọng số & tập mù 12/2026](../docs/EXPERIMENT_GROUP4.md) · [Báo cáo 12 phần của bản 1.0.0](experiment_1.0.0.md) · [Kiểm thử ứng dụng](TEST_REPORT.md)
