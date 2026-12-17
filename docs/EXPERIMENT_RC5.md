# Random Forest RC5 cho bản demo

> Tài liệu lịch sử RC5. Các quyết định triển khai dưới đây thuộc thời điểm thử nghiệm. Bản demo hiện dùng [RC11](EXPERIMENT_RC11.md).

Mô hình dùng 100 cây, độ sâu tối đa 22, tối thiểu 3 mẫu mỗi lá, seed 42 và 27 đặc trưng. Tập huấn luyện có 391.898 dòng gồm 367.653 dòng PhiUSIIL và EdgePhish, 24.000 URL mô phỏng trên miền thuộc train và 245 URL tham chiếu giả định hợp lệ. Mẫu phishing HTTPS có trọng số 2. Các tập tách theo tên miền đăng ký. Không truy cập website trong dữ liệu.

## Quyết định triển khai

Ở ngưỡng 0,50, recall validation PhiUSIIL là 89,86%, dưới yêu cầu 90%. Sau lần đo này, quy trình chọn ngưỡng cao nhất từ 0,50 xuống 0,30 theo bước 0,01 với recall tối thiểu 92% (dự phòng 2 điểm phần trăm), recall phishing HTTPS tối thiểu 70% và tỷ lệ báo nhầm tối đa 15% trên từng nguồn validation. Kết quả là 0,43. Ngưỡng 0,30 và 0,70 vẫn dùng cho phân mức rủi ro. Điểm từ 0,43 đến dưới 0,70 có nhãn Phishing và rủi ro trung bình.

| Tập | F1 | Recall | Báo nhầm | Recall phishing HTTPS |
|---|---:|---:|---:|---:|
| PhiUSIIL validation | 92,87% | 92,13% | 4,63% | 90,89% |
| EdgePhish validation | 93,87% | 98,48% | 13,40% | 91,14% |
| PhiUSIIL test | 95,79% | 98,29% | 5,11% | 97,99% |
| EdgePhish test | 93,64% | 98,64% | 14,22% | 82,55% |

So với Decision Tree 1.0.0 trên PhiUSIIL, số báo nhầm tăng từ 650 lên 1.033 và số bỏ sót tăng từ 128 lên 256. Trên EdgePhish, tỷ lệ báo nhầm giảm từ 99,62% xuống 14,22%. Random Forest RC3 báo nhầm ít hơn RC5 trên EdgePhish (11,58%), nhưng bỏ sót 85/298 mẫu phishing HTTPS so với 52/298 của RC5.

RC5 cảnh báo 62/200 liên kết tham chiếu và 237/385 URL HTTPS nghi phishing từ Zenodo 22054210. Hai nhóm không đại diện cho lưu lượng thực tế. Nguồn Zenodo này thiếu nhóm đối chứng hợp lệ. Test đã được đánh giá nhiều lần trong quá trình phát triển. Cần một tập có nhãn mới theo thời gian để ước lượng khả năng tổng quát hóa.

## Tái lập

Xem [kết quả ở 0,50](../experiments/1.1.0-rc5/metrics.json) và [kết quả ở 0,43](../experiments/1.1.0-rc5/tuned.json). API kiểm tra SHA-256 của tệp mô hình so với báo cáo trước khi nạp. SHAP giải thích điểm rừng gốc chưa hiệu chỉnh. Với Decision Tree 1.0.0, SHAP chỉ giải thích cây cơ sở, có thể khác dự đoán sau hiệu chỉnh. Logistic Regression dùng log-odds, LinearSVC dùng điểm quyết định.

Để huấn luyện lại, dùng bản sao dự án với thư mục đầu ra RC5 chưa tồn tại, các CSV đúng checksum trong báo cáo và tệp `data/raw/Phishing URLs Fix.csv`. Chạy `python -m src.models.rc5` rồi `python -m src.models.rc5_threshold`. Lệnh huấn luyện gốc 1.0.0 không thay đổi mô hình demo.
