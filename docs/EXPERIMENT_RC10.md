# SafeWeb AI 1.1.0-rc10

[Biểu đồ nhãn và cách chia tập](DATASET.md) · [Balanced Accuracy, MCC và PR-AUC](../reports/experiment_report.md) · [Danh mục tệp](../data/README.md)

> Báo cáo lịch sử. [Random Forest RC11](EXPERIMENT_RC11.md) đã thay RC10 làm mặc định.

RC10 dùng Random Forest với 105 cây và 35 đặc trưng. 8 đặc trưng mới mô tả tên máy chủ, hậu tố, các đoạn đường dẫn, phần tài liệu và đuôi tệp. Không có danh sách tên miền được miễn cảnh báo. Đặc trưng tài liệu có thể xuất hiện ở cả hai lớp.

## Dữ liệu và quyết định

- Từ [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish/tree/eca603e0ecd4f698f8d4d226c088659e72681239/data), chương trình chỉ đọc URL và nhãn. Không mở các trang đích. Nhãn do nhà phát hành cung cấp.
- Trong 168.060 mẫu test, loại 81.033 dòng trùng miền với hai nguồn cũ hoặc tập tham chiếu, 14 dòng không hợp lệ và 779 URL chuẩn hóa trùng. Còn 86.234 URL trên 53.473 miền, gồm 42.547 mẫu phishing. Đã dùng kết quả RC9 trên tập này để quyết định bổ sung nguồn train. Vì vậy kết quả RC10 là đánh giá trên miền tách biệt, chưa phải kiểm định mù trên một nguồn mới.
- Từ 498.255 mẫu train PhreshPhish, lọc miền thuộc các nguồn trước và mọi miền test PhreshPhish, loại dòng không hợp lệ, trùng hoặc mâu thuẫn. Còn 165.540 mẫu, trong đó 122.953 dùng để học, 17.427 để hiệu chỉnh và 25.160 để chọn ngưỡng.
- Tổng cộng 475.989 mẫu huấn luyện, bao gồm 28.000 URL mô phỏng và 245 liên kết tham chiếu giả định hợp lệ. Trọng số phishing HTTPS ở hai nguồn cũ là 2,5. Hiệu chỉnh isotonic trên 60.289 mẫu tách miền với train và validation. SHAP giải thích rừng trước hiệu chỉnh.
- Tìm cặp ngưỡng từ 0,30 tới 0,69 theo bước 0,01. Tối đa hóa tổng F1 validation ba nguồn, trừ điểm nếu hai nguồn cũ vượt 14% báo nhầm, recall dưới 92% hoặc recall phishing HTTPS dưới 91%. Kết quả là 0,34 cho HTTPS có đường dẫn và 0,51 cho phần còn lại. Phân mức Low, Medium và High vẫn theo 0,30 và 0,70.

## Kết quả kiểm thử

| Nguồn | Phiên bản | F1 | Báo nhầm | Bỏ sót | ECE |
|---|---|---:|---:|---:|---:|
| PhiUSIIL | RC5 | 95,79% | 1.033 | 256 | 0,0346 |
| PhiUSIIL | RC10 | 96,23% | 911 | 242 | 0,0391 |
| EdgePhish | RC5 | 93,64% | 2.844 | 322 | 0,0512 |
| EdgePhish | RC10 | 94,02% | 2.391 | 545 | 0,0496 |
| PhreshPhish | RC5 | 74,16% | 10.730 | 11.152 | 0,1628 |
| PhreshPhish | RC10 | 83,20% | 6.765 | 7.420 | 0,0680 |

Trên EdgePhish, 33/298 mẫu phishing HTTPS bị bỏ sót so với 52 ở RC5. Trong nhóm còn lại, số bỏ sót tăng từ 270 lên 512. Trên PhiUSIIL, F1 vẫn thấp hơn Decision Tree 1.0.0 (97,44%) và ECE tăng so với RC5. Trong 200 liên kết tham chiếu, số cảnh báo giảm từ 62 xuống 29. Điểm đã hiệu chỉnh có thể sai khi phân bố URL thay đổi.

## Tái lập

Xem [thống kê trên hai nguồn gốc](../experiments/1.1.0-rc10/tuned.json) và [đánh giá PhreshPhish](../experiments/1.1.0-rc10/independent.json). Cần giữ tệp đối chiếu RC9 và các tệp CSV gốc mô tả trong RC5. Chạy trong một bản sao chưa có thư mục đầu ra RC10. Hai lệnh phresh và phresh_train dùng mạng để lấy bộ dữ liệu cố định từ Hugging Face. Quét URL trong ứng dụng hoạt động ngoại tuyến.

```powershell
python -m src.data.extended
python -m src.data.phresh
python -m src.data.phresh_train
python -m src.models.rc10
python -m src.models.independent
```

RC6 thử thêm 8 đặc trưng, RC7 thử tăng số mẫu HTTPS bằng biến đổi vector, RC8 và RC9 thử các ngưỡng khác nhau theo đường dẫn. RC10 huấn luyện mới, không sử dụng các vector biến đổi của RC7. Tất cả test cũ đã dùng nhiều lần. Khi đánh giá triển khai thực tế cần đóng băng phiên bản và thu tập xác nhận ở thời gian muộn hơn.
