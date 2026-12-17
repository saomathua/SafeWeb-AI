# SafeWeb AI • Huấn luyện đa nguồn RC3

> Tài liệu lịch sử RC3. Các quyết định triển khai dưới đây thuộc thời điểm thử nghiệm. Bản demo hiện dùng [RC11](EXPERIMENT_RC11.md).

**Khuyến nghị giữ các bản RC3 ở chế độ thử nghiệm.** Mô hình phát hiện tốt hơn trên nhiều miền mới so với kết quả cảnh báo nhầm của bản cũ, nhưng vẫn bỏ sót nhiều mẫu phishing HTTPS. Ứng dụng vẫn nạp 1.0.0, chỉ nên dùng cho nghiên cứu.

## Nguồn và cách tách

- [PhiUSIIL, UCI 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) giữ nguyên 164.104 / 35.165 / 35.165 mẫu train / validation / test.
- [EdgePhish-5G, Zenodo 19371661](https://doi.org/10.5281/zenodo.19371661) dùng balanced_urls.csv với 170.000 mẫu mỗi lớp. MD5 ef52aea834e5057c0f77ff9065322fa4 khớp bản công bố. Dùng nhãn của tác giả, chưa xác minh từng URL. Không truy cập các website trong dữ liệu.
- Loại 386 dòng không hợp lệ, 48.183 dòng trùng miền đã đăng ký với PhiUSIIL hoặc dữ liệu tham chiếu, 648 dòng trùng URL chuẩn hóa. Không có xung đột nhãn còn lại trước khi khử trùng. Chia theo miền với seed 42 thành 203.549 / 43.617 / 43.617 mẫu, không có miền chung giữa các phần. Đây là phép chia lại của SafeWeb AI, không tái lập đánh giá theo thời gian của tác giả.
- RC2 dùng cùng 24.000 mẫu mô phỏng, 245 liên kết và tập train PhiUSIIL như RC1 cho cả bốn thuật toán. RC3 chỉ dùng 367.653 dòng train có nhãn từ hai bộ công bố, loại mọi mẫu mô phỏng và tham chiếu khỏi huấn luyện. Dùng cùng 27 đặc trưng và tham số mô hình gốc. Decision Tree và LinearSVC hiệu chỉnh isotonic và sigmoid tương ứng theo 5 fold tách miền. Hai mô hình còn lại dùng xác suất gốc.
- Tập test EdgePhish gồm miền mới từ cùng nguồn với train RC3. Chỉ các bản gốc và RC2 chưa từng học từ nguồn này. Tập test PhiUSIIL đã được dùng đánh giá nhiều lần. Chưa thể suy rộng kết quả sang dữ liệu hiện hành ngoài hai nguồn.

## Chọn mô hình trước khi đo test

Dùng ngưỡng 0,5. So sánh F1 thấp hơn trong hai tập validation. Decision Tree đạt 91,74%, Random Forest 91,62%, LinearSVC 89,38%, Logistic Regression 89,27%. Decision Tree thắng theo quy tắc đặt trước. Chênh lệch 0,12 điểm phần trăm chưa được kiểm định ý nghĩa thống kê.

## Kết quả test RC3

| Mô hình | F1 PhiUSIIL | F1 EdgePhish | Recall EdgePhish | FPR EdgePhish | Brier EdgePhish | ECE EdgePhish | Recall phishing HTTPS |
|---|---:|---:|---:|---:|---:|---:|---:|
| Decision Tree | 95,98% | 91,72% | 97,30% | 17,56% | 0,0709 | 0,0611 | 60,40% |
| Logistic Regression | 93,51% | 90,47% | 98,02% | 22,05% | 0,0693 | 0,0646 | 55,37% |
| LinearSVC | 93,68% | 90,24% | 98,38% | 23,23% | 0,0717 | 0,0683 | 53,36% |
| Random Forest | 96,71% | 94,23% | 97,81% | 11,58% | 0,0466 | 0,0468 | 71,48% |

FPR là tỷ lệ mẫu hợp lệ bị gắn nhãn phishing. Brier và ECE càng thấp càng tốt. Trong 19.994 URL hợp lệ của EdgePhish, Decision Tree gốc báo nhầm 99,62%, RC2 báo nhầm 73,69%, RC3 báo nhầm 17,56%. Recall cùng lúc giảm từ 99,99% xuống 97,30%. Trên PhiUSIIL, F1 của Decision Tree giảm từ 97,44% xuống 95,98%.

Random Forest dẫn đầu F1 trên cả hai tập test. Không đổi lựa chọn theo kết quả test. Trên EdgePhish chỉ 298/23.623 mẫu phishing dùng HTTPS, so với 13.492/19.994 mẫu hợp lệ. Random Forest bỏ sót 85/298 ca HTTPS và Decision Tree bỏ sót 118/298. Cần tập đánh giá mới có đủ phishing HTTPS từ thời gian gần đây, giữ riêng trước khi thử điều chỉnh trọng số hoặc bỏ đặc trưng giao thức.

## Tái lập

Dùng Python 3.12, requirements.lock và dữ liệu gốc được nêu trong README. Tệp CSV thô và lịch sử người dùng không có trong gói bàn giao. Đặt balanced_urls.csv vào data/raw. Dùng thư mục làm việc mới khi tái huấn luyện để giữ nguyên các kết quả đã công bố. Mỗi lệnh ghi kết quả vào đường dẫn riêng và từ chối ghi đè các bản huấn luyện. Giữ experiments/1.1.0-rc1/metrics.json cùng bản 1.0.0 gốc.

1. Chạy `python -m src.data.edgephish` khi chưa có data/processed/edgephish-v1.csv.
2. Chạy `python -m src.models.compare_four` khi chưa có thư mục RC2. Có thể dùng RC2 đi kèm.
3. Chạy `python -m src.models.multisource` khi chưa có thư mục RC3, sau đó `python -m src.models.edge_slices`.
4. Đối chiếu experiments/1.1.0-rc3/metrics.json và slices.json. Mã SHA-256 phụ thuộc cả cách xuống dòng của CSV. Chạy `python -m pytest -q` khi có đủ mô hình.

Kiểm thử cục bộ đạt 102/102, còn hai cảnh báo thư viện FastAPI và Starlette. Chưa kiểm chứng Docker và CI.
