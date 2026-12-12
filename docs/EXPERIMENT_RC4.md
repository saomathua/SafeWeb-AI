# SafeWeb AI • RC4

Mô hình Random Forest thử nghiệm dùng 25 đặc trưng. Bỏ has_https và url_entropy, trừ một ký tự khỏi độ dài URL khi có HTTPS. Giữ nguyên tập huấn luyện RC3. Hiệu chỉnh isotonic trên một nhóm miền validation và chọn ngưỡng trên nhóm miền còn lại. Tiêu chí giảm giá trị lớn hơn giữa tỷ lệ báo nhầm và tỷ lệ bỏ sót. Không dùng test để chọn ngưỡng.

| Đánh giá | RC3 | RC4 ngưỡng 0,50 | RC4 ngưỡng 0,20 |
|---|---:|---:|---:|
| F1 EdgePhish | 94,23% | 93,24% | 91,30% |
| Báo nhầm EdgePhish | 11,58% | 5,91% | 17,89% |
| Recall EdgePhish | 97,81% | 91,70% | 96,71% |
| F1 PhiUSIIL | 96,71% | 91,45% | 90,53% |
| Số cảnh báo trên 385 URL độc lập | 216 | 244 | 279 |

RC4 ngưỡng 0,20 phát hiện 278/298 ca phishing HTTPS EdgePhish, tăng từ 213 của RC3. Cùng lúc có 2.130 cảnh báo nhầm trên 13.492 URL HTTPS hợp lệ, tăng từ 186. Không thay mô hình phục vụ. Hai phiên bản còn khác nhau về số cây, độ sâu, hiệu chỉnh và ngưỡng nên không thể quy toàn bộ chênh lệch cho biến giao thức.

Brier trên EdgePhish giảm từ 0,06208 xuống 0,05381 sau hiệu chỉnh RC4. ECE giảm từ 0,05977 xuống 0,01529. PhiUSIIL có Brier giảm từ 0,07576 xuống 0,05888. Đây là kết quả trên các tập nghiên cứu đã dùng nhiều lần.

Nguồn kiểm tra ngoài là Muin, Y. (2026), [Phising URLs](https://doi.org/10.5281/zenodo.22054210), CC BY 4.0. Dữ liệu được lọc offline. Bỏ 23.161 hàng trống, 18 hàng mơ hồ, 58 URL ngoài HTTPS, 542 URL trùng miền với dữ liệu trước, 2 URL lặp và 1 URL không hợp lệ. Còn 385 mẫu từ 325 miền. Tác giả không mô tả quy trình xác minh nhãn từng URL. Chỉ diễn giải số cảnh báo trên mẫu nghi phishing. Không đo báo nhầm hoặc hiệu chỉnh trên tập một lớp.

Tái lập sau khi chuẩn bị dữ liệu RC3 bằng python -m src.models.rc4 trong thư mục thực nghiệm mới, sau đó đặt Phishing URLs Fix.csv trong data/raw và chạy python -m src.models.rc4_external. Giữ bản sao kết quả gốc trước khi chạy. Tệp metrics.json và external.json ghi số liệu đo tại máy gốc. Giao diện tab hiệu năng chỉ đọc kết quả thử nghiệm.
