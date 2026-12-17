# SafeWeb AI • Kết quả thử nghiệm 1.1.0-rc1

> Tài liệu lịch sử RC1. Các quyết định triển khai dưới đây thuộc thời điểm thử nghiệm. Bản demo hiện dùng [RC11](EXPERIMENT_RC11.md).

**Giữ 1.0.0 cho ứng dụng.** Bản thử nghiệm bỏ sót thêm 118 mẫu phishing và cảnh báo nhầm thêm 192 mẫu hợp lệ trên tập test gốc. Chưa đủ căn cứ dùng điểm dự đoán làm xác suất ngoài môi trường nghiên cứu.

| Chỉ số ở ngưỡng 0,5 | 1.0.0 | 1.1.0-rc1 |
|---|---:|---:|
| F1 validation | 96,91% | 96,25% |
| F1 test | 97,44% | 96,43% |
| Recall test | 99,14% | 98,35% |
| Tỷ lệ cảnh báo nhầm test | 3,21% | 4,16% |
| Bỏ sót test | 128 | 246 |
| Brier test (thấp tốt hơn) | 0,01813 | 0,02157 |
| ECE 10 khoảng test (thấp tốt hơn) | 0,02481 | 0,02370 |
| Cảnh báo trên tham chiếu ngoài | 200/200 | 122/200 |
| Trong đó có tham số truy vấn | 19/19 | 7/19 |
| Trong đó không có tham số | 181/181 | 115/181 |

## Thiết kế và giới hạn

Giữ nguyên ba tập PhiUSIIL, 27 đặc trưng và siêu tham số Decision Tree của bản gốc. Thêm 24.000 URL mô phỏng từ miền hợp lệ thuộc train và 245 liên kết tham chiếu từ 10 miền. Hiệu chỉnh isotonic theo 5 fold tách miền. Không truy cập URL đích. Tập test gốc từng được đánh giá và được dùng lại để so sánh hồi quy.

Tệp data/reference-v1.csv lấy liên kết từ METADATA của các gói Python cài cục bộ, ghi nguồn và phiên bản từng dòng. Tối đa 40 liên kết mỗi miền. Loại miền thuộc PhiUSIIL. Tập giữ lại có 200 liên kết từ 22 miền không tham gia huấn luyện. Đây là mẫu thuận tiện thiên về tài liệu phần mềm, gồm cả ảnh và huy hiệu. Nhãn hợp lệ chỉ là giả định. Tỷ lệ cảnh báo ở đây không ước lượng được tỷ lệ dương tính giả thực tế. Không có mẫu phishing ngoài PhiUSIIL để đo recall và kiểm chứng hiệu chỉnh hai lớp trên phân phối mới.

Kiểm tra riêng hai ví dụ cũ cho điểm GitHub 0,999843 → 0,337808 và tài liệu Python 0,999843 → 0,995501. Bản mới vẫn báo nhầm ví dụ thứ hai.

Nên thu thập tập hai lớp có nhãn đã xác minh, gồm URL hợp lệ của nhiều ngành, phân tách theo thời gian và miền. Khóa tập đó trước lần đánh giá kế tiếp. Không tinh chỉnh trên 200 liên kết đã xem kết quả.

## Chạy lại

Dùng Python 3.12 và cài bằng `python -m pip install -r requirements.lock`. Tệp khóa ghi phiên bản trong môi trường Windows đã thử. Chưa xác minh cài mới trên Linux.

- Windows với .venv hiện tại dùng `./scripts/safeweb.ps1 test`, `./scripts/safeweb.ps1 api` và `./scripts/safeweb.ps1 ui` trong các terminal riêng. Có thể chỉ định Python 3.12 bằng -PythonPath.
- Để tái huấn luyện, dùng bản sao dự án mới có ba tệp data/processed/*_features.csv và artifacts/best_model.joblib gốc. Nếu thiếu dữ liệu, dùng các bước tải, tiền xử lý và trích xuất trong README. Giữ data/reference-v1.csv đã đóng băng. Chạy `python -m src.models.challenger` khi thư mục experiments/1.1.0-rc1 chưa tồn tại. Lệnh từ chối ghi đè. Đối chiếu mã SHA-256 và số liệu trong metrics.json. Khác biệt xuống dòng có thể làm đổi mã băm.
- Chạy `docker compose up --build --wait` để mở giao diện tại http://127.0.0.1:8501 và API tại http://127.0.0.1:8000. Lần build cần mạng. Dữ liệu lịch sử nằm trong volume history riêng. Dừng bằng `docker compose down`.
- CI trên GitHub Actions kiểm tra cấu hình, build, chạy pytest trong container tắt mạng và khởi động cả hai dịch vụ. Cần đưa mã nguồn, mô hình và tệp tham chiếu vào kho Git để kích hoạt.
