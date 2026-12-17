# Data Directory — SafeWeb AI

## Đầu vào chung của RC11 và RC10

Xem [nguồn, nhãn và số dòng](../docs/DATASET.md). Các CSV lớn có thể thiếu khi sao chép kho mã. Chạy ứng dụng với mô hình có sẵn không cần tải lại dữ liệu.

| Đường dẫn trong data/ | Vai trò |
|---|---|
| raw/PhiUSIIL_Phishing_URL_Dataset.csv | Nguồn UCI cho clean_urls.csv và các tệp *_features.csv |
| raw/balanced_urls.csv | EdgePhish-5G, đối chiếu với processed/edgephish-v1.csv |
| reference-v1.csv | 245 URL huấn luyện và 200 URL kiểm tra riêng |
| processed/extended.csv | Hai nguồn đầu với 35 đặc trưng và cách chia đã cố định |
| raw/phresh-train.csv, raw/phresh-test.csv | Hai phần PhreshPhish, chỉ URL và nhãn |
| processed/phresh-extra.csv | 165.540 dòng để tách train, calibration và validation |
| raw/Phishing URLs Fix.csv | Đánh giá bổ sung trước đây, không dùng học RC11 |
| prospective-2026-12.csv, prospective-2026-12.json | Tập kiểm định mù theo thời gian sau khi chốt RC11 (800 URL / 800 miền mới, `0` trùng với 494.324 miền cũ) |

Kiểm tra [danh sách inputs và SHA-256](../experiments/1.1.0-rc5/metrics.json) trước khi [tái lập RC10](../docs/EXPERIMENT_RC10.md#tái-lập). [Huấn luyện RC11](../docs/EXPERIMENT_RC11.md#tái-lập-và-sử-dụng) kiểm tra dữ liệu theo báo cáo RC10. Lệnh tải UCI bên dưới chỉ chuẩn bị nguồn đầu tiên.

## Phụ lục PhiUSIIL 1.0.0

## Cấu trúc thư mục

- `data/raw/`: Chứa dữ liệu gốc nguyên bản tải trực tiếp từ nguồn chính thức. **Tuyệt đối không chỉnh sửa trực tiếp các file trong thư mục này.**
  - `PhiUSIIL_Phishing_URL_Dataset.csv`: File CSV gốc tải từ UCI Machine Learning Repository (ID 967).
  - `uci_metadata.json`: Bản sao metadata chính thức từ UCI API (`https://archive.ics.uci.edu/api/dataset?id=967`).
- `data/processed/`: Chứa dữ liệu đã làm sạch, danh sách các tập Train / Validation / Test chia theo nhóm `registered_domain`, và ma trận 27 đặc trưng URL-only được sinh bởi `src/data/preprocess.py` và `src/features/url_extractor.py`.

## Nguồn dữ liệu chính thức

- **Tên dataset**: PhiUSIIL Phishing URL (Website) Dataset
- **Nguồn**: UCI Machine Learning Repository — https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
- **URL tải trực tiếp**: https://archive.ics.uci.edu/static/public/967/data.csv
- **Tác giả**: Arvind Prasad, Shalini Chandra
- **Bài báo gốc**: Prasad, A., & Chandra, S. (2024). *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning*. Computers & Security, 103545. DOI: `https://doi.org/10.1016/j.cose.2023.103545`
- **Giấy phép (License)**: Creative Commons Attribution 4.0 International (**CC BY 4.0**) — https://creativecommons.org/licenses/by/4.0/legalcode

## Tái tải dữ liệu

Nếu file CSV gốc chưa tồn tại cục bộ (do không commit file CSV dung lượng lớn vào Git), chạy:

```bash
python -m src.data.download_dataset
```

Thông tin kiểm chứng chi tiết về SHA-256, schema, phân bố nhãn và kiểm soát data leakage được lưu trong [docs/DATASET.md](../docs/DATASET.md).
