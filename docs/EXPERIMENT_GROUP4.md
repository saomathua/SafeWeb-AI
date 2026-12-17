# Kiểm định mở rộng sau RC11 · Đối chiếu trọng số & Đánh giá mù 12/2026

Thực nghiệm ngày **17/12/2026** bổ sung hai kiểm chứng còn bỏ ngỏ sau khi chốt `1.1.0-rc11` (13/12/2026):

1. **Đối chiếu có kiểm soát 3 phương án đặt trọng số** trên cùng dữ liệu, cùng tập chia miền, `seed=42`, cấu hình `RandomForestClassifier` (`n_estimators=105, max_depth=24, min_samples_leaf=3`), hiệu chỉnh isotonic trên tập hiệu chỉnh riêng (`60.289` mẫu) và quy tắc tìm ngưỡng validation RC10 (`103.942` mẫu).
2. **Đánh giá mù theo thời gian (prospective blind test)** trên **800 URL thuộc 800 tên miền mới hoàn toàn**, thu thập sau thời điểm đóng băng RC11 và đối chiếu loại trừ toàn bộ **494.324 tên miền** từng xuất hiện trong PhiUSIIL, EdgePhish, PhreshPhish (train + test) và `reference-v1.csv` (`0` miền trùng).

---

## 1. Tập kiểm định mù theo thời gian (`data/prospective-2026-12.csv`)

- **Thời điểm đóng băng**: `2026-12-17T03:05:24Z` · **SHA-256**: `7685071a059e4e76a6f81fe553e00266f86d882677dcba4a2c24762a1090aaa4`
- **Quy tắc chống rò rỉ**: Không truy cập bất kỳ URL mục tiêu nào; mỗi `registered_domain` xuất hiện tối đa 1 lần; loại trừ `316.378` URL phishing trùng miền đã biết trước khi lấy mẫu ngẫu nhiên có kiểm soát (`seed=42`). Không xem điểm mô hình khi lọc mẫu.

| Phân nhóm (Slice) | Nhãn | Nguồn công khai | Số URL / Miền | Ghi chú chất lượng nhãn |
| :--- | :---: | :--- | :---: | :--- |
| `benign_root_https` | Benign (`0`) | Tranco Top 100k (lọc miền mới) | 200 / 200 | Proxy-benign (tên miền phổ biến) |
| `benign_deep_https` | Benign (`0`) | Trích dẫn ngoài Wikipedia (API ngẫu nhiên, `path > 1`) | 200 / 200 | Proxy-benign (URL hợp lệ đường dẫn sâu) |
| `phishing_https` | Phishing (`1`) | OpenPhish community feed + Phishing.Database active | 304 / 304 | Phishing HTTPS hoạt động (`76,0%` lớp phishing) |
| `phishing_http` | Phishing (`1`) | OpenPhish community feed + Phishing.Database active | 96 / 96 | Phishing HTTP hoạt động (`24,0%` lớp phishing) |
| **Tổng cộng** | **50% / 50%** | **4 nguồn độc lập** | **800 / 800** | **`0` tên miền trùng với dữ liệu cũ** |

---

## 2. Kết quả đối chiếu 3 phương án đặt trọng số (Random Forest RC11)

Nhánh `rc11_https_2p5` tái lập chính xác tuyệt đối `experiments/1.1.0-rc11/forest_rc11/tuned.json` (`threshold = 0,51`, `deep_threshold = 0,34`, `pooled MCC = 0,7787`).

![So sánh 3 phương án đặt trọng số trên cùng dữ liệu & cấu hình Random Forest RC11](../reports/figures/eval_rc11_weighting_ablation.png)

### 2.1. Tổng hợp trên Test gộp (165.016 URL) và Tập mù 12/2026 (800 URL)

| Phương án trọng số | Tỷ lệ trọng số Phishing | Ngưỡng (HTTPS sâu / Khác) | Pooled MCC | Pooled Bal. Acc. | Pooled PR-AUC | Pooled FP / FN | Blind MCC | Blind Bal. Acc. | Blind PR-AUC | Blind FP / FN | Blind HTTPS Phish Recall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Trọng số đều (`1.0`)** | 46,31% | `0,30 / 0,52` | 0,7747 | 88,73% | 0,9553 | 10.898 / 7.743 | 0,6516 | 82,38% | 0,8867 | 48 / 93 | 69,74% (212/304) |
| **`class_weight="balanced"`** | 50,00% | `0,30 / 0,42` | 0,7773 | 88,87% | **0,9557** | 10.518 / 7.894 | 0,6409 | 81,75% | 0,8882 | 46 / 100 | 67,11% (204/304) |
| **RC11 (`2,5×` HTTPS nguồn cũ)** | 50,06% | `0,34 / 0,51` | **0,7787** | **88,94%** | 0,9542 | **10.067** / 8.207 | **0,6575** | **82,62%** | **0,8913** | **45** / 94 | **70,07%** (213/304) |

### 2.2. Chi tiết theo từng nguồn test RC11

| Nguồn | Phương án | MCC | Balanced Acc. | PR-AUC | FP | FN | HTTPS Phish Recall |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **PhiUSIIL** (`35.165`) | Trọng số đều (`1.0`) | **0,9371** | **97,09%** | **0,9919** | **870** | **228** | **98,23%** |
| | `class_weight="balanced"` | 0,9242 | 96,49% | 0,9917 | 1.075 | 255 | 97,99% |
| | RC11 (`2,5×` HTTPS cũ) | 0,9340 | 96,94% | 0,9919 | 911 | 242 | 98,15% |
| **EdgePhish** (`43.617`) | Trọng số đều (`1.0`) | 0,8601 | 92,36% | 0,9916 | 2.736 | 379 | 87,25% (260/298) |
| | `class_weight="balanced"` | 0,8568 | 92,05% | **0,9917** | 2.972 | **246** | 86,58% (258/298) |
| | RC11 (`2,5×` HTTPS cũ) | **0,8667** | **92,87%** | 0,9913 | **2.391** | 545 | **88,93%** (265/298) |
| **PhreshPhish** (`86.234`) | Trọng số đều (`1.0`) | 0,6653 | 83,27% | 0,9174 | 7.292 | **7.136** | **78,41%** |
| | `class_weight="balanced"` | **0,6785** | **83,91%** | **0,9176** | **6.471** | 7.393 | 77,53% |
| | RC11 (`2,5×` HTTPS cũ) | 0,6710 | 83,54% | 0,9131 | 6.765 | 7.420 | 77,64% |

**Nhận xét khoa học trung thực**:
- Cả ba phương án trọng số đều nằm trong khoảng chênh lệch hẹp (`0,004` MCC trên test gộp và `0,017` MCC trên tập mù). Điều này chứng minh **phần lớn mức cải thiện của RC11 đến từ dữ liệu đa nguồn, 35 đặc trưng và hiệu chỉnh hai ngưỡng**, không phải riêng trọng số.
- Trọng số RC11 (`2,5×` trên phishing HTTPS nguồn cũ) tạo ra đánh đổi rõ ràng: dẫn đầu về **Pooled MCC, EdgePhish MCC/HTTPS Recall và toàn bộ chỉ số chính trên tập mù 12/2026** (MCC `0,6575`, PR-AUC `0,8913`, Brier `0,1428`, ECE `0,1055`), trong khi `uniform` nhỉnh nhẹ trên PhiUSIIL (`+0,0031` MCC) và `class_weight="balanced"` nhỉnh nhẹ trên PhreshPhish (`+0,0075` MCC).

---

## 3. Đánh giá mù 6 mô hình đã đóng băng trên tập 12/2026 (800 URL miền mới)

![Đánh giá mù theo thời gian trên 800 URL miền mới hoàn toàn (12/2026)](../reports/figures/eval_prospective_blind.png)

| Mô hình (đã đóng băng) | F1 | Balanced Acc. | MCC | PR-AUC | Brier | ECE | FP / FN | FPR Benign Root HTTPS | FPR Benign Sâu HTTPS | Recall Phishing HTTPS | Recall Phishing HTTP |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest RC11** | **81,49%** | **82,62%** | **0,6575** | 0,8913 | **0,1428** | **0,1055** | 45 / 94 | 9,00% (18/200) | 13,50% (27/200) | **70,07%** (213/304) | 96,88% (93/96) |
| **LinearSVC RC11** | 78,18% | 80,25% | 0,6162 | 0,8847 | 0,1642 | 0,1161 | 41 / 117 | 8,00% (16/200) | 12,50% (25/200) | 61,51% (187/304) | **100,00%** (96/96) |
| **Logistic Regression RC11** | 77,55% | 79,88% | 0,6108 | 0,8821 | 0,1594 | 0,1067 | 39 / 122 | 8,00% (16/200) | 11,50% (23/200) | 60,20% (183/304) | 98,96% (95/96) |
| **Random Forest RC5** (`27` đt) | 77,36% | 79,88% | 0,6129 | **0,8980** | 0,1539 | 0,1204 | **36** / 125 | 6,50% (13/200) | 11,50% (23/200) | 59,87% (182/304) | 96,88% (93/96) |
| **Decision Tree RC11** | 76,06% | 78,12% | 0,5711 | 0,7910 | 0,1800 | 0,1251 | 53 / 122 | 13,00% (26/200) | 13,50% (27/200) | 61,51% (187/304) | 94,79% (91/96) |
| **Decision Tree 1.0.0** (`27` đt) | 71,25% | 66,00% | 0,3437 | 0,5696 | 0,3263 | 0,3174 | 209 / **63** | **4,50%** (9/200) | **100,00%** (200/200) | 79,28% (241/304) | **100,00%** (96/96) |

### Diễn giải & Hạn chế thực tế

1. **Bằng chứng định lượng về lý do thay thế bản 1.0.0**: Trên tập mù 12/2026, `Decision Tree 1.0.0` báo nhầm **100,00% (`200/200`)** URL hợp lệ có đường dẫn sâu do thiên lệch thu thập chỉ gồm trang chủ của PhiUSIIL (`MCC = 0,3437`). `Random Forest RC11` giảm tỷ lệ báo nhầm nhóm này xuống **13,50% (`27/200`)** và nâng MCC lên **0,6575** (+0,3138).
2. **So sánh với RC5 và ba thuật toán RC11 còn lại**: `Random Forest RC11` dẫn đầu toàn bộ 6 mô hình về **F1 (`81,49%`), Balanced Accuracy (`82,62%`), MCC (`0,6575`), Brier (`0,1428`) và ECE (`0,1055`)**, đồng thời tăng phát hiện phishing HTTPS thêm **+10,20 điểm phần trăm** so với RC5 (`70,07%` vs `59,87%`). Đổi lại, RC5 có FPR thấp hơn nhẹ (`9,00%` vs `11,25%`) và PR-AUC nhỉnh nhẹ (`0,8980` vs `0,8913`) do thiên về thận trọng khi cảnh báo.
3. **Giới hạn bản chất của mô hình URL-only**: Trên luồng phishing mới cuối năm 2026 (nơi `76%` dùng HTTPS), `Random Forest RC11` vẫn bỏ sót **29,93% (`91/304`)** mẫu phishing HTTPS và có sai số hiệu chỉnh tăng lên `ECE = 0,1055` do dịch chuyển phân bố (*distribution shift*). Nhãn benign từ Tranco và trích dẫn Wikipedia là nhãn ước lượng (*proxy-benign*), chưa kiểm duyệt thủ công từng trang. Vì vậy hệ thống chỉ đóng vai trò công cụ cảnh báo sớm, **không bao giờ thay thế kiểm tra nội dung, tuổi tên miền WHOIS, chứng chỉ TLS hay threat intelligence trực tuyến**.

---

## 4. Tái lập

- Dữ liệu mù đã đóng băng: [data/prospective-2026-12.csv](../data/prospective-2026-12.csv) & [data/prospective-2026-12.json](../data/prospective-2026-12.json) (sinh bởi [src/data/prospective.py](../src/data/prospective.py)).
- Chạy lại toàn bộ đối chiếu trọng số, đánh giá mù và vẽ biểu đồ (100% offline sau khi có CSV):
  ```powershell
  .\.venv\Scripts\python.exe -m src.models.rc11_ablation
  ```
- Tệp chỉ số chi tiết: [rc11_weighting_ablation.json](../reports/metrics/rc11_weighting_ablation.json) · [prospective_blind_2026_12.json](../reports/metrics/prospective_blind_2026_12.json).
