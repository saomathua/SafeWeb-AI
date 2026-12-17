# Dữ liệu SafeWeb AI 1.1.0-rc11

[Bốn mô hình RC11](EXPERIMENT_RC11.md) dùng lại cách chia RC10. Biểu đồ và bảng dưới đây áp dụng cho cả hai phiên bản.

Ba nguồn cung cấp 1.242.110 dòng ban đầu. Nhãn nội bộ 1 là phishing, 0 là hợp lệ theo nguồn. PhreshPhish phát hành hai phần riêng. Giữ phần test riêng suốt quá trình xử lý.

- [PhiUSIIL, UCI 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) dùng URL và nhãn đảo chiều. Chi tiết kiểm toán ở phụ lục.
- [EdgePhish-5G](https://zenodo.org/records/19371661) dùng legitimate và phishing. Loại miền tham chiếu và miền đã có trong PhiUSIIL.
- [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish/tree/eca603e0ecd4f698f8d4d226c088659e72681239/data) dùng benign và phish. Chỉ đọc URL và nhãn. Xem [quy tắc loại trùng, miền giao nhau và nhãn mâu thuẫn](EXPERIMENT_RC10.md).

![Phân bố hai nhãn trước và sau lọc, theo từng tập RC10 và RC11](rc10-labels.png)

## Dữ liệu gốc

| Nhóm | Hợp lệ | Phishing | Tổng | % phishing |
|---|---:|---:|---:|---:|
| PhiUSIIL | 134.850 | 100.945 | 235.795 | 42,81% |
| EdgePhish | 170.000 | 170.000 | 340.000 | 50,00% |
| PhreshPhish train | 276.729 | 221.526 | 498.255 | 44,46% |
| PhreshPhish test | 91.260 | 76.800 | 168.060 | 45,70% |

## Sau lọc

| Nhóm | Hợp lệ | Phishing | Tổng | % phishing |
|---|---:|---:|---:|---:|
| PhiUSIIL | 134.849 | 99.585 | 234.434 | 42,48% |
| EdgePhish | 133.296 | 157.487 | 290.783 | 54,16% |
| PhreshPhish train | 83.133 | 82.407 | 165.540 | 49,78% |
| PhreshPhish test | 43.687 | 42.547 | 86.234 | 49,34% |

Hai hàng đầu gồm cả validation và test. Vì vậy không cộng ba hàng đầu để tính số mẫu huấn luyện.

## Mẫu thực sự dùng để huấn luyện

| Nhóm | Hợp lệ | Phishing | Tổng | % phishing |
|---|---:|---:|---:|---:|
| PhiUSIIL | 83.019 | 62.585 | 145.604 | 42,98% |
| EdgePhish | 82.163 | 97.024 | 179.187 | 54,15% |
| PhreshPhish train | 62.131 | 60.822 | 122.953 | 49,47% |
| Mô phỏng | 28.000 | 0 | 28.000 | 0,00% |
| Tham chiếu | 245 | 0 | 245 | 0,00% |
| Tổng | 255.558 | 220.431 | 475.989 | 46,31% |

28.000 URL mô phỏng gồm 24.000 biến thể và 4.000 URL dạng tài liệu. Các mẫu này và 245 URL tham chiếu được gán nhãn hợp lệ theo giả định. 200 URL tham chiếu còn lại dùng để kiểm tra riêng.

## Phân bố theo mục đích

| Nhóm | Hợp lệ | Phishing | Tổng | % phishing |
|---|---:|---:|---:|---:|
| Train | 255.558 | 220.431 | 475.989 | 46,31% |
| Calibration | 31.090 | 29.199 | 60.289 | 48,43% |
| Validation | 52.654 | 51.288 | 103.942 | 49,34% |
| Test | 83.908 | 81.108 | 165.016 | 49,15% |

Train học cây, calibration hiệu chỉnh điểm, validation chọn ngưỡng và test đo kết quả. Tách theo miền đăng ký. Tập test giữ tỷ lệ sau lọc. Các bảng đếm dòng trước khi áp dụng trọng số.

Trong train, 23.821 mẫu phishing HTTPS từ PhiUSIIL và EdgePhish có trọng số 2,5. Các dòng khác có trọng số 1. Tổng trọng số phishing bằng 220.431 + 1,5 × 23.821, chiếm **50,06%**. Xem [phương pháp](METHODOLOGY.md) và [tệp đầu vào](../data/README.md).

## Phụ lục kiểm toán PhiUSIIL bản 1.0.0


## 1. Thông tin định danh & Xác minh nguồn gốc

| Thuộc tính | Giá trị đã xác minh từ nguồn chính thức |
| :--- | :--- |
| **Tên dataset** | PhiUSIIL Phishing URL (Website) Dataset |
| **Kho lưu trữ chính thức** | UCI Machine Learning Repository (ID: `967`) |
| **Trang thông tin** | https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset |
| **Liên kết CSV trực tiếp** | https://archive.ics.uci.edu/static/public/967/data.csv |
| **Tác giả** | Arvind Prasad, Shalini Chandra |
| **Bài báo khoa học** | Prasad, A., & Chandra, S. (2024). *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning*. Computers & Security, 103545. DOI: https://doi.org/10.1016/j.cose.2023.103545 |
| **Giấy phép (License)** | Creative Commons Attribution 4.0 International (**CC BY 4.0**) — xác minh trực tiếp từ trang UCI chính thức |
| **File lưu cục bộ (chỉ đọc)** | `data/raw/PhiUSIIL_Phishing_URL_Dataset.csv` |
| **Kích thước file** | `56,854,345` bytes (~54.22 MB) |
| **SHA-256 Checksum** | `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6` |
| **Metadata chính thức** | `data/raw/uci_metadata.json` (`9,475` bytes) |

---

## 2. Xác minh Schema, Chất lượng dữ liệu & Mã hóa nhãn (Label Mapping)

Kiểm tra trực tiếp trên file CSV gốc (`encoding="utf-8-sig"` do cột đầu tiên chứa UTF-8 BOM `\ufeffFILENAME`):

- **Tổng số dòng (instances)**: `235,795` (khớp 100% metadata UCI).
- **Tổng số cột**: `56` (1 cột metadata `FILENAME`, 54 cột feature trong schema UCI, 1 cột mục tiêu `label`).
- **Giá trị URL null / rỗng**: `0`.
- **Số URL gốc duy nhất (exact raw string)**: `235,370`.
- **Số dòng URL trùng lặp chính xác**: `425` (0.18%).
- **Số URL xung đột nhãn (cùng URL nhưng vừa 0 vừa 1)**: `0`.

### Xác minh ánh xạ nhãn (Primary-Source Verification)

Theo abstract chính thức trên UCI (`134,850 legitimate and 100,945 phishing URLs`) và kiểm tra trực tiếp các mẫu URL thật trong file CSV:

| Giá trị `label` gốc | Số mẫu gốc | Tỷ lệ | Bản chất thực tế (đã xác minh từ URL thật) | Nhãn chuẩn hóa SafeWeb AI (`is_phishing`) |
| :---: | :---: | :---: | :--- | :---: |
| `1` | `134,850` | `57.19%` | **Benign / Legitimate** (VD: `https://www.uni-mainz.de`, `https://www.globalreporting.org`, `https://www.aap.org`, `https://www.saffronart.com`) | `0` (**Benign** — Negative class) |
| `0` | `100,945` | `42.81%` | **Phishing** (VD: `https://fb-restriction-case-97be5.web.app/`, `http://att-103731-107123.weeblysite.com/`, `http://www.shprakserf.gq`) | `1` (**Phishing** — Positive class) |

> [!IMPORTANT]
> **Lý do chuẩn hóa nhãn (`is_phishing = 1 - raw_label`)**: Trong bài toán an toàn thông tin (phát hiện tấn công phishing), lớp mục tiêu cần phát hiện (**Positive Class**) là **Phishing**. Khi đặt `is_phishing = 1` cho Phishing và `0` cho Benign:
> - **True Positive (TP)**: URL Phishing được phát hiện đúng.
> - **False Negative (FN)**: URL Phishing bị bỏ sót (rủi ro bảo mật nghiêm trọng nhất).
> - **False Positive (FP)**: URL Benign bị cảnh báo nhầm (ảnh hưởng trải nghiệm người dùng).
> - **Recall** đo trực tiếp tỷ lệ phishing thực sự bị phát hiện; **Precision** đo độ tin cậy của cảnh báo phishing.

---

## 3. Phân tích Rủi ro Data Leakage & Loại bỏ cột không hợp lệ

Kiểm tra toàn bộ 56 cột gốc của PhiUSIIL phát hiện **4 nhóm rủi ro rò rỉ dữ liệu nghiêm trọng** nếu sử dụng trực tiếp:

### Nhóm A — Cột định danh / Metadata (1 cột)
- `FILENAME`: Tên file lưu trữ nội bộ khi thu thập dữ liệu (UCI cũng khuyến cáo bỏ qua). **Loại bỏ bắt buộc.**

### Nhóm B — Đặc trưng phụ thuộc nội dung Webpage / HTML / DOM (~30 cột)
Bao gồm: `LineOfCode`, `LargestLineLength`, `HasTitle`, `Title`, `DomainTitleMatchScore`, `URLTitleMatchScore`, `HasFavicon`, `Robots`, `IsResponsive`, `NoOfURLRedirect`, `NoOfSelfRedirect`, `HasDescription`, `NoOfPopup`, `NoOfiFrame`, `HasExternalFormSubmit`, `HasSocialNet`, `HasSubmitButton`, `HasHiddenFields`, `HasPasswordField`, `Bank`, `Pay`, `Crypto`, `HasCopyrightInfo`, `NoOfImage`, `NoOfCSS`, `NoOfJS`, `NoOfSelfRef`, `NoOfEmptyRef`, `NoOfExternalRef`.
- **Rủi ro**: Không thể trích xuất khi ứng dụng chỉ nhận chuỗi URL đầu vào (không crawl/fetch webpage). **Loại bỏ 100%.**

### Nhóm C — Đặc trưng suy dẫn từ toàn bộ tập dữ liệu / Rò rỉ nhãn mục tiêu (3 cột)
- `URLSimilarityIndex`: Kiểm chứng trực tiếp cho thấy **134,850 / 134,850 (100.00%)** mẫu Benign gốc có `URLSimilarityIndex == 100`, trong khi **100,159 / 100,945 (99.22%)** mẫu Phishing có `URLSimilarityIndex < 100`! Đây là đặc trưng gây **target leakage nặng** nếu đưa vào mô hình.
- `TLDLegitimateProb`, `URLCharProb`: Xác suất ước lượng từ phân bố nhãn toàn tập dữ liệu gốc (target leakage) và không có sẵn công thức độc lập cho suy luận URL mới.
- **Quyết định**: **Loại bỏ 100%** mọi cột đặc trưng sẵn có của PhiUSIIL; chỉ giữ cặp `(URL, label)` và tự trích xuất 27 đặc trưng URL-only thông qua `src/features/url_extractor.py`.

### Nhóm D — Phát hiện thiên lệch thu thập dữ liệu (Dataset Collection Artifacts)
Kiểm tra trực tiếp chuỗi `URL` gốc trong PhiUSIIL phát hiện **đặc điểm cấu trúc thu thập quan trọng** của dataset gốc:

| Thuộc tính URL gốc | Benign (`raw label=1`, $n=134{,}850$) | Phishing (`raw label=0`, $n=100{,}945$) | Nhận xét khoa học |
| :--- | :---: | :---: | :--- |
| Bắt đầu bằng `https://` | **134,850 (100.00%)** | 49,196 (48.74%) | Tập Benign của PhiUSIIL không chứa bất kỳ URL `http://` nào |
| Có tiền tố `://www.` | **134,850 (100.00%)** | 41,761 (41.37%) | Tác giả PhiUSIIL chuẩn hóa toàn bộ tên miền hợp lệ sang dạng `https://www.<domain>` |
| Đường dẫn rỗng (`path == ""`) | **134,850 (100.00%)** | 40,517 (40.14%) | Tập Benign không chứa dấu `/` cuối hay bất kỳ sub-path nào |
| Chỉ có dấu `/` cuối (`path == "/"`) | **0 (0.00%)** | 32,776 (32.47%) | Chênh lệch hoàn toàn do cách định dạng chuỗi (tương đương về mặt RFC 3986) |
| Có đường dẫn sâu (`path` khác rỗng & `/`) | **0 (0.00%)** | 27,652 (27.39%) | Tập Benign hoàn toàn là trang chủ (homepage-only) |
| Có query string (`query != ""`) | **0 (0.00%)** | 6,099 (6.04%) | Không có mẫu Benign nào mang tham số truy vấn |
| Độ dài URL (min / median / p90 / max) | 16 / 27 / 34 / **58** | 14 / 34 / 80 / **6,097** | Mọi mẫu Benign đều $\le 58$ ký tự |

> [!WARNING]
> **Ý nghĩa nghiên cứu quan trọng**: Nếu huấn luyện máy học một cách mù quáng mà không xử lý/phân tích các thiên lệch định dạng này:
> 1. Mô hình có thể "học vẹt" quy tắc giả (*shortcut learning*): chỉ cần thấy thiếu `www.`, có dấu `/` cuối (`https://www.google.com/`), hoặc có đường dẫn (`/wiki/Phishing`) là gán nhãn Phishing dù tên miền hoàn toàn hợp lệ.
> 2. Để đảm bảo tính khoa học trung thực, SafeWeb AI áp dụng:
>    - **Chuẩn hóa URL hợp chuẩn (RFC 3986 & canonical host)** nhất quán giữa training và inference (chi tiết tại `DECISIONS.md` và M2/M3).
>    - **Chia tập dữ liệu theo nhóm `registered_domain`** (Group-based split) để chống rò rỉ tên miền.
>    - **Thí nghiệm phân rã thiên lệch (Artifact Ablation Study)** ở M5 nhằm đo tách biệt hiệu năng thực sự của tín hiệu lexical/domain với tín hiệu bị ảnh hưởng bởi cách thu thập của PhiUSIIL, đồng thời công bố thẳng thắn giới hạn này trong báo cáo nghiên cứu.

---

## 4. Kết quả tiền xử lý & Phân chia tập dữ liệu (M2)

Thực thi `python -m src.data.preprocess` và `python -m src.data.eda` cho kết quả đã kiểm chứng:

### 4.1. Thống kê làm sạch dữ liệu

| Bước xử lý | Số dòng | Ghi chú |
| :--- | :---: | :--- |
| Dữ liệu gốc (`data/raw/PhiUSIIL_Phishing_URL_Dataset.csv`) | `235,795` | 134,850 Benign (`raw=1`), 100,945 Phishing (`raw=0`) |
| Loại URL null / rỗng | `-0` | Không có giá trị null |
| Loại xung đột nhãn URL gốc chính xác | `-0` | Không có xung đột nguyên bản |
| Loại URL trùng lặp chính xác (exact duplicates) | `-425` | Giữ lại bản xuất hiện đầu tiên |
| Loại URL lỗi không trích xuất được host | `-0` | Toàn bộ URL phân tích hợp lệ |
| Loại xung đột nhãn sau chuẩn hóa (canonical conflicts) | `-2` | 1 URL xuất hiện ở cả 2 lớp sau khi chuẩn hóa `www.` và `/` |
| Loại URL trùng sau chuẩn hóa (canonical duplicates) | `-934` | Khử trùng các URL chỉ khác nhau ở `www.` hoặc `/` cuối |
| **Tổng mẫu sạch (`data/processed/clean_urls.csv`)** | **`234,434`** | **134,849 Benign (57.52%), 99,585 Phishing (42.48%)** |

Ghi nhận bổ sung:
- **Tổng số `registered_domain` duy nhất**: `175,508`.
- **Số `registered_domain` chứa cả hai nhãn (mixed-label domains)**: `119` (VD: `adobe.com`, `acm.org`, `duckdns.org`, `google.com`).
- **Số URL vượt quá ngưỡng API 2048 ký tự**: `8` (toàn bộ thuộc lớp Phishing, giữ trong tập huấn luyện nhưng kiểm soát chặt tại đầu vào API).
- **Top các tên miền chứa nhiều URL Phishing nhất**: `web.app` (5,679), `firebaseapp.com` (5,531), `repl.co` (3,633), `weeblysite.com` (3,076), `ipfs.io` (1,550), `workers.dev` (1,397), `square.site` (1,174) — chứng minh tính bắt buộc của **Group-Based Splitting theo `registered_domain`** để tránh rò rỉ nền tảng lưu trữ giữa Train và Test.

### 4.2. Phân chia tập dữ liệu theo nhóm Registered Domain (Zero Overlap)

Phương pháp: **Deterministic LPT Stratified Group Split** (tỷ lệ mục tiêu `70% / 15% / 15%`, `random_seed = 42`, đơn vị nhóm = `registered_domain`).

| Tập dữ liệu | Số mẫu | Tỷ lệ | Benign (`0`) | Phishing (`1`) | Tỷ lệ Phishing | Số `registered_domain` duy nhất |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Train** | `164,104` | `70.00%` | `94,395` | `69,709` | `42.48%` | `134,189` |
| **Validation** | `35,165` | `15.00%` | `20,227` | `14,938` | `42.48%` | `20,659` |
| **Test** | `35,165` | `15.00%` | `20,227` | `14,938` | `42.48%` | `20,660` |
| **Tổng** | **`234,434`** | **`100.00%`** | **`134,849`** | **`99,585`** | **`42.48%`** | **`175,508`** |

**Xác minh chống Data Leakage (Programmatic Assertions)**:
- Trùng URL (`canonical_url`) giữa Train–Val / Train–Test / Val–Test: **`0 / 0 / 0`**.
- Trùng `registered_domain` giữa Train–Val / Train–Test / Val–Test: **`0 / 0 / 0`**.

### 4.3. Sản phẩm EDA đã tạo
- Notebook thực thi thật: `notebooks/01_data_exploration.ipynb`.
- Biểu đồ EDA:
  - `reports/figures/eda_class_and_split_distribution.png`
  - `reports/figures/eda_leakage_and_artifacts.png`
  - `reports/figures/eda_url_length_distribution.png`
- Chỉ số kiểm chứng: `data/processed/split_summary.json`, `reports/metrics/eda_summary.json`.
