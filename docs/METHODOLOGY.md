# RESEARCH & ENGINEERING METHODOLOGY — SafeWeb AI

[Thực nghiệm RC11 · 13/12/2026](EXPERIMENT_RC11.md) bổ sung bốn mô hình cùng 35 đặc trưng. Tab Quét URL có bốn mô hình RC11. Sáu mô hình cũ nằm trong Hiệu năng → Chế độ nghiên cứu nâng cao. Random Forest RC11 là mặc định cho quét đơn và quét CSV.

RC11 dùng 35 đặc trưng. [Bảng dữ liệu](DATASET.md) mô tả các tập, [báo cáo](../reports/experiment_report.md) giải thích kết quả và giới hạn.

## 1. Đặt vấn đề & Nguyên tắc khoa học

Bài toán được mô hình hóa dưới dạng **phân loại nhị phân (Binary Classification)** dựa trên đặc trưng tĩnh trích xuất hoàn toàn từ chuỗi URL:

$$f: \mathcal{U} \xrightarrow{\phi} \mathbb{R}^{35} \xrightarrow{h_\theta} [0, 1]$$

trong đó:
- $\mathcal{U}$ là không gian các chuỗi URL hợp lệ (độ dài $4 \le |\text{url}| \le 2048$, scheme `http`/`https` hoặc không có scheme).
- $\phi(\cdot)$ là bộ trích xuất đặc trưng thống nhất (`src/features/url_extractor.py` và `src/features/extended.py`) hoạt động 100% offline.
- $h_\theta(x) = \hat{P}(Y = 1 \mid X = x)$ là xác suất ước lượng (sau khi kiểm định calibration) để URL thuộc lớp **Phishing** ($Y=1$). Lớp $Y=0$ đại diện cho **Benign**.

**Giới hạn khoa học bắt buộc**:
- Dự đoán $\hat{P}(Y=1 \mid x)$ phản ánh mức độ tương đồng về cấu trúc chuỗi URL với các mẫu phishing/benign trong tập huấn luyện, **không** là bằng chứng xác nhận nội dung website hay độ an toàn tuyệt đối.
- Không thuộc tính đơn lẻ nào (như độ dài URL, có HTTPS hay chứa từ khóa `login`) đủ để tự kết luận phishing.

---

## 2. Kiểm soát Data Leakage (Anti-Leakage Protocol)

Chỉ trích xuất từ chuỗi URL. Loại các cột phụ thuộc HTML, thống kê nhãn của toàn bộ nguồn và metadata. Chuẩn hóa trước khi đối chiếu URL và miền. Giữ cách chia PhiUSIIL và EdgePhish đã kiểm tra trong [extended.py](../src/data/extended.py). Lọc miền PhreshPhish theo [phresh_train.py](../src/data/phresh_train.py) và [independent.py](../src/models/independent.py).

Tách 15% nhóm miền PhreshPhish train cho validation (seed 91). Từ phần còn lại và tập train hai nguồn cũ, tách riêng 12% nhóm mỗi khối để hiệu chỉnh (seed 42). GroupShuffleSplit lấy tỷ lệ theo miền nên số dòng có thể khác tỷ lệ yêu cầu. Kiểm tra giao miền trước khi học. Chỉ bổ sung mẫu mô phỏng vào train. Các phiên bản đã xem kết quả test nhiều lần.

## 3. Nhóm cơ sở gồm 27 đặc trưng URL-Only (`src/features/url_extractor.py`)

Toàn bộ danh sách từ khóa nhạy cảm (`SUSPICIOUS_KEYWORDS`) và TLD rủi ro cao (`SUSPICIOUS_TLDS`) được quản lý tập trung trong `src/features/config.py`, không dựa vào nhãn mục tiêu. Các đặc trưng trùng chức năng trong đặc tả ban đầu (`has_ip_host` vs `has_ip_address`; `has_unusual_port` vs `has_custom_port`) đã được hợp nhất theo Phần 5.5 (ADR-004).

### 3.1. Nhóm URL Structure Features (11 đặc trưng)

| # | Tên đặc trưng | Kiểu | Công thức tính | Miền giá trị | Trường hợp đặc biệt |
| :-: | :--- | :---: | :--- | :---: | :--- |
| 1 | `url_length` | `int` | $\text{len}(\text{canonical\_url})$ | $[4, 2048]$ | Đã chuẩn hóa khoảng trắng, root `/`, và `www.` dư thừa |
| 2 | `hostname_length` | `int` | $\text{len}(\text{hostname})$ | $[0, 255+]$ | IPv6 bỏ cặp `[ ]`; IDN dùng độ dài Punycode ASCII |
| 3 | `domain_length` | `int` | $\text{len}(\text{registered\_domain})$ | $[0, 255]$ | Với host IP hoặc TLD không xác định, lấy bằng `len(hostname)` |
| 4 | `path_length` | `int` | $\text{len}(\text{path})$ | $[0, 2048]$ | `0` khi không có đường dẫn hoặc chỉ có `/` gốc |
| 5 | `query_length` | `int` | $\text{len}(\text{query})$ | $[0, 2048]$ | `0` khi không có query; không tính dấu `?` mở đầu |
| 6 | `num_dots` | `int` | Số lần xuất hiện `.` trong `canonical_url` | $[0, N]$ | Phản ánh nhiều tầng subdomain, địa chỉ IPv4 hoặc đường dẫn chứa `.` |
| 7 | `num_hyphens` | `int` | Số lần xuất hiện `-` trong `canonical_url` | $[0, N]$ | Thường tăng ở tên miền giả mạo thương hiệu (VD: `paypal-verify-login.com`) |
| 8 | `num_underscores` | `int` | Số lần xuất hiện `_` trong `canonical_url` | $[0, N]$ | Thường bằng `0` trong hostname hợp chuẩn RFC 1123 |
| 9 | `num_slashes` | `int` | Số lần xuất hiện `/` trong `canonical_url` | $[0, N]$ | Bao gồm `//` của scheme nếu URL có scheme tường minh |
| 10 | `num_digits` | `int` | Số ký tự chữ số ASCII `0`–`9` trong `canonical_url` | $[0, N]$ | Chỉ đếm ASCII digits, tránh nhập nhằng ký tự số Unicode |
| 11 | `num_special_characters` | `int` | Số ký tự không phải chữ-số và khác `{'.', '-', '_', '/'}` | $[0, N]$ | Đếm `?`, `=`, `&`, `%`, `@`, `:`, `#`, `;`, `~`, `+`... không đếm lặp các ký tự đã tách riêng |

### 3.2. Nhóm Domain Features (6 đặc trưng)

| # | Tên đặc trưng | Kiểu | Công thức tính | Miền giá trị | Trường hợp đặc biệt |
| :-: | :--- | :---: | :--- | :---: | :--- |
| 12 | `num_subdomains` | `int` | Số nhãn subdomain trước `registered_domain` (đã bỏ `www.` đơn lẻ) | $[0, N]$ | `0` với địa chỉ IP và tên miền gốc (`google.com`, `www.google.com`) |
| 13 | `has_ip_address` | `int` | `1` nếu host là IPv4, IPv6, decimal IP, hex IP hoặc octal IP; ngược lại `0` | $\{0, 1\}$ | Hợp nhất với `has_ip_host` (ADR-004) |
| 14 | `has_https` | `int` | `1` nếu URL đầu vào khai báo tường minh `https://`; ngược lại `0` | $\{0, 1\}$ | `0` nếu là `http://` hoặc thiếu scheme; HTTPS không đồng nghĩa an toàn |
| 15 | `has_custom_port` | `int` | `1` nếu có cổng tường minh khác cổng mặc định (`80` cho http, `443` cho https) hoặc cổng lỗi | $\{0, 1\}$ | Hợp nhất với `has_unusual_port` (ADR-004); `https://a.com:443` $\to 0$, `:8443` $\to 1$ |
| 16 | `domain_entropy` | `float` | $H(\text{hostname}) = -\sum_i p_i \log_2 p_i$ | $[0.0, \approx 6.0]$ | `0.0` khi hostname rỗng hoặc chỉ lặp 1 ký tự; cao với tên miền sinh ngẫu nhiên (DGA) |
| 17 | `suspicious_tld_indicator` | `int` | `1` nếu nhãn TLD cuối thuộc danh sách `SUSPICIOUS_TLDS` tĩnh | $\{0, 1\}$ | `0` với IP; danh sách tĩnh từ tài liệu an ninh mạng, không fit trên nhãn |

### 3.3. Nhóm Keyword Features (5 đặc trưng)

Danh sách tập trung 10 từ khóa có cơ sở nghiên cứu: `login`, `verify`, `secure`, `account`, `update`, `banking`, `password`, `confirm`, `wallet`, `authentication`. Kiểm tra không phân biệt hoa/thường trên phần thân URL (đã loại scheme) ở cả dạng gốc lẫn dạng giải mã percent-encoding (`urllib.parse.unquote`) nhằm chống kỹ thuật lẩn tránh mã hóa `%6c%6f%67%69%6e`.

| # | Tên đặc trưng | Kiểu | Công thức tính | Miền giá trị | Trường hợp đặc biệt |
| :-: | :--- | :---: | :--- | :---: | :--- |
| 18 | `has_login_keyword` | `int` | `1` nếu chứa từ khóa nhóm login (`login`) | $\{0, 1\}$ | Khớp cả dạng percent-encoded |
| 19 | `has_verify_keyword` | `int` | `1` nếu chứa từ khóa nhóm xác minh (`verify`, `confirm`) | $\{0, 1\}$ | Khớp cả dạng percent-encoded |
| 20 | `has_account_keyword` | `int` | `1` nếu chứa từ khóa nhóm tài khoản/tài chính (`account`, `banking`, `wallet`) | $\{0, 1\}$ | Khớp cả dạng percent-encoded |
| 21 | `has_security_keyword` | `int` | `1` nếu chứa từ khóa nhóm bảo mật (`secure`, `password`, `authentication`, `update`) | $\{0, 1\}$ | Khớp cả dạng percent-encoded |
| 22 | `suspicious_keyword_count` | `int` | Số lượng từ khóa phân biệt trong 10 từ khóa chuẩn xuất hiện trong URL | $[0, 10]$ | Đếm số loại từ khóa phân biệt, tránh thổi phồng do lặp 1 từ nhiều lần |

### 3.4. Nhóm Technical Features (5 đặc trưng)

| # | Tên đặc trưng | Kiểu | Công thức tính | Miền giá trị | Trường hợp đặc biệt |
| :-: | :--- | :---: | :--- | :---: | :--- |
| 23 | `has_at_symbol` | `int` | `1` nếu ký tự `@` xuất hiện trong URL | $\{0, 1\}$ | Phát hiện kỹ thuật giả mạo userinfo (`http://bank.com@evil.xyz`) |
| 24 | `has_encoded_characters` | `int` | `1` nếu khớp regex `%[0-9a-fA-F]{2}` | $\{0, 1\}$ | Bỏ qua ký tự `%` đứng lẻ không hợp lệ |
| 25 | `has_suspicious_redirect_pattern` | `int` | `1` nếu có `//` sau `scheme://`, nhúng `http(s)://` trong path/query, hoặc tham số redirect chứa URL | $\{0, 1\}$ | Kiểm tra cả dạng gốc và dạng đã giải mã percent-encoding |
| 26 | `url_entropy` | `float` | $H(\text{canonical\_url}) = -\sum_i p_i \log_2 p_i$ | $[0.0, \approx 6.6]$ | Phản ánh độ ngẫu nhiên/làm rối chuỗi URL |
| 27 | `has_punycode` | `int` | `1` nếu hostname có nhãn `xn--` hoặc ký tự non-ASCII (IDN) | $\{0, 1\}$ | Phát hiện nguy cơ tấn công giả mạo đồng hình IDN homograph |

---

### 3.5. Tám đặc trưng bổ sung của RC11

| Tên | Cách tính trong [extended.py](../src/features/extended.py) |
|---|---|
| doc_section | Có nhãn subdomain hoặc một trong hai đoạn đầu đường dẫn khớp từ khóa tài liệu như docs, api, guide |
| host_digits | Số chữ số trong hostname |
| host_hyphens | Số dấu gạch ngang trong hostname |
| longest_label | Độ dài nhãn dài nhất khi tách hostname theo dấu chấm |
| suffix_length | Độ dài hậu tố công cộng |
| path_digits | Số chữ số trong đường dẫn |
| file_page | Đường dẫn kết thúc bằng .htm, .html hoặc .pdf, bỏ qua hoa thường |
| longest_segment | Độ dài đoạn đường dẫn dài nhất khi tách theo dấu / |

## 4. Huấn luyện và cân bằng RC11

[rc11.py](../src/models/rc11.py) huấn luyện bốn thuật toán. Random Forest mặc định gồm 105 cây, max_depth=24, min_samples_leaf=3, random_state=42. [training_rows](../src/models/rc6.py) thêm 28.245 mẫu giả định hợp lệ để tăng độ đa dạng đường dẫn.

Mỗi mẫu phishing HTTPS từ hai nguồn cũ có trọng số 2,5 để ưu tiên nhóm dễ bỏ sót. PhreshPhish và các mẫu còn lại có trọng số 1. Không dùng SMOTE, lấy mẫu lại để ép tỷ lệ lớp hay class_weight. Tỷ lệ phishing theo trọng số 50,06% chưa chứng minh hệ số này tối ưu. Không áp dụng trọng số khi đánh giá.

Hiệu chỉnh isotonic trên tập riêng. Các ngưỡng sau áp dụng cho Random Forest RC11. Xem [bảng ngưỡng riêng](EXPERIMENT_RC11.md) cho ba thuật toán còn lại. Với HTTPS tường minh có đường dẫn sau chuẩn hóa, gán phishing khi điểm ≥ 0,34. Các URL khác dùng ≥ 0,51. Mức Low dưới 0,30, Medium từ 0,30 đến dưới 0,70 và High từ 0,70. Ví dụ điểm 0,40 luôn là Medium nhưng nhãn phụ thuộc nhóm URL. [Quy trình chọn ngưỡng](EXPERIMENT_RC10.md) dùng validation.

SHAP giải thích 8 đóng góp lớn nhất trên rừng trước hiệu chỉnh. Tổng đóng góp hiển thị có thể khác điểm cuối vì bị giới hạn số đặc trưng và có bước hiệu chỉnh phi tuyến.

## Phụ lục 1.0.0 · Bốn mô hình gốc

### 4.1. Thực nghiệm tối thiểu 4 thuật toán ML
1. **Logistic Regression**: `Pipeline([StandardScaler(), LogisticRegression(max_iter=1000, random_state=42)])` — tuyến tính, tốc độ suy luận cực nhanh, xác suất mượt và dễ giải thích.
2. **Decision Tree**: `DecisionTreeClassifier(random_state=42)` — phi tuyến, cấu trúc luật rõ ràng, kiểm soát overfitting qua `max_depth` và `min_samples_leaf`.
3. **Random Forest**: `RandomForestClassifier(random_state=42, n_jobs=-1)` — học tổ hợp bagging giảm phương sai, xử lý tốt tương tác đặc trưng phi tuyến.
4. **Support Vector Machine (SVM)**: Do tập huấn luyện có quy mô $\sim 165{,}000$ mẫu, kernel RBF SVM chuẩn có độ phức tạp $\mathcal{O}(n^2\text{--}n^3)$ không khả thi về thời gian huấn luyện. Sử dụng `Pipeline([StandardScaler(), LinearSVC(random_state=42, dual="auto")])` kết hợp `CalibratedClassifierCV` để đạt hội tụ ổn định, thời gian huấn luyện hợp lý và đầu ra xác suất được hiệu chỉnh. *(Cơ sở chọn biến thể SVM sẽ được ghi rõ tại ADR trong `DECISIONS.md`).*

### 4.2. Cross-Validation, Tuning & Calibration
- Thực hiện 5-fold `StratifiedGroupKFold` trên tập Train theo nhóm `registered_domain`, chọn cấu hình siêu tham số tối ưu theo **F1-score** và **PR-AUC** trên tập Validation.
- Đánh giá độ tin cậy xác suất trên Validation bằng **Brier Score** và **Expected Calibration Error (ECE, 10 bins)**; so sánh mô hình gốc với phiên bản hiệu chỉnh (`CalibratedClassifierCV`, phương pháp `sigmoid` / `isotonic` fit trên tập Validation độc lập với tập Test — prefit calibration hoặc CV calibration trên Train) và chỉ gọi xác suất là calibrated khi đã kiểm định thực tế.

### 4.3. Giải thích mô hình (Global & Local Explainability)
- **Global Feature Importance**: Permutation Importance (trên tập Validation/Test) + Gini/Coefficient importance nội tại của mô hình, giúp hiểu tổng thể mô hình dựa vào nhóm đặc trưng nào.
- **Local Feature Contribution**:
  - Đối với mô hình cây (Decision Tree / Random Forest): sử dụng `shap.TreeExplainer` (trên estimator cơ sở) tính giá trị SHAP $\phi_i(x)$ cho từng đặc trưng của đúng URL đang quét.
  - Đối với mô hình tuyến tính (Logistic Regression / LinearSVC): sử dụng đóng góp tuyến tính chuẩn hóa $w_i \cdot z_i$ (tương đương SHAP tuyến tính độc lập).
- **Nguyên tắc diễn giải**: Luôn phân biệt rõ "đặc trưng đóng góp làm tăng/giảm điểm dự đoán của mô hình" với "nguyên nhân thực tế của hành vi phishing".
