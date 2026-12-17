> Báo cáo lịch sử 1.0.0. Xem [bản RC11](experiment_report.md).

# BÁO CÁO NGHIÊN CỨU & THỰC NGHIỆM KHOA HỌC
# SAFEWEB AI: HỆ THỐNG PHÁT HIỆN URL PHISHING BẰNG HỌC MÁY BẢO VỆ NGƯỜI DÙNG WEB

**Môn học**: Học máy bảo mật — **Chủ đề 4**: Học máy trong bảo vệ website (*Protecting the Consumer Web*)  
**Phiên bản hệ thống**: `v1.0.0` | **Ngày hoàn thiện**: 2026-12-05

---

## 1. Giới thiệu bài toán

Tấn công giả mạo trực tuyến (*phishing*) là một trong những phương thức xâm nhập phổ biến và gây thiệt hại nặng nề nhất nhắm vào người dùng web phổ thông. Kẻ tấn công tạo ra các đường dẫn URL giả mạo giao diện ngân hàng, dịch vụ email, mạng xã hội hoặc cổng xác thực nhằm đánh cắp thông tin đăng nhập, dữ liệu tài chính và quyền truy cập tài khoản.

Các cơ chế phòng vệ truyền thống dựa trên danh sách đen (*blocklist / denylist*) gặp hai hạn chế căn bản: (i) độ trễ cập nhật trước các tên miền phishing mới phát sinh (*zero-hour phishing URLs*), và (ii) dễ bị né tránh thông qua thay đổi nhỏ trên cấu trúc đường dẫn hoặc sử dụng hạ tầng lưu trữ đám mây dùng chung (như `firebaseapp.com`, `web.app`, `workers.dev`).

**Bài toán đặt ra cho SafeWeb AI**: Xây dựng một hệ thống phân loại nhị phân dựa trên Học máy (*Machine Learning*), chỉ sử dụng thông tin tĩnh trích xuất trực tiếp từ chuỗi URL đầu vào (*URL-only, 100% offline*), nhằm:
1. Phân loại URL thành `Benign` hoặc `Phishing` với xác suất dự đoán đã kiểm định hiệu chỉnh (*probability calibration*).
2. Giải thích các yếu tố cấu trúc đóng góp vào từng dự đoán cụ thể (*local explainability*) cũng như hành vi toàn cục của mô hình (*global feature importance*).
3. Đóng gói thành ứng dụng hoàn chỉnh (FastAPI + Streamlit + SQLite) có khả năng chạy thực tế trên máy cá nhân, an toàn trước đầu vào độc hại và minh bạch về giới hạn khoa học.

---

## 2. Cơ sở lý thuyết

### 2.1. Công thức hóa bài toán phân loại nhị phân
Gọi $\mathcal{U}$ là tập hợp các chuỗi URL hợp lệ và $\phi: \mathcal{U} \to \mathbb{R}^{d}$ ($d = 27$) là hàm trích xuất đặc trưng cố định. Với nhãn chuẩn hóa $Y \in \{0, 1\}$ trong đó $Y = 1$ là **Phishing** (lớp dương tính) và $Y = 0$ là **Benign** (lớp âm tính), mô hình học hàm ước lượng xác suất hậu nghiệm:

$$\hat{p}(x) = h_\theta(\phi(u)) \approx P(Y = 1 \mid X = \phi(u))$$

### 2.2. Entropy thông tin (Shannon Entropy)
Mức độ ngẫu nhiên của chuỗi ký tự URL hoặc hostname được định lượng bằng Shannon Entropy (tính theo bit):

$$H(s) = -\sum_{c \in \Sigma(s)} p(c) \log_2 p(c)$$

Các tên miền sinh tự động (*DGA*) hoặc chứa mã định danh ngẫu nhiên dài thường có entropy cao hơn tên miền thương hiệu tự nhiên.

### 2.3. Các độ đo đánh giá trong bài toán học máy bảo mật
Trong an ninh mạng, chỉ số Accuracy đơn thuần không đủ do chi phí sai lệch giữa hai loại lỗi là bất đối xứng:
- **False Negative (FN — bỏ sót phishing)**: Người dùng có nguy cơ bị đánh cắp thông tin; liên quan trực tiếp đến **Recall** $= \frac{TP}{TP + FN}$.
- **False Positive (FP — cảnh báo nhầm trang sạch)**: Gây gián đoạn trải nghiệm và mệt mỏi cảnh báo (*alert fatigue*); liên quan trực tiếp đến **Precision** $= \frac{TP}{TP + FP}$.
- **F1-score**: Trung bình điều hòa giữa Precision và Recall, $F_1 = \frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$.
- **ROC-AUC & PR-AUC**: Đánh giá chất lượng xếp hạng xác suất độc lập với ngưỡng quyết định.
- **Brier Score & Expected Calibration Error (ECE)**:
  - $\text{Brier} = \frac{1}{N} \sum_{i=1}^N (\hat{p}_i - y_i)^2$
  - $\text{ECE} = \sum_{m=1}^{M} \frac{|B_m|}{N} \left| \text{acc}(B_m) - \text{conf}(B_m) \right|$ (với $M = 10$ khoảng đều trên $[0, 1]$).

### 2.4. Giải thích dự đoán bằng SHAP
Theo Lundberg & Lee (2017), giá trị SHAP (*SHapley Additive exPlanations*) phân rã độ lệch dự đoán của một mẫu cụ thể $x$ so với giá trị kỳ vọng cơ sở $\phi_0$ thành tổng đóng góp cộng tính của từng đặc trưng:

$$f(x) = \phi_0 + \sum_{i=1}^{d} \phi_i(x)$$

Đối với mô hình cây quyết định, thuật toán *TreeExplainer* tính chính xác các giá trị $\phi_i(x)$ trong thời gian đa thức mà không cần xấp xỉ lấy mẫu ngẫu nhiên.

---

## 3. Tổng quan về Phishing URL

Một URL tiêu chuẩn theo **RFC 3986** có cấu trúc: `scheme://[userinfo@]host[:port][path][?query][#fragment]`. Kẻ tấn công phishing thường khai thác các kỹ thuật cấu trúc điển hình:
1. **Lạm dụng subdomain và hạ tầng miễn phí**: Đăng ký tên miền phụ chứa tên thương hiệu trên các nền tảng lưu trữ miễn phí (`fb-restriction-case-97be5.web.app`, `service-mitld.firebaseapp.com`, `att-103731.weeblysite.com`).
2. **Giả mạo từ khóa & dấu nối**: Kết hợp từ khóa nhạy cảm (`login`, `verify`, `secure`, `account`, `update`, `wallet`, `banking`, `password`, `confirm`, `authentication`) với dấu `-` hoặc chữ số trên các TLD chi phí thấp (`.xyz`, `.tk`, `.top`, `.site`, `.club`, `.gq`).
3. **Kỹ thuật làm rối kỹ thuật (Obfuscation)**: Dùng địa chỉ IP trực tiếp thay tên miền, chèn ký tự `@` trong phần `userinfo` (`http://bank.com@evil.xyz`), mã hóa phần trăm (`%XX`), chuyển hướng mở (*open redirect* qua `//` hoặc tham số `redirect=`), cổng dịch vụ lạ (`:8080`), hoặc tên miền quốc tế hóa IDN/Punycode (`xn--...`) gây nhầm lẫn đồng hình (*homograph attack*).

Tuy nhiên, **không có đặc trưng đơn lẻ nào là điều kiện đủ để kết luận phishing**: một URL hợp lệ vẫn có thể dài, chứa từ khóa `login`, dùng subdomain tổ chức hoặc dùng HTTP; ngược lại một URL phishing hiện đại vẫn thường xuyên sử dụng chứng chỉ HTTPS hợp lệ (gần 49% mẫu phishing trong PhiUSIIL dùng `https://`).

---

## 4. Tổng quan Machine Learning áp dụng

SafeWeb AI thực nghiệm và so sánh **4 thuật toán học có giám sát kinh điển** đại diện cho 4 họ mô hình khác nhau, đảm bảo tính đa dạng giả thuyết và khả năng triển khai gọn nhẹ:

1. **Logistic Regression**: Mô hình tuyến tính tối ưu hàm mất mát log-loss; cần chuẩn hóa thang đo (`StandardScaler`), suy luận cực nhanh ($< 1\text{ ms}$), trực tiếp xuất xác suất có tính chất mượt.
2. **Decision Tree**: Mô hình phân hoạch không gian đặc trưng phi tuyến theo luật `if-then`; dễ diễn giải, nhạy cảm với overfitting nếu không giới hạn `max_depth` và `min_samples_leaf`, thường cần hiệu chỉnh xác suất (*isotonic/sigmoid calibration*).
3. **Random Forest**: Tổ hợp (*bagging*) nhiều cây quyết định với lấy mẫu đặc trưng ngẫu nhiên (`max_features="sqrt"`), giảm phương sai mạnh và cho xếp hạng xác suất ổn định nhưng tốn độ trễ suy luận hơn cây đơn.
4. **Support Vector Machine (`LinearSVC` + Calibration)**: Tìm siêu phẳng tối đa hóa lề (*maximum margin*). Do tập huấn luyện có `164,104` mẫu, kernel RBF SVM có độ phức tạp $\mathcal{O}(n^2\text{--}n^3)$ không khả thi; `LinearSVC` kết hợp `StandardScaler` và `CalibratedClassifierCV` đạt hội tụ ổn định và xuất xác suất chuẩn hóa.

*(Không mở rộng sang Deep Learning hay XGBoost theo nguyên tắc kiểm soát phạm vi và bằng chứng hội tụ thực nghiệm tại ADR-009).*

---

## 5. Dataset & Kiểm soát Data Leakage

### 5.1. Xác minh nguồn gốc & Giấy phép
- **Dataset chính**: **PhiUSIIL Phishing URL (Website) Dataset** — UCI Machine Learning Repository (ID `967`).
- **Tác giả & Trích dẫn gốc**: Prasad, A., & Chandra, S. (2024). *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning*. Computers & Security, 103545. DOI: `https://doi.org/10.1016/j.cose.2023.103545`.
- **Giấy phép**: Creative Commons Attribution 4.0 International (**CC BY 4.0**) — đã xác minh trực tiếp trên trang UCI chính thức.
- **Tính toàn vẹn file gốc** (`data/raw/PhiUSIIL_Phishing_URL_Dataset.csv`, chỉ đọc):
  - Dung lượng: `56,854,345` bytes | SHA-256: `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`.
  - Số dòng: `235,795` | Số cột: `56` (lưu ý UTF-8 BOM `\ufeffFILENAME`).

### 5.2. Xác minh mã hóa nhãn & Làm sạch dữ liệu
Kiểm chứng trực tiếp từ UCI metadata và các mẫu URL thật trong file CSV khẳng định:
- `raw label = 1`: **Benign / Legitimate** (`134,850` mẫu — VD: `https://www.uni-mainz.de`, `https://www.aap.org`).
- `raw label = 0`: **Phishing** (`100,945` mẫu — VD: `https://fb-restriction-case-97be5.web.app/`, `http://www.shprakserf.gq`).
- Chuẩn hóa sang biến mục tiêu `is_phishing = 1 - raw_label` (`1 = Phishing`, `0 = Benign`) để Recall và False Negative phản ánh đúng bài toán an ninh mạng.

Quá trình tiền xử lý (`src/data/preprocess.py`) loại bỏ `425` URL trùng chính xác, `934` URL trùng sau chuẩn hóa và `2` dòng xung đột nhãn sau chuẩn hóa (0 null, 0 lỗi host), thu được **`234,434` mẫu sạch** (`134,849` Benign — `57.52%`; `99,585` Phishing — `42.48%`) phân bố trên **`175,508` `registered_domain` duy nhất**.

### 5.3. Phát hiện & Xử lý Data Leakage và Thiên lệch thu thập
1. **Loại bỏ 53 cột đặc trưng gốc của PhiUSIIL**: ~30 cột đòi hỏi nội dung HTML/DOM (`LineOfCode`, `HasFavicon`, `NoOfJS`...) không tồn tại ở bài toán URL-only; cột `URLSimilarityIndex == 100` đúng với `100.00%` (134,850/134,850) mẫu Benign nhưng chỉ `0.78%` mẫu Phishing (rò rỉ mục tiêu nặng); cùng `TLDLegitimateProb`, `URLCharProb`, `FILENAME`.
2. **Phát hiện thiên lệch thu thập (Collection Bias)**: Kiểm tra chuỗi URL gốc cho thấy `100.00%` mẫu Benign trong PhiUSIIL đều có dạng `https://www.<domain>` (không có dấu `/` cuối, không có sub-path, không có query, độ dài tối đa `58` ký tự), trong khi `32.47%` mẫu Phishing chỉ khác ở dấu `/` gốc cuối và `58.63%` không có tiền tố `www.`.
   - **Biện pháp giảm thiểu hợp chuẩn (ADR-006)**: Áp dụng chuẩn hóa RFC 3986 Section 6.2.3 (bỏ dấu `/` gốc đơn lẻ) và bỏ nhãn tiền tố `www.` dư thừa ở mức subdomain một cách đồng nhất cho cả huấn luyện và suy luận.
   - **Minh bạch hóa giới hạn còn lại**: Không loại bỏ hay giả tạo dữ liệu cho `has_https`/`path_length`/`query_length`/`num_slashes` mà đánh giá tách biệt qua **Artifact Ablation Study** ở Mục 9.3.
3. **Chia tập dữ liệu theo nhóm `registered_domain` (Chống rò rỉ tên miền)**:
   Các nền tảng lưu trữ chiếm lượng lớn URL phishing (`web.app`: 5,679; `firebaseapp.com`: 5,531; `repl.co`: 3,633; `weeblysite.com`: 3,076; `ipfs.io`: 1,550). Áp dụng phân chia **Deterministic LPT Stratified Group Split** theo `registered_domain`:

| Tập dữ liệu | Số mẫu | Tỷ lệ | Benign (`0`) | Phishing (`1`) | Tỷ lệ Phishing | Số `registered_domain` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Train** | `164,104` | `70.00%` | `94,395` | `69,709` | `42.48%` | `134,189` |
| **Validation** | `35,165` | `15.00%` | `20,227` | `14,938` | `42.48%` | `20,659` |
| **Test** | `35,165` | `15.00%` | `20,227` | `14,938` | `42.48%` | `20,660` |

Kiểm chứng tự động xác nhận **`0` URL trùng** và **`0` registered domain trùng** giữa bất kỳ cặp tập nào.

![Phân bố lớp và tập dữ liệu](figures/eda_class_and_split_distribution.png)

![Kiểm toán rò rỉ dữ liệu và thiên lệch thu thập PhiUSIIL](figures/eda_leakage_and_artifacts.png)

---

## 6. Feature Engineering

Module thống nhất `src/features/url_extractor.py` (kết hợp `src/features/url_parser.py` dùng `tldextract` ở chế độ offline tuyệt đối `suffix_list_urls=()`) trích xuất chính xác **27 đặc trưng số học không trùng chức năng** (tốc độ xử lý thực tế: `9,043.6 URLs/giây`, `25.92 giây` cho toàn bộ `234,434` URL, `0` giá trị `NaN`/`Inf`):

1. **URL Structure Features (11)**: `url_length`, `hostname_length`, `domain_length`, `path_length`, `query_length`, `num_dots`, `num_hyphens`, `num_underscores`, `num_slashes`, `num_digits`, `num_special_characters`.
2. **Domain Features (6)**: `num_subdomains`, `has_ip_address` *(hợp nhất với `has_ip_host`)*, `has_https`, `has_custom_port` *(hợp nhất với `has_unusual_port`)*, `domain_entropy`, `suspicious_tld_indicator` *(danh sách tĩnh từ tri thức bảo mật, không fit trên nhãn)*.
3. **Keyword Features (5)** *(quản lý tập trung 10 từ khóa trong `src/features/config.py`, kiểm tra cả dạng gốc & percent-decoded)*: `has_login_keyword`, `has_verify_keyword`, `has_account_keyword`, `has_security_keyword`, `suspicious_keyword_count`.
4. **Technical Features (5)**: `has_at_symbol`, `has_encoded_characters`, `has_suspicious_redirect_pattern`, `url_entropy`, `has_punycode` *(hỗ trợ phát hiện IDN/Punycode homograph)*.

Trên tập **Train** (chưa nhìn Val/Test), các đặc trưng có tương quan đơn biến mạnh nhất với `is_phishing` là: `has_https` (`-0.7199`), `num_subdomains` (`+0.4558` — sau khi chuẩn hóa `www.`), `num_slashes` (`+0.3654`), `url_entropy` (`+0.3538`), `num_dots` (`+0.3335`), `suspicious_tld_indicator` (`+0.2948`, tỷ lệ ở phishing cao gấp 25 lần benign), `hostname_length` (`+0.2867`), `url_length` (`+0.2233`), `domain_entropy` (`+0.2137`), và `suspicious_keyword_count` (`+0.1853`, cao gấp 78 lần).

![Tương quan đặc trưng trên tập Train](figures/fe_feature_correlations.png)

---

## 7. Phương pháp thực nghiệm

1. **Kiểm soát tái lập**: Cố định `RANDOM_SEED = 42` xuyên suốt tiền xử lý, chia tập, cross-validation và khởi tạo mô hình.
2. **Baseline**: `DummyClassifier(strategy="most_frequent")` đạt Validation Accuracy `0.5752`, F1 `0.0000`.
3. **Hyperparameter Tuning chống rò rỉ**: Sử dụng **5-fold Domain-Disjoint Stratified Group CV** bên trong tập Train (`164,104` mẫu) cho cả 4 thuật toán bên trong `sklearn.pipeline.Pipeline`.
4. **Hiệu chỉnh xác suất (Probability Calibration)**: Đánh giá xác suất gốc so với hiệu chỉnh `sigmoid` và `isotonic` bằng `CalibratedClassifierCV` trên chính 5 fold nhóm của Train; kiểm chứng Brier Score và ECE trên tập Validation độc lập.
5. **Lựa chọn mô hình không nhìn tập Test**: Mô hình triển khai được chọn hoàn toàn dựa trên kết quả Validation (F1, PR-AUC, Brier Score, ECE và độ trễ suy luận). Tập Test (`35,165` URL, `20,660` tên miền chưa từng thấy) chỉ được đánh giá **đúng một lần duy nhất** ở M5.

---

## 8. Thiết kế hệ thống

Hệ thống tuân theo kiến trúc **Modular Monolith** (chi tiết tại [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md)):
- **ML Engine**: `url_parser.py` $\to$ `url_extractor.py` $\to$ `predictor.py` (`artifacts/best_model.joblib`) $\to$ `explainer.py` (`SHAP TreeExplainer`). Ánh xạ rủi ro: `Low` ($p < 0.30$), `Medium` ($0.30 \le p < 0.70$), `High` ($p \ge 0.70$).
- **Backend REST API (FastAPI)**: 4 endpoint chuẩn (`/api/v1/scan`, `/api/v1/history`, `/api/v1/models`, `/api/v1/health`), xử lý lỗi che giấu stack trace/đường dẫn file, gắn HTTP security headers, kết nối SQLite qua truy vấn tham số hóa (`api/database.py`).
- **Frontend Web UI (Streamlit)**: 4 khu vực trực quan (`URL Scanner`, `Threat Analysis`, `Model Performance`, `Scan History`) kết nối trực tiếp API thật, không dùng dữ liệu giả lập, không render HTML chưa sanitize.
- **Đảm bảo bảo mật & Kiểm thử**: Đạt `85/85` test Pytest (100%), chứng minh `0` kết nối mạng ngầm khi suy luận và `0` lệnh shell/`eval`/`unsafe_allow_html` trong runtime codebase ([docs/SECURITY.md](../docs/SECURITY.md), [reports/TEST_REPORT.md](TEST_REPORT.md)).

---

## 9. Kết quả thực nghiệm

### 9.1. Kết quả tinh chỉnh & Lựa chọn trên tập Validation ($n = 35{,}165$)

| Mô hình | Cấu hình tối ưu (5-fold Group CV) | Calibration | Val Prec | Val Rec | **Val F1** | Val ROC-AUC | Val PR-AUC | Val Brier | Val ECE | Latency (ms) |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Baseline Dummy | `most_frequent` | — | 0.0000 | 0.0000 | 0.0000 | 0.5000 | 0.4248 | — | — | — |
| Logistic Regression | `C=1.0, class_weight=None` | `native_verified` | 0.9413 | 0.9934 | 0.9667 | 0.9956 | 0.9947 | 0.0231 | 0.0294 | **0.51** |
| **Decision Tree** *(Chọn)* | `max_depth=8, min_samples_leaf=20` | `isotonic_cv5_group` | 0.9619 | 0.9765 | **0.9691** | 0.9952 | 0.9940 | 0.0206 | 0.0166 | **5.84** |
| Random Forest | `n_estimators=200, max_depth=20, min_samples_leaf=2` | `native_verified` | **0.9621** | 0.9724 | 0.9672 | **0.9958** | **0.9951** | **0.0205** | **0.0151** | 35.16 |
| SVM (LinearSVC) | `C=1.0, class_weight='balanced'` | `sigmoid_cv5_group` | 0.9109 | **0.9938** | 0.9505 | 0.9945 | 0.9926 | 0.0299 | 0.0389 | 6.02 |

Dựa hoàn toàn trên Validation, **Decision Tree điều chuẩn kết hợp hiệu chỉnh Isotonic** được chọn vì đạt **Val F1 cao nhất (`0.9691`)**, độ hiệu chỉnh xuất sắc (`ECE = 0.0166`), tốc độ nhanh gấp 6 lần Random Forest và giải thích SHAP chính xác.

### 9.2. Kết quả đánh giá độc lập trên tập Test ($n = 35{,}165$, $20{,}660$ unseen domains)

| Mô hình | Accuracy | Precision | Recall | **F1** | ROC-AUC | PR-AUC | Brier | ECE | TP | TN | FP | FN | Train (s) | Infer (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Decision Tree** *(Selected)* | **0.9779** | 0.9580 | **0.9914** | **0.9744** | 0.9967 | 0.9963 | 0.0181 | 0.0248 | 14,810 | 19,577 | 650 | 128 | 2.88 | **6.75** |
| **Random Forest** | **0.9779** | **0.9581** | 0.9912 | **0.9744** | **0.9971** | **0.9972** | **0.0166** | **0.0246** | 14,807 | 19,580 | 647 | 131 | 5.47 | 42.39 |
| **Logistic Regression** | 0.9742 | 0.9477 | **0.9942** | 0.9704 | 0.9967 | 0.9968 | 0.0200 | 0.0305 | 14,851 | 19,407 | 820 | 87 | **0.52** | **0.40** |
| **SVM (LinearSVC)** | 0.9580 | 0.9143 | **0.9942** | 0.9526 | 0.9961 | 0.9958 | 0.0277 | 0.0389 | 14,852 | 18,835 | 1,392 | 86 | 23.38 | 7.98 |

![So sánh 4 mô hình trên tập Test độc lập](figures/eval_model_comparison.png)

![Ma trận nhầm lẫn của 4 mô hình trên tập Test](figures/eval_confusion_matrices.png)

![Đường cong ROC và Precision-Recall](figures/eval_roc_pr_curves.png)

![Đường cong hiệu chỉnh xác suất Calibration Curve](figures/eval_calibration_curves.png)

### 9.3. Thí nghiệm phân rã thiên lệch thu thập (Artifact Ablation Study)
Để định lượng trung thực sức mạnh thực sự của các đặc trưng từ vựng/tên miền khi **loại bỏ hoàn toàn** 4 đặc trưng nhạy cảm với thiên lệch trang chủ HTTPS của PhiUSIIL (`has_https`, `path_length`, `query_length`, `num_slashes`, chỉ giữ lại `23` đặc trưng):

| Mô hình | Cấu hình đặc trưng | Test Accuracy | Test Precision | Test Recall | **Test F1** | Test ROC-AUC | Test PR-AUC |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Logistic Regression | Full 27 features | 0.9742 | 0.9477 | 0.9942 | 0.9704 | 0.9967 | 0.9968 |
| Logistic Regression | **23 Lexical/Domain Only** | 0.9145 | 0.8753 | 0.9315 | **0.9025** | 0.9620 | 0.9673 |
| Random Forest | Full 27 features | 0.9779 | 0.9581 | 0.9912 | 0.9744 | 0.9971 | 0.9972 |
| Random Forest | **23 Lexical/Domain Only** | 0.9418 | 0.9062 | 0.9625 | **0.9335** | **0.9904** | **0.9887** |

![So sánh Full 27 đặc trưng và Ablation 23 đặc trưng](figures/eval_ablation_comparison.png)

---

## 10. Phân tích kết quả chuyên sâu

### 10.1. So sánh thuật toán & Lý do Decision Tree chiến thắng công bằng
- Trên tập Test độc lập, **Decision Tree đã điều chuẩn (`max_depth=8, min_samples_leaf=20`) và hiệu chỉnh Isotonic** đạt kết quả **ngang bằng Random Forest 200 cây về cả Accuracy (`97.79%`) và F1 (`97.44%`)**, thậm chí nhỉnh hơn nhẹ về Recall (`99.14%` so với `99.12%`, bỏ sót ít phishing hơn: `128` vs `131` FN), trong khi nhanh hơn **6.3 lần** (`6.75 ms` vs `42.39 ms`).
- **Logistic Regression** là lựa chọn tuyến tính rất ấn tượng (Test F1 `0.9704`, latency `0.40 ms`), chỉ thua mô hình cây ở khả năng bắt tương tác phi tuyến (nhiều FP hơn: `820` vs `650`).
- **SVM (`LinearSVC` với `class_weight='balanced'`)** đẩy Recall lên cao nhất (`99.42%`, chỉ `86` FN) nhưng đánh đổi Precision giảm còn `91.43%` (`1,392` FP) và xác suất kém hiệu chỉnh hơn (`ECE = 0.0389`).

### 10.2. Độ quan trọng đặc trưng toàn cục (Global Feature Importance)
Cả hai phương pháp **Permutation Importance (trên Validation)** và **Mean |SHAP| (trên 1,500 mẫu Test)** cho thứ hạng nhất quán:
1. `num_subdomains` (Permutation F1 drop `0.1956`, Mean |SHAP| `0.2519`)
2. `has_https` (Permutation F1 drop `0.0810`, Mean |SHAP| `0.1966`)
3. `num_slashes` (Permutation F1 drop `0.0556`, Mean |SHAP| `0.0921`)
4. `num_digits` (Permutation F1 drop `0.1185`, Mean |SHAP| `0.0427`)
5. `url_length` (Permutation F1 drop `0.0277`, Mean |SHAP| `0.0218`)
6. Tiếp theo là `suspicious_tld_indicator`, `num_hyphens`, `num_dots`, `num_special_characters`, `domain_entropy`, `suspicious_keyword_count`.

![Độ quan trọng đặc trưng toàn cục Permutation và SHAP](figures/eval_feature_importance.png)

### 10.3. Phân tích lỗi False Positives & False Negatives (Test Set, Decision Tree)
- **False Negatives (`128` mẫu / `14,938` phishing — FNR = `0.86%`)**:
  - **`100.0%` (`128/128`)** không chứa bất kỳ từ khóa nhạy cảm nào trong danh sách 10 từ khóa tiếng Anh.
  - **`64.84%` (`83/128`)** là các tên miền gốc dùng `https://`, `0` subdomain, không có đường dẫn và dùng TLD phổ biến (VD từ tập Test thực tế: `https://amaz0nn.asia`, `https://qatarpostalservice.net`, `https://faturaatualizadaline.com`, `https://suporte72horas.com`, `https://annuitiesusaa.com`).
  - *Nhận xét*: Đây là giới hạn bản chất của bài toán URL-only — các tên miền phishing mới mua bắt chước thương hiệu hoặc dùng ngôn ngữ không phải tiếng Anh (VD tiếng Bồ Đào Nha `faturaatualizadaline.com`) hoàn toàn "sạch" về mặt cấu trúc URL và đòi hỏi dữ liệu ngoại vi (tuổi WHOIS, danh tiếng DNS, nội dung trang) để phát hiện.
- **False Positives (`650` mẫu / `20,227` benign — FPR = `3.21%`)**:
  - **`94.77%` (`616/650`)** chứa subdomain hợp lệ của cơ quan chính phủ, giáo dục hoặc quân đội (VD thực tế trên tập Test: `https://ethnicity-facts-figures.service.gov.uk`, `https://get-information-schools.service.gov.uk`, `https://teaching-matters-blog.ed.ac.uk`, `https://1stmardiv.marines.mil`, `https://makakiloelementary.k12.hi.us`).
  - **`20.46%` (`133/650`)** chứa dấu `-` hoặc chữ số trong tên miền phụ; `4.31%` (`28/650`) dùng TLD thuộc danh sách rủi ro cao.
  - *Nhận xét*: Do trong PhiUSIIL, tỷ lệ benign có subdomain thực sự rất nhỏ (`0.68%`) so với phishing (`56.58%`), mô hình phạt mạnh các tên miền có subdomain kết hợp dấu gạch nối hoặc chữ số.

### 10.4. Kiểm chứng trung thực trên mẫu thực tế ngoài phân phối (Diagnostic Real-World Probes)
Thử nghiệm mô hình triển khai trên 11 URL thực tế/minh họa bên ngoài PhiUSIIL:
- **4 URL trang chủ hợp lệ** (`https://www.google.com`, `https://google.com`, `https://www.google.com/`, `https://www.wikipedia.org`): cả 4 đều được phân loại chính xác là **`Benign` (`P = 0.0178`, Risk Low)** và hoàn toàn bất biến trước `www.` hay dấu `/` cuối nhờ ADR-006.
- **5 mẫu tấn công phishing điển hình** (HTTP + hyphens + `.xyz` + keywords; IP + custom port + redirect; HTTPS + subdomains + `.tk`; `@` userinfo + `.cf`; Punycode IDN `xn--pypal-4ve.com`): cả 5 đều bị bắt chính xác là **`Phishing` (`P = 0.9998`, Risk High)**.
- **2 URL hợp lệ có đường dẫn sâu** (`https://github.com/scikit-learn/scikit-learn`, `https://docs.python.org/3/library/urllib.parse.html`): bị dự đoán **`Phishing` (`P = 0.9998`)** — khẳng định trực tiếp phát hiện tại Mục 5.3 về thiên lệch *homepage-only benign* của PhiUSIIL.

---

## 11. Hạn chế của nghiên cứu

1. **Giới hạn phạm vi quan sát (URL-only)**: Không kiểm tra nội dung HTML, biểu mẫu đăng nhập, chứng chỉ TLS thực tế hay thông tin WHOIS/DNS. Hệ thống chỉ đóng vai trò lớp sàng lọc sơ bộ (*first-line lexical filter*), **không bao giờ khẳng định website an toàn tuyệt đối**.
2. **Thiên lệch tập dữ liệu nguồn (PhiUSIIL Collection Bias)**: Dù đã loại bỏ 53 cột leakage và chuẩn hóa `www.` + dấu `/` gốc, toàn bộ lớp Benign gốc của PhiUSIIL không có URL đường dẫn sâu hoặc `http://`, gây ra hiện tượng dương tính giả trên các URL hợp lệ có sub-path sâu ngoài phân phối huấn luyện.
3. **Từ khóa thiên về tiếng Anh**: Bộ 10 từ khóa nhạy cảm chưa bao phủ các chiến dịch phishing bản địa hóa bằng ngôn ngữ khác (như tiếng Bồ Đào Nha, tiếng Việt, tiếng Tây Ban Nha — đã quan sát thấy ở FN).
4. **Thiếu mốc thời gian (Timestamp)**: PhiUSIIL không cung cấp timestamp thu thập theo từng URL, do đó chưa thể đánh giá trượt khái niệm theo thời gian (*temporal concept drift evaluation*).

---

## 12. Hướng phát triển

1. **Mở rộng & cân bằng tập dữ liệu Benign đa dạng đường dẫn**: Bổ sung bộ URL hợp lệ có xác minh nguồn/giấy phép chứa đầy đủ sub-path, query string, subdomain tổ chức (`.gov`, `.edu`, `.ac`) và đa ngôn ngữ để loại bỏ hoàn toàn thiên lệch *homepage-only*.
2. **Đánh giá theo thời gian (Temporal Split)**: Thu thập dữ liệu có gắn timestamp từ các nguồn mở xác minh được (như PhishTank/OpenPhish kết hợp Common Crawl URLs) để kiểm định khả năng chống *concept drift*.
3. **Bổ sung tín hiệu ngữ nghĩa & đa tầng an toàn**: Tích hợp mô hình khoảng cách thương hiệu (*typosquatting / Levenshtein similarity* như phát hiện `amaz0nn.asia`), độ tuổi tên miền thụ động (WHOIS/RDAP offline cache), và đánh giá thêm các thuật toán Gradient Boosting khi tập dữ liệu trở nên đa dạng hơn.
4. **Học tăng cường & Phản hồi chuyên gia (Human-in-the-Loop)**: Cho phép chuyên viên bảo mật gắn nhãn lại các trường hợp FP/FN từ lịch sử quét để tái huấn luyện định kỳ có kiểm soát phiên bản (*MLOps*).

---

## Tài liệu tham khảo đã xác minh

1. Prasad, A., & Chandra, S. (2024). *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning*. Computers & Security, 103545. https://doi.org/10.1016/j.cose.2023.103545
2. UCI Machine Learning Repository. *PhiUSIIL Phishing URL (Website) Dataset (ID: 967)*. License: CC BY 4.0. https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
3. Berners-Lee, T., Fielding, R., & Masinter, L. (2005). *Uniform Resource Identifier (URI): Generic Syntax (RFC 3986)*. IETF. https://datatracker.ietf.org/doc/html/rfc3986
4. Lundberg, S. M., & Lee, S.-I. (2017). *A Unified Approach to Interpreting Model Predictions*. Advances in Neural Information Processing Systems (NeurIPS 2017). https://arxiv.org/abs/1705.07874
5. Pedregosa, F., et al. (2011). *Scikit-learn: Machine Learning in Python*. Journal of Machine Learning Research, 12, 2825–2830.
