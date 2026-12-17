# ARCHITECTURAL & TECHNICAL DECISIONS — SafeWeb AI

## ADR-012 · Random Forest RC11 làm mặc định từ 13/12/2026

Thay ADR-010 cho web, API, CSV và PhishingPredictor(). [Kết quả RC11](EXPERIMENT_RC11.md) cho thấy Random Forest dẫn đầu F1 gộp trong bốn cấu hình cùng dữ liệu. F1 gộp đạt 88,86%. Tái huấn luyện cùng cấu hình RC10 không chứng minh mức cải thiện so với RC10. Giữ RC10 và RC5 để đối chiếu trong chế độ nghiên cứu nâng cao. Bản ghi cũ giữ nguyên phiên bản đã sử dụng.

## ADR-010 · Mặc định trước RC11

[RC10](EXPERIMENT_RC10.md) thay lựa chọn ở ADR-009 cho ứng dụng. PhiUSIIL có thiên lệch URL trang chủ. Chọn Random Forest học ba nguồn và 35 đặc trưng để giảm báo nhầm ngoài nguồn gốc. Trên EdgePhish, tổng số bỏ sót tăng so với RC5. [Báo cáo](../reports/experiment_report.md) lượng hóa đánh đổi này.

## ADR-011 · Lịch sử và xuất dữ liệu

Lịch sử tắt mặc định vì URL có thể chứa thông tin nhạy cảm. Khi bật, lưu miền đăng ký trừ khi người dùng chọn lưu đầy đủ. Quét CSV không ghi lịch sử. [Chính sách dữ liệu](SECURITY.md) mô tả rủi ro của tệp xuất.

## Các quyết định gốc 1.0.0

Tài liệu này ghi nhận các quyết định kiến trúc, phương pháp nghiên cứu và kỹ thuật quan trọng kèm bối cảnh, phương án thay thế và lý do lựa chọn.

---

## ADR-001: Kiến trúc Modular Monolith với FastAPI + Streamlit + SQLite

- **Trạng thái**: Chấp nhận (M1)
- **Bối cảnh**: SafeWeb AI là sản phẩm đồ án nghiên cứu ML bảo mật chạy thực tế trên máy tính cá nhân, đòi hỏi dễ tái lập, dễ kiểm thử, dễ giải thích trước hội đồng.
- **Quyết định**: Triển khai dưới dạng Modular Monolith chia rõ tầng (`src/` cho ML engine & feature extraction, `api/` cho REST API FastAPI & SQLite, `frontend/` cho giao diện Streamlit).
- **Lý do**:
  - Đúng yêu cầu kỹ thuật (Phần 8 & 16), tránh độ phức tạp không cần thiết của microservices hay hệ quản trị CSDL rời.
  - Đảm bảo zero training-serving skew vì `api/` gọi trực tiếp cùng `src/features/url_extractor.py` đã dùng để huấn luyện.
- **Đánh đổi**: Không tối ưu cho tải phân tán quy mô triệu request/giây (nằm ngoài phạm vi đồ án).

---

## ADR-002: Chỉ sử dụng URL gốc và loại bỏ toàn bộ đặc trưng có sẵn của PhiUSIIL (Chống Data Leakage)

- **Trạng thái**: Chấp nhận (M1)
- **Bối cảnh**: Tập dữ liệu PhiUSIIL (UCI ID 967) chứa 54 cột đặc trưng, bao gồm:
  1. ~30 đặc trưng HTML/DOM/webpage (`LineOfCode`, `HasFavicon`, `NoOfiFrame`, `HasPasswordField`, `Title`, `NoOfJS`, `NoOfExternalRef`, ...).
  2. Các đặc trưng suy dẫn từ toàn bộ corpus hoặc phụ thuộc thống kê nhãn (`URLSimilarityIndex`, `TLDLegitimateProb`, `URLCharProb`).
  3. Cột định danh metadata (`FILENAME`).
- **Quyết định**: Chỉ đọc hai cột `URL` và `label` từ file gốc `data/raw/PhiUSIIL_Phishing_URL_Dataset.csv` (giữ nguyên bản gốc không chỉnh sửa), và tự trích xuất toàn bộ 27 đặc trưng URL-only thông qua module thống nhất `src/features/url_extractor.py`.
- **Lý do**:
  - Phiên bản sản phẩm chỉ nhận chuỗi URL đầu vào, tuyệt đối không tải hay crawl website mục tiêu.
  - Loại bỏ triệt để nguy cơ target leakage (`URLSimilarityIndex`, `TLDLegitimateProb`) và đảm bảo 100% nhất quán giữa training và inference.

---

## ADR-003: Sử dụng `tldextract` ở chế độ Offline (Bundled Public Suffix List)

- **Trạng thái**: Chấp nhận (M1)
- **Bối cảnh**: Phân tách registered domain (eTLD+1), subdomain và TLD cho các tên miền đa tầng (như `.co.uk`, `.com.vn`, `.edu.au`) rất dễ sai nếu tự tách bằng `.split('.')`. Tuy nhiên, hành vi mặc định của `tldextract` có thể gọi HTTP để cập nhật Public Suffix List.
- **Quyết định**: Sử dụng `tldextract.TLDExtract(suffix_list_urls=(), cache_dir=False)` dùng bản snapshot Public Suffix List đóng gói sẵn trong thư viện.
- **Lý do**:
  - Đáp ứng đúng yêu cầu Phần 5.5 ("không tự viết bộ phân tích domain không đầy đủ nếu có thể sử dụng thư viện phù hợp").
  - Đáp ứng yêu cầu bảo mật Phần 10: tuyệt đối không phát sinh kết nối mạng ngầm khi phân tích URL.

---

## ADR-004: Hợp nhất đặc trưng trùng chức năng trong Feature Engineering

- **Trạng thái**: Chấp nhận (M1)
- **Bối cảnh**: Trong danh mục đề xuất Phần 5.2 và 5.4 có hai cặp tên trùng chức năng: (`has_ip_address` vs `has_ip_host`) và (`has_custom_port` vs `has_unusual_port`). Phần 5.5 quy định rõ: *"Không tạo feature trùng chức năng."*
- **Quyết định**:
  - Giữ `has_ip_address` (phát hiện cả IPv4 và IPv6 literal ở phần host) thay vì tạo thêm `has_ip_host`.
  - Giữ `has_custom_port` (phát hiện cổng tường minh khác cổng mặc định 80/443 theo scheme hoặc cổng ngoài chuẩn web) thay vì tạo thêm `has_unusual_port`.
  - Bổ sung `has_punycode` (phát hiện tiền tố `xn--` hoặc nhãn tên miền non-ASCII/IDN) để phản ánh rủi ro tấn công IDN homograph — phù hợp yêu cầu xử lý IDN/Punycode ở Phần 5.5.
- **Kết quả**: Bộ đặc trưng gồm đúng **27 đặc trưng số học không trùng lặp** (11 Structure, 6 Domain, 5 Keyword, 5 Technical).

---

## ADR-005: Chia tập dữ liệu theo nhóm Registered Domain (Group-Based Splitting)

- **Trạng thái**: Chấp nhận (M1 — kiểm chứng số liệu thực tế ở M2)
- **Bối cảnh**: Nếu chia ngẫu nhiên (random stratified split), các URL thuộc cùng một tên miền đăng ký (registered domain) có thể xuất hiện ở cả tập Train và Test, gây rò rỉ thông tin tên miền (domain leakage) và thổi phồng kết quả đánh giá.
- **Quyết định**: Sử dụng nhóm `registered_domain` làm đơn vị phân chia (Stratified Group Split) cho Train / Validation / Test (~70% / 15% / 15%) và dùng `StratifiedGroupKFold(n_splits=5)` cho cross-validation trên tập Train.
- **Lý do**: Đánh giá trung thực khả năng tổng quát hóa của mô hình trên các tên miền hoàn toàn mới chưa từng gặp trong lúc huấn luyện.

---

## ADR-006: Chuẩn hóa URL theo RFC 3986 (Root Trailing Slash & Canonical `www.`)

- **Trạng thái**: Chấp nhận (M1/M2)
- **Bối cảnh**: Khảo sát trực tiếp file `PhiUSIIL_Phishing_URL_Dataset.csv` phát hiện hai thiên lệch định dạng thu thập nghiêm trọng:
  1. `100.00%` (134,850/134,850) mẫu Benign có tiền tố `://www.`, trong khi chỉ `41.37%` mẫu Phishing có `www.`.
  2. `100.00%` mẫu Benign có đường dẫn rỗng (`path == ""`), trong khi `32.47%` (32,776) mẫu Phishing chỉ khác ở một dấu gạch chéo gốc cuối (`path == "/"`).
- **Quyết định**: Áp dụng hai bước chuẩn hóa hợp chuẩn, xác định (deterministic) và đồng nhất 100% giữa training và inference trong `src/features/url_parser.py`:
  1. Chuẩn hóa đường dẫn gốc đơn lẻ `/` về `""` theo RFC 3986 Section 6.2.3 (giữ nguyên mọi sub-path như `/login` hay `/a/`).
  2. Loại bỏ nhãn tiền tố `www.` dư thừa ở mức subdomain (chỉ khi `tldextract` xác nhận `www` là subdomain chứ không phải tên miền chính như `www.co.uk`).
- **Lý do**:
  - Ngăn mô hình học đường tắt (*shortcut learning*) từ quy ước định dạng của bộ dữ liệu gốc.
  - Đảm bảo `https://google.com`, `https://www.google.com`, và `https://www.google.com/` cho cùng một vector đặc trưng và kết quả dự đoán nhất quán.
- **Giới hạn còn lại**: Thiên lệch `https://` 100% và không có sub-path/query ở lớp Benign của PhiUSIIL không thể và không nên "bịa dữ liệu" để che giấu; thay vào đó, giữ nguyên đầy đủ 27 đặc trưng bắt buộc, thực hiện thí nghiệm phân rã (Artifact Ablation Study) tại M5 và ghi rõ giới hạn khoa học trong báo cáo & giao diện.

---

## ADR-007: Chuẩn hóa nhãn mục tiêu (`is_phishing`: 1 = Phishing, 0 = Benign)

- **Trạng thái**: Chấp nhận (M1/M2)
- **Bối cảnh**: Trong PhiUSIIL gốc, `label = 1` là Legitimate/Benign (`134,850` mẫu) và `label = 0` là Phishing (`100,945` mẫu), đã được xác minh trực tiếp qua UCI metadata và kiểm tra mẫu URL thật.
- **Quyết định**: Ánh xạ tường minh `is_phishing = 1 - raw_label` để `1 = Phishing` (Positive class) và `0 = Benign` (Negative class).
- **Lý do**: Trong bài toán phát hiện mối đe dọa an ninh mạng, lớp dương tính phải đại diện cho sự kiện nguy hiểm (Phishing) để Recall phản ánh tỷ lệ phát hiện tấn công, False Negative phản ánh tấn công bị bỏ sót, và xác suất dự đoán $P(y=1 \mid x)$ phản ánh trực tiếp xác suất URL là Phishing.

---

## ADR-008: Lựa chọn `LinearSVC` kết hợp `CalibratedClassifierCV` cho thuật toán SVM

- **Trạng thái**: Chấp nhận (M4)
- **Bối cảnh**: Tập huấn luyện sạch gồm `164,104` URL × `27` đặc trưng. Kernel SVM (`SVC(kernel='rbf', probability=True)`) có độ phức tạp huấn luyện $\mathcal{O}(n^2 \text{--} n^3)$, không khả thi về thời gian lẫn bộ nhớ trên cấu hình máy cá nhân khi kết hợp 5-fold CV và grid search.
- **Quyết định**: Triển khai `Pipeline([StandardScaler(), LinearSVC(dual='auto', max_iter=3000)])` và bọc `CalibratedClassifierCV(method='sigmoid', cv=5_group_folds)` để hiệu chỉnh điểm khoảng cách sang xác suất trên các fold không trùng tên miền.
- **Kết quả**: Huấn luyện toàn bộ grid + calibration hoàn tất trong ~23.4 giây; đạt Recall rất cao trên Test (`0.9942`, chỉ 86 FN) với Test ROC-AUC `0.9961`, nhưng Precision thấp hơn (`0.9143`, 1,392 FP) và ECE cao hơn (`0.0389`) so với mô hình cây.

---

## ADR-009: Lựa chọn mô hình triển khai — Decision Tree đã hiệu chỉnh xác suất (không mặc định Random Forest & không mở rộng XGBoost)

- **Trạng thái**: Chấp nhận (M4/M5)
- **Bối cảnh**: Theo Phần 6.5, mô hình triển khai không được chọn theo cảm tính mà phải dựa trên thực nghiệm độc lập (Validation), độ ổn định, calibration, tốc độ và khả năng giải thích. Theo Phần 6.1, XGBoost chỉ triển khai khi có lý do thực nghiệm rõ ràng.
- **Bằng chứng thực nghiệm trên Validation (dùng để chọn mô hình, chưa chạm Test)**:
  - **Decision Tree (`max_depth=8, min_samples_leaf=20`, isotonic CV5 calibration)**: Val F1 = **`0.9691`** (cao nhất), Recall = `0.9765`, Precision = `0.9619`, Brier = `0.0206`, ECE = `0.0166`, Latency = **`5.84 ms`**.
  - **Random Forest (`200 trees, max_depth=20`, native verified)**: Val F1 = `0.9672`, Recall = `0.9724`, Precision = `0.9621`, Brier = `0.0205`, ECE = `0.0151`, Latency = `35.16 ms` (chậm hơn 6 lần).
  - **Logistic Regression (`C=1.0`, native verified)**: Val F1 = `0.9667`, Latency = `0.51 ms`, nhưng ECE cao hơn (`0.0294`) và nhiều FP hơn.
  - **SVM (`LinearSVC`, sigmoid CV5 calibration)**: Val F1 = `0.9505`, ECE = `0.0389`.
- **Kiểm chứng độc lập trên tập Test (`n=35,165`, `20,660` domain mới chưa từng thấy)**:
  - Decision Tree đạt Test F1 = **`0.9744`** (bằng Random Forest `0.9744`), Recall = **`0.9914`** (nhỉnh hơn Random Forest `0.9912`), ROC-AUC = `0.9967`, Brier = `0.0181`, ECE = `0.0248`, tốc độ suy luận **`6.75 ms/URL`** (nhanh hơn **6.3 lần** so với Random Forest `42.39 ms/URL`), đồng thời hỗ trợ `shap.TreeExplainer` chính xác và diễn giải luật cây trực quan.
- **Lý do không bổ sung XGBoost**: Khi cả Decision Tree được điều chuẩn tốt lẫn Random Forest 200 cây đều hội tụ tại đúng cùng mức F1 = `0.9744` trên tập Test độc lập, nút thắt hiệu năng nằm ở **giới hạn thông tin của đặc trưng URL-only** (ví dụ: các tên miền phishing HTTPS sạch như `amaz0nn.asia`, `qatarpostalservice.net` không chứa bất kỳ dấu hiệu cấu trúc nào) chứ không phải năng lực hàm xấp xỉ của mô hình. Do đó, thêm XGBoost sẽ tăng phụ thuộc thư viện mà không giải quyết được nguyên nhân gốc, vi phạm nguyên tắc kiểm soát phạm vi (Phần 16).
