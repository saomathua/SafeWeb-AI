# DEMO & DEFENSE PRESENTATION GUIDE — SafeWeb AI

Hướng dẫn từng bước để trình diễn thực tế sản phẩm SafeWeb AI và trả lời câu hỏi phản biện khoa học trước giảng viên.

---

## 1. Chuẩn bị trước buổi demo (2 phút)

Mở 2 cửa sổ PowerShell tại thư mục dự án:

**Terminal 1 (FastAPI Backend):**
```powershell
.\.venv\Scripts\python.exe -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 (Streamlit Frontend):**
```powershell
.\.venv\Scripts\python.exe -m streamlit run frontend/app.py --server.port 8501
```

Kiểm tra nhanh thanh bên trái (Sidebar) hiển thị:
- `API & ML Engine Online`
- `Model: Decision Tree` | `Version: 1.0.0`
- `Model Loaded: Yes` | `Database Ready: Yes`

---

## 2. Kịch bản trình diễn 5 bước (5–7 phút)

### Kịch bản 1 — Kiểm tra URL hợp lệ & Tính nhất quán chuẩn hóa (Tab 1: URL Scanner)
1. Nhập `https://www.google.com` $\to$ Nhấn **Scan URL**.
   - **Kết quả thực tế từ mô hình**: `Benign`, `P(Phishing) ≈ 1.78%`, `Risk Level: Low`.
2. Nhập `https://google.com` và `https://www.google.com/` $\to$ Nhấn **Scan URL**.
   - **Điểm nhấn khoa học**: Cả 3 biến thể cho **cùng xác suất `1.78%`** nhờ chuẩn hóa RFC 3986 & canonical `www.` (ADR-006), tránh lỗi học vẹt thiên lệch của PhiUSIIL.

### Kịch bản 2 — Phát hiện URL phishing & Giải thích SHAP cục bộ (Tab 1 + Tab 2: Threat Analysis)
1. Nhập `http://paypal-verify-login.xyz/account/update` $\to$ Nhấn **Scan URL**.
   - **Kết quả thực tế**: `Phishing`, `P(Phishing) ≈ 99.98%`, `Risk Level: High`.
2. Thử thêm `http://192.168.1.50:8080/login?redirect=http://evil.tk` và `https://xn--pypal-4ve.com/login/verify`.
3. Chuyển sang **Tab 2 — Threat Analysis**:
   - Chỉ vào biểu đồ **Local Feature Contribution (SHAP TreeExplainer)**: giải thích rõ từng đặc trưng đã đẩy điểm dự đoán tăng/giảm như thế nào cho *chính URL này* (khác với Global Feature Importance).
   - Chỉ vào **Notable Structural Signals** (IP host, custom port, redirect pattern, suspicious TLD, Punycode IDN, keywords) và bảng **27 Extracted URL-Only Features**.
   - Nhấn mạnh nguyên tắc khoa học: *đóng góp cao thể hiện tương quan học máy, không phải chứng minh nguyên nhân tuyệt đối*.

### Kịch bản 3 — Kiểm chứng bảo mật đầu vào (Tab 1: URL Scanner)
Thử nhập một đầu vào độc hại:
- `javascript:alert(1)` $\to$ Hệ thống từ chối ngay (`400 INVALID_URL`, *"Disallowed URL scheme 'javascript' is not permitted"*).
- `file:///etc/passwd` $\to$ Từ chối ngay (`400 INVALID_URL`).
- Nhấn mạnh: Hệ thống **không bao giờ mở hay gửi HTTP request** tới URL người dùng nhập, không gọi shell, không lộ stack trace.

### Kịch bản 4 — Dashboard đánh giá mô hình thực nghiệm (Tab 3: Model Performance)
Chuyển sang **Tab 3 — Model Performance**:
- Trình bày bảng so sánh 4 thuật toán trên **Independent Test Set** (`35,165` URL, `20,660` tên miền hoàn toàn mới chưa từng gặp khi huấn luyện).
- Chỉ vào các biểu đồ thật sinh từ thực nghiệm: Confusion Matrices (2×2), ROC & PR Curves, Calibration Curves (Reliability Diagram), Global Feature Importance (Permutation + SHAP) và **Artifact Ablation Study**.
- Trình bày phân tích **False Positives** (`650` mẫu — 94.8% do subdomain hợp lệ như `*.service.gov.uk`) và **False Negatives** (`128` mẫu — 100% không có từ khóa, 64.8% là tên miền HTTPS sạch như `amaz0nn.asia`).

### Kịch bản 5 — Lịch sử quét & Truy xuất lại giải thích (Tab 4: Scan History)
Chuyển sang **Tab 4 — Scan History**:
- Cho thấy toàn bộ URL vừa quét đã được lưu bền vững vào SQLite (`artifacts/scan_history.db`).
- Thử lọc theo `Prediction = Phishing`, `Risk Level = High`, hoặc tìm chuỗi `paypal`.
- Chọn một bản ghi cũ và bấm **Load Selected Scan into Threat Analysis** để xem lại chi tiết giải thích.

---

## 3. Bộ câu hỏi phản biện thường gặp từ giảng viên & Cách trả lời chuẩn xác

1. **Hỏi: Tại sao không dùng các đặc trưng có sẵn trong PhiUSIIL (54 cột) để đạt 99.99%?**
   - *Trả lời*: Trong 54 cột gốc có ~30 cột yêu cầu tải HTML/DOM website (vi phạm phạm vi URL-only không crawling) và 3 cột rò rỉ nhãn toàn tập (đặc biệt `URLSimilarityIndex == 100` ở đúng 100.00% mẫu Benign gốc). Việc tự trích xuất 27 đặc trưng URL-only đảm bảo tính trung thực khoa học và nhất quán training–inference.

2. **Hỏi: Tại sao lại chọn Decision Tree thay vì Random Forest?**
   - *Trả lời*: Chọn mô hình hoàn toàn dựa trên tập Validation độc lập (không nhìn Test). Trên Validation, Decision Tree điều chuẩn (`max_depth=8, min_samples_leaf=20`) kết hợp Isotonic CV Calibration đạt F1 cao hơn Random Forest (`0.9691` vs `0.9672`), tốc độ nhanh hơn 6 lần (`5.84 ms` vs `35.16 ms`), và trên tập Test độc lập vẫn hòa Random Forest ở F1 (`0.9744`) trong khi có Recall nhỉnh hơn (`0.9914` vs `0.9912`) và nhanh hơn 6.3 lần (`6.75 ms` vs `42.39 ms`).

3. **Hỏi: Nếu tôi nhập `https://github.com/scikit-learn/scikit-learn` thì hệ thống dự đoán thế nào và tại sao?**
   - *Trả lời thẳng thắn (trung thực khoa học)*: Mô hình sẽ cảnh báo xác suất Phishing cao. Nguyên nhân đã được định lượng rõ trong M2 & M5: toàn bộ 134,850 URL Benign trong dataset PhiUSIIL gốc đều là trang chủ gốc (`path == ""`), không chứa bất kỳ URL hợp lệ nào có sub-path. Do đó đây là bài học kinh điển về *dataset collection bias / distribution shift*, được phân tích định lượng qua thí nghiệm Ablation Study (`23` đặc trưng lexical/domain-only vẫn đạt `0.9335 F1 / 0.9904 ROC-AUC`) và đặt làm hướng phát triển ưu tiên số 1 (bổ sung dữ liệu benign có đường dẫn đầy đủ đã xác minh).

4. **Hỏi: Làm sao chắc chắn không bị rò rỉ dữ liệu giữa Train và Test?**
   - *Trả lời*: Ba cơ chế độc lập: (i) khử trùng lặp cả URL gốc lẫn URL chuẩn hóa trước khi chia; (ii) chia Train/Val/Test và 5-fold CV theo nhóm `registered_domain` (`tldextract` offline) với kiểm chứng tự động `0` URL overlap và `0` registered-domain overlap (tránh tình trạng cùng hosting phishing như `web.app` hay `firebaseapp.com` xuất hiện cả trong Train và Test); (iii) toàn bộ `StandardScaler` và `CalibratedClassifierCV` chỉ fit bên trong fold Train.
