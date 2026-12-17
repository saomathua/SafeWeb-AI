# DEMO & DEFENSE PRESENTATION GUIDE — SafeWeb AI

Khi trình bày dữ liệu, mở [biểu đồ phân bố](DATASET.md). Phishing chiếm 46,31% mẫu train và 50,06% tổng trọng số. Chỉ 23.821 mẫu phishing HTTPS từ hai nguồn đầu được tăng trọng số. [Báo cáo](../reports/experiment_report.md) nêu giới hạn khi so sánh các phiên bản.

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

Nếu dùng Docker, chạy `docker compose up -d --build --wait` thay cho hai terminal. Mở http://127.0.0.1:8501 và mở **Trạng thái hệ thống** để kiểm tra Random Forest 1.1.0-rc11 và 10 mô hình sẵn sàng. Vào **Tùy chọn nâng cao** để đổi mô hình. Bật lưu ngay dưới các ví dụ ở tab Quét URL. Menu ⋮ ở góc phải cho phép chọn Light, Dark hoặc System.

## 2. Kịch bản trình diễn

Để đối chiếu công bằng, mở Tùy chọn nâng cao, chọn một thuật toán RC11 rồi quét. Bấm **So sánh 4 mô hình RC11** và xem [bảng kết quả](EXPERIMENT_RC11.md). Chọn lại **Random Forest · Mặc định** trước các bước sau.

1. Quét `https://example.com/about`. RC11 cho điểm 20,47%, dưới ngưỡng 34%. Mở **Hiệu năng → Chế độ nghiên cứu nâng cao**, nhập cùng URL, giữ bốn mô hình gốc được chọn sẵn và bấm **Chạy đối chiếu**. Decision Tree 1.0.0 cho điểm 99,98%. Hai mô hình đã học trên các tập dữ liệu khác nhau.
2. Gõ thử một URL rồi bấm **Giả mạo PayPal** và **Phân tích URL**. Xác nhận địa chỉ đã kiểm tra khớp chuỗi ví dụ `http://paypal-verify-login.xyz/account/update` trong ứng dụng. RC11 cho điểm 99,47%. Bấm **Xem phân tích** để xem 8 đóng góp lớn nhất và 35 đặc trưng. SHAP giải thích tương quan mô hình đã học.
3. Thử `https://docs.python.org/3/library/index.html`. RC11 cho điểm 0,50%, RC5 trong **Chế độ nghiên cứu nâng cao** cảnh báo nhầm ở 74,40%. Tải PDF để xem ngưỡng và biểu đồ. Giải thích vì sao điểm cao không đủ để kết luận một website lừa đảo.
4. Trong tab hiệu năng, đổi giữa EdgePhish và PhiUSIIL. Chọn F1, Recall hoặc Tỷ lệ báo nhầm rồi rê chuột vào từng cột để so sánh. Bảng bốn thuật toán và các biểu đồ tĩnh bên dưới thuộc 1.0.0.
5. Quét lại một URL mẫu với tùy chọn lưu tên miền. Mở lịch sử và xem chi tiết. Tính năng xóa từng dòng có bước xác nhận. Không dùng URL chứa dữ liệu cá nhân khi trình diễn.
6. Mở tab Quét CSV, tải tệp mẫu rồi chọn tệp để quét hai dòng. Kiểm tra CSV đầu ra và đối chiếu với quét đơn.

## 3. Bộ câu hỏi phản biện thường gặp từ giảng viên & Cách trả lời chuẩn xác

1. **Hỏi: Tại sao không dùng các đặc trưng có sẵn trong PhiUSIIL (54 cột) để đạt 99.99%?**
   - *Trả lời*: Trong 54 cột gốc có ~30 cột yêu cầu tải HTML/DOM website (vi phạm phạm vi URL-only không crawling) và 3 cột rò rỉ nhãn toàn tập (đặc biệt `URLSimilarityIndex == 100` ở đúng 100.00% mẫu Benign gốc). Việc tự trích xuất 35 đặc trưng URL-only đảm bảo tính trung thực khoa học và nhất quán training–inference.

2. **Vì sao đổi mô hình mặc định?**

   Decision Tree 1.0.0 đạt F1 cao trên PhiUSIIL nhưng báo nhầm 99,62% URL hợp lệ trên EdgePhish. RC11 dùng ba nguồn, giảm báo nhầm trên EdgePhish và tăng phát hiện phishing HTTPS so với RC5. Tổng số bỏ sót EdgePhish tăng. [Báo cáo RC11](EXPERIMENT_RC11.md) ghi lại tiêu chí và giới hạn.

3. **Đã đánh giá độc lập theo thời gian chưa?**

   Train, validation và test cũ được tách theo miền nhưng đã được xem lại qua nhiều phiên bản. Sau khi đóng băng RC11 (13/12/2026), dự án đã bổ sung [tập kiểm định mù 12/2026](EXPERIMENT_GROUP4.md) gồm **800 URL thuộc 800 tên miền mới hoàn toàn** (`0` trùng với 494.324 miền cũ), gồm cả 200 URL hợp lệ đường dẫn sâu và 304 phishing HTTPS. Trên tập mù này, Random Forest RC11 dẫn đầu 6 mô hình với F1 **81,49%**, MCC **0,6575** (giảm báo nhầm trên benign đường dẫn sâu từ 100% ở bản 1.0.0 xuống 13,50%), đồng thời vẫn thẳng thắn ghi nhận còn bỏ sót 29,93% phishing HTTPS mới như giới hạn bản chất của URL-only.

4. **Trọng số `2,5×` trên phishing HTTPS có thực sự mang lại khác biệt không?**

   Đã chạy [thực nghiệm đối chiếu có kiểm soát](EXPERIMENT_GROUP4.md) giữ nguyên toàn bộ dữ liệu, chia miền, `seed=42`, cấu hình cây và quy tắc chọn ngưỡng giữa 3 phương án (`uniform 1.0`, `class_weight="balanced"`, `RC11 2.5×`). Trọng số RC11 nhỉnh hơn về Pooled MCC (`0,7787` vs `0,7773`/`0,7747`), EdgePhish HTTPS Recall (`88,93%`) và Blind 12/2026 MCC (`0,6575`), nhưng mức chênh khá hẹp — chứng minh phần lớn hiệu quả đến từ dữ liệu đa nguồn và 35 đặc trưng.
