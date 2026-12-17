# SECURITY REVIEW & THREAT MODEL — SafeWeb AI

**RC11 dùng cho máy cá nhân.** Lịch sử dùng chung, chưa có xác thực. Chỉ mở cổng trên loopback. [Cơ chế lưu và xóa](ARCHITECTURE.md#lưu-trữ) áp dụng cho quét đơn. Mặc định tắt lưu. Khi lưu đầy đủ, URL có thể chứa thông tin cá nhân hoặc token. Ngay cả miền và đặc trưng cũng có thể nhạy cảm.

Quét lô không ghi SQLite. CSV tải xuống chứa URL gốc, PDF chỉ hiển thị hostname của URL. Xóa lịch sử không xóa tệp đã tải hoặc bản sao lưu. Lệnh chuẩn bị dataset có thể cần mạng. Suy luận không truy cập trang đích.

Tài liệu này ghi nhận kết quả thiết kế và rà soát bảo mật ứng dụng SafeWeb AI theo các yêu cầu bắt buộc tại Phần 10 của đặc tả đồ án.

---

## 1. Mô hình mối đe dọa (Threat Model)

SafeWeb AI tiếp nhận trực tiếp **chuỗi URL không đáng tin cậy** từ người dùng (có thể chính là URL phishing độc hại, payload tấn công SSRF, Command Injection, XSS, SQL Injection, Path Traversal hoặc Denial-of-Service qua chuỗi quá dài/Unicode lỗi). Do đó ứng dụng được thiết kế theo nguyên tắc **Zero Execution & Zero Outbound Network Touch** đối với URL đầu vào.

---

## 2. Bảng đối chiếu kiểm soát bảo mật (Part 10 Audit Checklist)

| # | Yêu cầu bảo mật (Phần 10) | Cơ chế triển khai thực tế | Bằng chứng kiểm thử | Trạng thái |
| :-: | :--- | :--- | :--- | :---: |
| 1 | **Validate URL đầu vào** | Kiểm tra 2 tầng: Pydantic `ScanRequest` tại FastAPI và `validate_url()` trong `src/features/url_parser.py`. Chỉ chấp nhận scheme `http`/`https` hoặc URL không có scheme hợp lệ; từ chối `javascript:`, `data:`, `file:`, `vbscript:`, `ftp:`, ký tự điều khiển (`\r`, `\n`, `\x00`), khoảng trắng, cổng ngoài `[1, 65535]`, nhãn tên miền lỗi. | `tests/test_url_parser.py` (33 cases), `tests/test_api.py` (9 invalid payloads) | **PASS** |
| 2 | **Giới hạn độ dài đầu vào** | `MIN_URL_LENGTH = 4`, `MAX_URL_LENGTH = 2048` (`src/utils/config.py`), áp dụng tại cả Pydantic, `validate_url()` và `st.text_input(max_chars=2048)`. | `test_invalid_or_dangerous_urls_rejected`, `test_scan_endpoint_rejects_invalid_and_unsafe_urls` | **PASS** |
| 3 | **Xử lý Unicode / IDN / Punycode an toàn** | Mã hóa IDNA theo từng nhãn trong khối `try/except UnicodeError` (`_to_punycode_hostname()`), ghi nhận cờ `has_punycode` cho cả non-ASCII lẫn `xn--`. | `test_unicode_and_punycode_idn`, `test_ip_and_punycode_features`, `test_scan_endpoint_diverse_valid_urls` | **PASS** |
| 4 | **Không thực thi URL** | URL chỉ được xử lý như chuỗi văn bản tĩnh qua `urllib.parse.urlsplit` và toán tử chuỗi/regex tuyến tính (không dùng regex backtracking nguy hiểm). | `test_static_codebase_security_audit` (AST check cấm `eval`, `exec`, `subprocess`, `os.system`) | **PASS** |
| 5 | **Không tự động truy cập URL (Zero SSRF / Zero Crawling)** | Không tồn tại chức năng crawling/HTTP fetch trong runtime. `tldextract` khóa cứng chế độ offline (`suffix_list_urls=(), cache_dir=False`). | `test_zero_outbound_network_calls_during_prediction` (monkeypatch `socket.create_connection`, `socket.getaddrinfo`, `urllib.request.urlopen` để ném lỗi nếu có bất kỳ kết nối mạng nào -> PASS) | **PASS** |
| 6 | **Không sử dụng shell xử lý URL** | Tuyệt đối không gọi `subprocess`, `os.system`, `os.popen` hay `shell=True` trong toàn bộ runtime codebase (`src/features`, `src/models`, `api`, `frontend`). | `test_static_codebase_security_audit` (AST audit toàn bộ file `.py` runtime) | **PASS** |
| 7 | **Không để đầu vào ảnh hưởng đường dẫn file (Anti Path Traversal)** | URL đầu vào không bao giờ được nối vào đường dẫn file hay dùng làm tên file. Mọi đường dẫn artifact/DB lấy từ hằng số cố định trong `src/utils/config.py`. | `test_path_traversal_and_xss_payload_urls_handled_safely` (`http://example.com/../../../../etc/passwd`) | **PASS** |
| 8 | Hiển thị đầu vào | Dùng widget Streamlit và escape dữ liệu động trước khi đưa vào HTML tùy chỉnh qua st.html. | frontend/app.py, frontend/presentation.py | Rà soát mã |
| 9 | SQLite | Truy vấn tham số hóa, lưu theo tùy chọn và dọn dữ liệu hết hạn. | api/database.py | Rà soát mã |
| 10 | **Kiểm soát lỗi API & Không lộ stack trace / đường dẫn nội bộ** | Exception handler tập trung trong `api/main.py` ánh xạ lỗi sang JSON chuẩn hóa (`400 INVALID_URL`, `503 MODEL_UNAVAILABLE`, `500 STORAGE_ERROR`, `500 INTERNAL_ERROR`); ghi log chi tiết chỉ ở phía server. | `test_missing_model_returns_503_without_leaking_paths`, `test_database_failure_returns_sanitized_500`, `test_scan_endpoint_rejects_invalid_and_unsafe_urls` | **PASS** |
| 11 | **HTTP Security Headers** | Middleware FastAPI gắn `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. | `test_health_endpoint_ok_and_security_headers` | **PASS** |

---

## 3. Rủi ro còn tồn đọng & Khuyến nghị khi triển khai ngoài môi trường học thuật

1. **Giới hạn phạm vi triển khai cục bộ**: Hệ thống hiện phục vụ trên `127.0.0.1` cho mục đích nghiên cứu/đồ án; nếu đưa lên môi trường public Internet cần bổ sung Reverse Proxy (HTTPS/TLS), Rate Limiting (`slowapi`/Nginx) và Authentication cho endpoint lịch sử.
2. **Rủi ro né tránh đối kháng (Adversarial Evasion)**: Như đã chứng minh tại phân tích False Negative (M5), kẻ tấn công sử dụng tên miền HTTPS sạch mới đăng ký không chứa từ khóa hay subdomain (VD: `amaz0nn.asia`, `qatarpostalservice.net`) có thể né bộ phân loại URL-only. Đây là giới hạn bản chất của phương pháp URL-only và cần kết hợp tín hiệu ngoại vi (WHOIS domain age, Certificate Transparency, threat feeds) trong các phiên bản sản xuất thực tế.
3. **Tệp mô hình**. API đối chiếu SHA-256 của `experiments/1.1.0-rc11/forest_rc11/model.joblib` với `tuned.json` trước khi nạp. Chỉ dùng nguồn tin cậy vì người thay được cả tệp và báo cáo có thể làm mất tác dụng của kiểm tra này.
