# Kiến trúc SafeWeb AI 1.1.0-rc11

[Thực nghiệm RC11 · 13/12/2026](EXPERIMENT_RC11.md) bổ sung bốn mô hình cùng 35 đặc trưng. Tab Quét URL có bốn mô hình RC11. Sáu mô hình cũ nằm trong Hiệu năng → Chế độ nghiên cứu nâng cao. Random Forest RC11 là mặc định cho quét đơn và quét CSV.

## Luồng quét

```text
Streamlit (8501) → FastAPI (8000) → kiểm tra và chuẩn hóa URL
                                      ↓
                             trích xuất đặc trưng
                                      ↓
                             mô hình → điểm → ngưỡng
                                      ↓
                  quét đơn → SHAP → phản hồi → PDF tại UI
                  quét lô  → kết quả theo dòng → CSV tại UI
```

Năm tab gồm Quét URL, Phân tích, Hiệu năng, Lịch sử và Quét CSV. Tệp CSV UTF-8 có cột `url`, tối đa 2 MB và 500 dòng dữ liệu. UI gửi JSON cho API. Quét đơn có tùy chọn ghi SQLite. Khi suy luận, bộ phân tích chỉ đọc chuỗi URL và danh sách hậu tố đóng gói sẵn.

## Lựa chọn mô hình

| model_key | Phiên bản | Đặc trưng | Ngưỡng |
|---|---|---:|---|
| forest_rc11, bỏ qua model_key hoặc gửi null | 1.1.0-rc11 | 35 | HTTPS có đường dẫn 0,34, còn lại 0,51 |
| tree_rc11 | 1.1.0-rc11 | 35 | 0,30 |
| lr_rc11 | 1.1.0-rc11 | 35 | HTTPS có đường dẫn 0,30, còn lại 0,46 |
| svm_rc11 | 1.1.0-rc11 | 35 | HTTPS có đường dẫn 0,30, còn lại 0,41 |
| forest_rc10 | 1.1.0-rc10 | 35 | 0,34 khi HTTPS có đường dẫn sau chuẩn hóa, còn lại 0,51 |
| forest_rc5 | 1.1.0-rc5 | 27 | 0,43 |
| decision_tree, random_forest, logistic_regression, svm | 1.0.0 | 27 | 0,50 |

API chỉ định DEMO_MODEL_PATH trong [config.py](../src/utils/config.py). PhishingPredictor() cũng dùng experiments/1.1.0-rc11/forest_rc11/model.joblib. Chỉ định BEST_MODEL_PATH để nạp Decision Tree 1.0.0. Quét lô luôn dùng mặc định, độc lập với lựa chọn khi quét đơn. Xem [phương pháp](METHODOLOGY.md) để phân biệt ngưỡng, mức rủi ro và điểm SHAP.

## Hợp đồng FastAPI

Xem [schema](../api/schemas.py), [xử lý yêu cầu](../api/main.py) hoặc Swagger tại `http://127.0.0.1:8000/docs`. Mọi đường dẫn dưới đây có tiền tố `/api/v1`.

| Phương thức và đường dẫn | Hành vi |
|---|---|
| POST /scan | Nhận `{"url":"https://example.com/about"}` và tùy chọn `model_key`, `save_history`, `save_full_url`, `include_explanation` (mặc định `true`; đặt `false` để bỏ qua bước giải thích khi chỉ so sánh điểm số, luôn tính giải thích nếu `save_history=true`). Trả URL chuẩn hóa, nhãn, điểm, trạng thái hiệu chỉnh, `decision_threshold`, `risk_level`, phiên bản, đặc trưng và giải thích. `scan_id` là `null` khi không lưu. |
| POST /scan/batch | Nhận `{"urls":["https://example.com","invalid url"]}` với 1–500 chuỗi. Trả kết quả đúng thứ tự, lỗi INVALID_URL theo dòng. Dùng decision_threshold từng dòng thay vì suy ra từ default_threshold. Không SHAP hay ghi lịch sử. |
| GET /history | Phân trang bằng limit và offset, lọc bằng label, risk_level, search |
| DELETE /history/{scan_id} | Xóa một bản ghi |
| DELETE /history?confirm=DELETE | Xóa toàn bộ kể cả bản ghi ngoài bộ lọc |
| GET /models | active_model cho biết mô hình triển khai. Bảng bốn thuật toán, độ quan trọng toàn cục, ablation và phân tích lỗi thuộc 1.0.0. |
| GET /health | Kiểm tra trạng thái mô hình và SQLite |

## Lưu trữ

[database.py](../api/database.py) dùng `artifacts/scan_history.db` hoặc đường dẫn SAFEWEB_DB_PATH. Docker Compose gắn volume tại `/app/state`. Mặc định không ghi lượt quét. Khi bật lưu, cả url và canonical_url chỉ chứa miền đăng ký trừ khi bật thêm save_full_url. Bản ghi còn chứa đặc trưng, kết quả, giải thích, thời gian và thông tin mô hình.

Bản ghi mới có hạn 30 ngày. Dọn khi khởi động API, đọc danh sách hoặc ghi lịch sử. Bản ghi cũ chưa có hạn cần xóa thủ công. Xem [bảo mật](SECURITY.md) và [kịch bản demo](DEMO_GUIDE.md).
