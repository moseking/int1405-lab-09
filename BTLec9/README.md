# Lecture 09 – Secure RPC và KDC

**Midterm · Lab 09**

[Thuyết minh theo rubric](reports/Lecture09_Thuyet_Minh_Lab.docx) · [Vết chạy](verification/demo.log) · [Ảnh log](verification/trace.png)

Thiết lập phiên giữa Client và Server_Bob qua trung tâm phân phối khóa KDC. Kiểm tra quy trình cấp ticket, bảo vệ nội dung Read và Write, từ chối yêu cầu phát lại và giới hạn thao tác theo danh tính.

Client ↔ KDC cấp ticket      Client ↔ Resource Server. demo.py là tiến trình Client, khởi chạy kdc_server.py và resource_server.py trên hai cổng TCP. protocol.py đóng khung JSON. KDC và máy chủ tài nguyên dùng hai cơ sở dữ liệu SQLite riêng. Cấu hình mẫu cấp quyền đọc ghi cho alice và chỉ đọc cho reader.

[Hướng dẫn từng tiến trình](Lab9/README.md). Demo tạo cấu hình tạm. Hai dòng AES-CBC có cùng mã nhận diện gói là hai lượt gửi cùng bản mã. Mã rút gọn chỉ để đối chiếu log. HMAC-SHA256 xác thực toàn vẹn trong giao thức.

## Chạy nhanh và kiểm tra

Mở PowerShell mới tại thư mục BTLec9. Dùng Python 3.11 trở lên. Hai lệnh tạo môi trường và cài gói chỉ cần chạy lần đầu.

~~~powershell
Set-Location .\Lab9
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -B demo.py
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
~~~

**Kết quả đã kiểm tra** trên Windows 11 với Python 3.12.16 là 89/89 ca đạt. Xem [kiểm thử](verification/tests.log).

- **Bắt tay (35%)** — KDC cấp ticket 300 giây. Client chuyển ticket và hoàn thành thử thách trước khi gọi RPC.
- **Kênh RPC (30%)** — Ghi Balance = 500 thành công. Test kiểm tra HMAC sai bị loại trước giải mã.
- **Chống lặp (25%)** — Cùng bản mã trả replay. Yêu cầu KDC trùng bị đóng kết nối. Có test lưu trạng thái qua restart.
- **Cấu trúc (10%)** — Ba PID. reader đọc được 500, ghi 900 bị từ chối và giá trị vẫn là 500.

## Giới hạn của demo

Chống phát lại sau khởi động lại phụ thuộc vào đúng tệp SQLite, đồng hồ và hạn hiệu lực. Demo tạo kho mới mỗi lần. Mô hình dùng khóa cấp trước trên loopback và chưa có forward secrecy cho phiên.

Các ví dụ bên dưới dùng cửa sổ PowerShell mới tại thư mục được chỉ định. Thư mục verification lưu lần chạy theo bảng chấm. Các log cũ được giữ để đối chiếu.

[Hướng dẫn Lab 9](Lab9/README.md) trình bày kiến trúc, cách tạo môi trường, chạy demo, chạy ba tiến trình TCP và kiểm thử trong Windows PowerShell. Mở PowerShell tại Lab9 trước khi chạy các lệnh. Demo tự động dùng khóa tạm và chạy độc lập với cấu hình thủ công.

- [Lý thuyết](Lecture09_LyThuyet.docx) có câu hỏi PKI và các ví dụ tính toán.
- [Bốn bài tính](Lect9_BTLyThuyet.docx) tách riêng bài tập ở slide 37–38.
- [Thuyết minh Lab](reports/Lecture09_Thuyet_Minh_Lab.docx) đối chiếu bốn tiêu chí với [kết quả chạy](Lab9/logs/) và [ảnh chụp](Lab9/screenshots/).
