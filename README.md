# INT1405 · Chương 09 — Secure RPC & KDC Authentication Proxy Simulator

[Bài tập lý thuyết](BTLec9/Lect9_BTLyThuyet.docx) · [Mã nguồn](BTLec9/Lab9/) · [Lab Report](BTLec9/reports/Lecture09_Lab_Report.docx) · [Hướng dẫn chi tiết](BTLec9/README.md) · [Vết demo](BTLec9/verification/demo.log) · [Ảnh chạy](BTLec9/verification/powershell.png)

## A. Thông tin học phần và sinh viên

| Nội dung | Thông tin |
|---|---|
| Trường | Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh |
| Khoa | Công nghệ Thông tin 2 |
| Học phần | INT1405 Hệ thống Phân tán |
| Học kỳ và nhóm lớp | Học kỳ 1, năm học 2026–2027 · Nhóm 2 |
| Họ và tên | Lương Thị Như Huỳnh |
| Mã sinh viên | N23DCCN096 |
| Email trường | n23dccn096@student.ptithcm.edu.vn |

## B. Bài tập chương 09

Thiết lập phiên giữa Client và Server_Bob qua trung tâm phân phối khóa KDC. Kiểm tra quy trình cấp ticket, bảo vệ nội dung Read và Write, từ chối yêu cầu phát lại và giới hạn thao tác theo danh tính.

### Yêu cầu được giao

> 3 socket processes (KDC Daemon, Client, Secure Server) using Needham-Schroeder tickets, AES-CBC, HMAC-SHA256, and Nonces.

> 3-process simulator code, encrypted/authenticated RPC trace log, security report.

**Công nghệ theo đề** — Python, Java, or Go (Sockets + Crypto).

Client ↔ KDC cấp ticket      Client ↔ Resource Server. demo.py là tiến trình Client, khởi chạy kdc_server.py và resource_server.py trên hai cổng TCP. protocol.py đóng khung JSON. KDC và máy chủ tài nguyên dùng hai cơ sở dữ liệu SQLite riêng. Cấu hình mẫu cấp quyền đọc ghi cho alice và chỉ đọc cho reader.

KDC sinh khóa phiên và ticket. Kênh RPC kiểm tra HMAC-SHA256 trước khi giải mã AES-CBC. Nonce xin ticket và bộ đôi nonce, request ID của RPC thuộc hai kho SQLite riêng. Demo tự tạo cấu hình tạm.

### Cài đặt trên Windows

Dùng Python 3.11 trở lên và PowerShell. Các lệnh đã được thử với Python 3.14.3. Cài các gói từ requirements.txt trong môi trường ảo riêng.

Tải mã nguồn bằng Git và chuyển vào thư mục gốc của repo. Nếu đã giải nén mã nguồn, mở PowerShell tại thư mục chứa README này và bỏ qua khối đầu.

~~~powershell
git clone https://github.com/moseking/int1405-lab-09.git
Set-Location .\int1405-lab-09
~~~

Từ thư mục gốc của repo, chạy lần lượt các khối sau trong cùng cửa sổ PowerShell.

~~~powershell
Set-Location -LiteralPath .\BTLec9\Lab9
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
~~~

### Chạy chương trình

~~~powershell
.\.venv\Scripts\python.exe -B demo.py
~~~

### Chạy demo trên PowerShell

Trong phiên PowerShell ở ảnh dưới, `python` trỏ tới trình thông dịch của môi trường ảo. Các lệnh phía trên dùng đường dẫn đầy đủ tới trình thông dịch này.

![Cấp ticket, từ chối phát lại và kiểm tra quyền ghi trên PowerShell](BTLec9/verification/powershell.png)

Client nhận ticket, gửi RPC và thử phát lại cùng bản mã. Máy chủ từ chối lần lặp và phân biệt quyền đọc với quyền ghi.

### Kiểm thử

~~~powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
~~~

Bộ kiểm thử có **89/89 ca đạt**. [Nhật ký kiểm thử](BTLec9/verification/tests.log)

### Tiêu chí và minh chứng

| Tiêu chí | Trọng số | Yêu cầu của đề | Bằng chứng |
|---|---:|---|---|
| KDC Handshake & Ticket Generation | 35% | Implements Needham-Schroeder ticket granting sequence and session key K_AB. | KDC cấp ticket 300 giây. Client chuyển ticket và hoàn thành thử thách trước khi gọi RPC. |
| AES Encryption & HMAC Channel Security | 30% | Encrypts RPC payloads with AES-CBC and attaches HMAC-SHA256 integrity tags. | Ghi Balance = 500 thành công. Test kiểm tra HMAC sai bị loại trước giải mã. |
| Nonce Replay Mitigation | 25% | Enforces nonce verification to detect and reject replayed RPC packets. | Cùng bản mã trả replay. Yêu cầu KDC trùng bị đóng kết nối. Có test lưu trạng thái qua restart. |
| Documentation & Code Structure | 10% | Clean modular cryptographic code and security design report. | Ba PID. reader đọc được 500, ghi 900 bị từ chối và giá trị vẫn là 500. |

### Giới hạn

Chống phát lại sau khởi động lại phụ thuộc vào đúng tệp SQLite, đồng hồ và hạn hiệu lực. Demo tạo kho mới mỗi lần. Mô hình dùng khóa cấp trước trên loopback và chưa có forward secrecy cho phiên.
