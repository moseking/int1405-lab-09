# Lab 09 — Secure RPC & KDC Authentication Proxy Simulator

Bài thực hành INT1405 theo trang 45–46 của PDF Lecture 09. KDC, Client và Resource Server là ba tiến trình Python độc lập. KDC và Resource Server lắng nghe TCP trên 127.0.0.1. Client dùng ticket do KDC cấp để mở kênh RPC với Resource Server.

## Cấu trúc thư mục

~~~text
BTLec9/
├── README.md
├── Lect9_BTLyThuyet.docx
├── reports/Lecture09_Thuyet_Minh_Lab.docx
├── Lecture09_LyThuyet.docx
└── Lab9/
    ├── kdc_server.py
    ├── resource_server.py
    ├── client.py
    ├── config.py
    ├── crypto_utils.py
    ├── protocol.py
    ├── requirements.txt
    ├── .gitignore
    ├── README.md
    ├── demo.py
    ├── logs/
    ├── screenshots/
    └── tests/
        ├── test_crypto.py
        ├── test_kdc.py
        ├── test_replay.py
        ├── test_secure_rpc.py
        └── test_integration.py
~~~

## Cài đặt và tạo cấu hình trên Windows 11

Mở PowerShell tại thư mục chứa file này. Cài Python 3.10 trở lên và dùng môi trường ảo riêng cho Lab 09.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe config.py init
~~~

Chạy lệnh khởi tạo một lần. config.py tạo thư mục .lab9 và cấu hình riêng cho KDC, Resource Server, alice và reader. Các khóa đối xứng được sinh ngẫu nhiên và lưu trong tệp JSON cục bộ. Mẫu .gitignore loại trừ thư mục .lab9. Kiểm soát quyền truy cập thư mục bằng quyền tệp Windows. Khi khởi động, mỗi daemon tự tạo tệp SQLite của mình nếu tệp chưa tồn tại. KDC mặc định dùng .lab9/kdc.sqlite3 và Resource Server dùng .lab9/resource.sqlite3. Giữ đúng tệp của mỗi daemon khi khởi động lại.

Để luân chuyển toàn bộ khóa, dừng hai daemon và chạy config.py init --dir với một thư mục mới ngoài kho mã nguồn, hoặc thêm thư mục tùy chỉnh vào .gitignore. Chạy mỗi tiến trình với --config trỏ đến cấu hình cùng đợt cấp khóa. Khi đặt tệp SQLite trong thư mục mới, truyền --db riêng cho từng daemon vì giá trị mặc định được tính từ thư mục làm việc. config.py từ chối ghi vào thư mục đã tồn tại để tránh ghi đè cấu hình đang sử dụng.

## Demo tự động và minh chứng

Trong Lab9, chạy lệnh sau khi cài thư viện. Demo tự tạo khóa và hai DB trong thư mục tạm, chọn hai cổng trống, chạy hai daemon cùng tiến trình Client và dọn dữ liệu khi kết thúc. Không cần tạo .lab9 cho lệnh này.

~~~powershell
.\.venv\Scripts\python.exe -B demo.py
~~~

Trong logs/, demo.log ghi giao dịch, unit-tests.log và integration-tests.log ghi từng ca kiểm thử. Ảnh chụp các đoạn log thật nằm trong screenshots/ gồm kdc-ticket.png, secure-rpc.png, replay-protection.png và test-results.png. Log của hai daemon được in khi kết thúc nên thứ tự các nhóm dòng không phải thứ tự thời gian toàn cục.

## Chạy từng tiến trình

Mở ba cửa sổ PowerShell tại thư mục Lab9. Chờ cả hai daemon in dòng listening trước khi chạy Client.

1. Cửa sổ 1, KDC trên cổng 9091.

   ~~~powershell
   .\.venv\Scripts\python.exe kdc_server.py
   ~~~

   Lệnh dưới đây là cách chạy thay thế với đường dẫn SQLite tường minh. Nếu chọn đường dẫn khác, tạo thư mục cha trước, dùng tệp riêng cho KDC và giữ đường dẫn đó ở các lần khởi động sau.

   ~~~powershell
   .\.venv\Scripts\python.exe kdc_server.py --db .lab9\kdc.sqlite3
   ~~~

2. Cửa sổ 2, Resource Server trên cổng 9092.

   ~~~powershell
   .\.venv\Scripts\python.exe resource_server.py
   ~~~

3. Cửa sổ 3, Client ghi giá trị số nguyên 500 và đọc lại bằng tài khoản reader.

   ~~~powershell
   .\.venv\Scripts\python.exe client.py write Balance 500 --integer
   .\.venv\Scripts\python.exe client.py --config .lab9\reader.json read Balance
   .\.venv\Scripts\python.exe client.py --config .lab9\reader.json write Balance 900 --integer
   .\.venv\Scripts\python.exe client.py read Balance
   ~~~

   Hai lệnh đầu và lệnh cuối trả về {"ok": true, "value": 500}. Lệnh ghi của reader trả về {"ok": false, "error": "forbidden"} và exit code 1. Hai daemon ghi trạng thái cấp ticket, xác thực challenge và xử lý RPC. Session key và khóa dài hạn chỉ được dùng nội bộ, không xuất hiện trong log. Nhấn Ctrl+C tại từng daemon để dừng.

Khi cổng mặc định đang được sử dụng, đặt --port cho daemon và truyền cổng khớp qua --kdc-port hoặc --resource-port của Client. Giá trị Write mặc định là chuỗi UTF-8 tối đa 4.096 byte. Tùy chọn --integer gửi số nguyên có dấu 64 bit. Tên khóa dài tối đa 64 ký tự, bắt đầu bằng chữ cái ASCII và có thể chứa chữ số, _, . và -.

## Giao thức

1. Client bảo vệ yêu cầu bằng khóa chia sẻ riêng với KDC. Yêu cầu chỉ định server và chứa nonce ngẫu nhiên 128 bit cùng thời điểm gửi. KDC xác minh yêu cầu, kiểm tra cửa sổ 30 giây và ghi nonce chưa dùng theo Client ID vào SQLite trước khi cấp ticket.
2. KDC cấp session key 256 bit và ticket có thời hạn 300 giây. Ticket chứa Client ID, Server ID, session key, thời điểm phát hành và hết hạn. Ticket được bảo vệ bằng khóa KDC–Resource Server và gửi bên trong phản hồi được bảo vệ bằng khóa KDC–Client. Client đối chiếu nonce, định danh và thời hạn trước khi dùng phản hồi.
3. Client gửi ticket và một nonce kết nối được bảo vệ bằng session key. Resource Server xác minh ticket và trả challenge có nonce mới, ràng buộc với nonce kết nối của Client. Hai bên dẫn xuất khóa kênh từ session key và hai nonce. Server xác nhận kênh sau khi Client chứng minh đã nhận challenge.
4. Mỗi yêu cầu RPC chứa nonce và Request ID ngẫu nhiên độc lập. Resource Server xác minh HMAC trước khi giải mã, kiểm tra hạn ticket và chính sách, rồi ghi nhận nonce/ID trong cùng giao dịch SQLite với thao tác Read/Write. Phản hồi cũng được mã hóa và xác minh, kèm nonce và Request ID để Client đối chiếu.

~~~mermaid
sequenceDiagram
    participant C as Client
    participant K as KDC
    participant R as Resource Server
    C->>K: Authenticated key request (Client ID, encrypted nonce and metadata)
    K-->>C: Encrypted response (session key, ticket, echoed nonce)
    C->>R: Ticket and encrypted client nonce
    R-->>C: Server challenge bound to client nonce
    C->>R: Challenge response protected with channel key
    R-->>C: Authenticated channel confirmation (ready)
    C->>R: Encrypted RPC and HMAC
    R-->>C: Authenticated and encrypted RPC response
~~~

Mỗi envelope sử dụng AES-256-CBC, PKCS#7, IV ngẫu nhiên 16 byte và HMAC-SHA256 theo Encrypt-then-MAC. HMAC bao phủ phiên bản, ngữ cảnh, IV và ciphertext. HKDF-SHA256 tách khóa AES và HMAC theo loại bản tin. Tách hướng request và response cùng khóa kênh mới cho mỗi kết nối giúp bản tin cũ không hợp lệ trên kết nối mới. JSON qua TCP dùng tiền tố độ dài 4 byte big-endian. Giới hạn một frame là 128 KiB, thời hạn đọc trọn frame là 3 giây và tối đa 24 kết nối đang xử lý trên mỗi daemon.

### Trạng thái chống replay sau khi khởi động lại

- **KDC Replay Store** chống phát lại yêu cầu xác thực gửi đến KDC. Tệp .lab9/kdc.sqlite3 lưu client_id, nonce và expires_at. Thời điểm hết hạn bằng thời điểm gửi cộng 30 giây. Một giao dịch SQLite dọn bản ghi hết hạn, kiểm tra dung lượng và ghi nonce. Khóa chính (client_id, nonce) ngăn hai yêu cầu trùng đồng thời cùng được cấp ticket. KDC chỉ cấp ticket sau khi giao dịch commit. Khi đủ 10.000 bản ghi còn hạn, KDC từ chối yêu cầu mới và giữ các bản ghi còn hiệu lực. Lỗi SQLite làm KDC từ chối cấp ticket. Khởi động lại với cùng tệp tiếp tục bảo vệ các yêu cầu còn trong cửa sổ 30 giây.
- **Resource Server Replay Store** lưu nonce và Request ID theo Client ID đến khi ticket hết hạn. Các bản ghi nằm cùng cơ sở dữ liệu với tài nguyên để có thể commit cùng thao tác RPC. Resource Server cũng giới hạn ở 10.000 bản ghi còn hạn và giữ trạng thái khi khởi động lại với cùng tệp.
- **Phân quyền.** KDC chỉ cấp ticket sau khi xác minh khóa của Client ID đã đăng ký. Resource Server lấy Client ID từ ticket đã xác minh và kiểm tra quyền tại chỗ. alice được Read và Write, còn reader chỉ được Read. Test xác nhận KDC từ chối khóa sai và danh tính chưa đăng ký. RPC của reader tự khai Client ID là alice bị từ chối với invalid_params, còn lệnh Write đúng cấu trúc trả về forbidden.

| Tình huống | Kết quả |
| --- | --- |
| Gửi lại yêu cầu KDC đã được chấp nhận, kể cả sau khi KDC khởi động lại với cùng DB | Từ chối nếu trùng nonce trong cửa sổ 30 giây. Yêu cầu ngoài cửa sổ bị từ chối theo thời gian gửi. |
| Ticket và RPC hợp lệ với nonce, Request ID mới | Resource Server thực thi nếu Client có quyền. |
| Lặp nonce hoặc Request ID của cùng Client ID trong thời gian lưu, kể cả qua kết nối khác | Từ chối với mã replay. |
| Hai bản RPC hợp lệ trùng nhau đến đồng thời | Chỉ một bản được thực thi. |
| Lặp chính ciphertext trên kênh mới hoặc gửi ciphertext bị sửa | Từ chối tại bước xác minh HMAC. |
| Khởi động lại Resource Server với cùng cơ sở dữ liệu | RPC trùng còn trong hạn lưu tiếp tục bị từ chối. |
| Bản ghi hết hạn | Dọn khi xử lý RPC tiếp theo. Ticket cũ hết hạn bị từ chối. Ticket mới có thể dùng lại giá trị nonce/ID sau khi bản ghi cũ hết hạn. |
| Dữ liệu sai tham số, thiếu quyền hoặc sai HMAC | Từ chối trước khi ghi nonce/ID vào bộ nhớ chống replay. |

## Kiểm thử

Hai lệnh đầu chạy hai bộ riêng. Lệnh cuối chạy gộp cùng các test này.

~~~powershell
.\.venv\Scripts\python.exe -B -m unittest tests.test_crypto tests.test_kdc tests.test_replay tests.test_secure_rpc -v
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_integration.py -v
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
~~~

Bộ test tự sinh cấu hình và cơ sở dữ liệu tạm. Test tích hợp tự mở cổng loopback khả dụng và dọn tiến trình sau khi chạy. Lần xác minh trên Windows 11 chạy **89 test, 89 PASS, 0 FAIL, 0 SKIP**, gồm 57 test đơn vị và 32 test tích hợp. Tùy chọn -v in kết quả từng test.

| Bộ test | PASS | Phạm vi |
| --- | ---: | --- |
| test_crypto.py | 15 | AES, IV, padding, Unicode, dữ liệu lớn, key separation, MAC trước giải mã và dữ liệu sai. |
| test_kdc.py | 22 | Xác thực, ticket, phạm vi nonce theo Client ID, hai kết nối SQLite đồng thời, dọn hết hạn, giới hạn 10.000 bản ghi và từ chối khi SQLite lỗi. |
| test_replay.py | 10 | Trùng nonce/ID, phạm vi theo Client ID, đồng thời, persistence, hết hạn và rollback. |
| test_secure_rpc.py | 10 | Framing, partial recv, nhiều frame, sai JSON, quá cỡ, timeout và disconnect. |
| test_integration.py | 32 | Ba tiến trình TCP, CLI Read/Write, phân quyền, lỗi xác thực, ticket giả hoặc hết hạn, sai khóa phiên, nonce sai, Read trả not_found, tám client đồng thời, tự tạo DB KDC và từ chối replay sau restart. |

| Rubric trang 46 | Trọng số | Đối chiếu triển khai |
| --- | ---: | --- |
| KDC Handshake & Ticket Generation | 35% | Yêu cầu KDC có xác thực, phản hồi khớp nonce, ticket mã hóa, có hạn và xác thực hai chiều. |
| AES Encryption & HMAC Channel Security | 30% | AES-256-CBC, PKCS#7, IV mới, khóa tách theo mục đích và kiểm thử thứ tự HMAC trước giải mã. |
| Nonce Replay Mitigation | 25% | Nonce ở KDC, ở challenge và từng RPC. Nonce KDC và nonce/ID RPC được ghi nguyên tử vào hai tệp SQLite riêng và giữ qua restart. |
| Documentation & Code Structure | 10% | Ba entry point, mô-đun dùng chung, CLI, báo cáo, hướng dẫn demo và năm tệp kiểm thử. |

## Phạm vi

Đây là mô phỏng nội bộ dùng một KDC, một Resource Server và các khóa chia sẻ cấp trước. Ticket còn hiệu lực tối đa 300 giây và dựa vào đồng hồ cục bộ. Lab dùng khóa đối xứng cấp trước nên không có forward secrecy. Cơ sở dữ liệu chứa giá trị tài nguyên ở dạng rõ. Lớp mã hóa bảo vệ lưu lượng TCP.

Khả năng chống replay qua lần khởi động lại phụ thuộc vào đồng hồ hệ thống, thời hạn nonce và việc giữ đúng tệp SQLite của từng daemon. Xóa hoặc khôi phục DB từ bản sao cũ sẽ làm mất bản ghi chống replay tương ứng. Khi nâng cấp từ phiên bản lưu nonce trong RAM, tệp KDC mới bắt đầu với lịch sử nonce trống. Nếu mất kết nối ngay sau khi commit, Client có thể chưa nhận được ticket hoặc kết quả RPC. CLI không tự gửi lại lệnh sẽ thay đổi dữ liệu.
