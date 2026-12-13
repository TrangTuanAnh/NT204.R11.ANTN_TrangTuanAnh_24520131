# Decoder

Decoder giải mã nội dung ứng dụng về dạng chữ đọc được, để rule tìm được chuỗi tấn công ngay cả khi nó bị viết dưới dạng mã hóa. Ví dụ, `%27%20OR%201%3D1` được giải mã thành `' OR 1=1`.

Các trường do [Parser](../parser/README.md) tạo ra được giữ nguyên. Kết quả giải mã nằm riêng trong trường `decoded`.

```python
from src.config import Config
from src.decoder import decode_event

decode_event(event, payload, Config())  # payload là byte gốc, hoặc None nếu event đọc từ file
```

| File | Công dụng |
| --- | --- |
| `event.py` | Chọn cách giải mã theo giao thức |
| `http.py` | URI, tham số, form và body của HTTP |
| `mime.py` | Thư điện tử: header, Base64, Quoted-Printable, các phần MIME |
| `text.py` | Đổi byte sang chữ theo bảng mã, ghi nhận lỗi |

## Trường `decoded`

Mọi event đều có đủ bảy khóa dưới đây. Khóa không dùng đến mang giá trị rỗng hoặc `null`.

| Khóa | Nội dung | Ví dụ |
| --- | --- | --- |
| `uri` | URI sau khi giải mã | `/search?q=' OR 1=1` |
| `query` | Các tham số sau dấu `?` | `[["q", "' OR 1=1"]]` |
| `form` | Các trường của form gửi qua body | `[["user", "admin'--"]]` |
| `body` | Body HTTP hoặc phần chữ của thư | `<script>alert(1)</script>` |
| `headers` | Header của thư | `{"subject": "Báo cáo IDS"}` |
| `mime_parts` | Từng phần của thư, kể cả thông tin file đính kèm | |
| `text` | Dữ liệu dạng chữ của các giao thức khác | `EHLO mail.test` |

Kèm theo là `decode_errors` và `decode_status`. Trạng thái `ok` nghĩa là không có lỗi, `partial` là giải mã được một phần, `error` là không giải mã được, `not_applicable` là không có gì cần giải mã (ví dụ DNS hoặc gói không mang dữ liệu).

## Quy tắc giải mã

Mỗi chuỗi chỉ được giải mã một lần: `%2527` thành `%27` và dừng ở đó. Chuỗi `%` viết sai như `%ZZ` được giữ nguyên và ghi lỗi.

Dấu `+` được đổi thành khoảng trắng trong tham số và form, nhưng giữ nguyên trong `uri`.

Body và form được đọc theo `charset` khai báo trong `Content-Type`, mặc định là UTF-8. Byte sai được thay bằng ký tự thay thế, kèm vị trí trong `decode_errors`. Vì lý do này, Decoder ưu tiên đọc từ byte gốc của gói thay vì từ chuỗi mà Parser đã chuyển đổi.

Thực thể HTML như `&lt;` chỉ được đổi trong nội dung dạng văn bản, HTML hoặc XML. JSON, form và dữ liệu nhị phân được giữ nguyên.

Trong thư điện tử, phần văn bản được giải mã theo `Content-Transfer-Encoding`. File đính kèm chỉ được ghi lại tên và kích thước.

Dữ liệu vượt `max_payload_bytes` bị cắt, và thư có nhiều hơn `max_mime_parts` phần chỉ được đọc đến giới hạn đó (xem [cấu hình](../../README.md#cấu-hình)).

## Giới hạn

Việc giải mã diễn ra trong phạm vi một gói tin. Body nén `gzip`, `deflate`, body dạng `chunked` và lưu lượng TLS chưa được hỗ trợ.

[Về trang chính](../../README.md)
