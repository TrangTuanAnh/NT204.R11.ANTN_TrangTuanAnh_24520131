# Decoder - Giải mã dữ liệu ứng dụng

Decoder nhận event từ [Parser](../parser/README.md) cùng byte payload gốc (nếu có) rồi giải mã các lớp mã hóa truyền tải sang dạng đọc được. Decoder **giữ nguyên các trường của parser** và ghi phần đã giải mã vào khóa mới `decoded`, nhờ vậy các bước sau luôn đối chiếu được giữa dữ liệu gốc và dữ liệu sau giải mã.

## Các file và cách gọi

| File | Nội dung |
| --- | --- |
| `event.py` | `decode_event(event, payload, config)`: điều phối giải mã theo giao thức ứng dụng |
| `http.py` | Giải mã `%XX` trong URI/query, giải mã form theo đúng charset, giải mã body theo bảng mã và đổi thực thể HTML |
| `mime.py` | Giải mã thư SMTP/MIME: header `=?utf-8?...?=`, Base64, Quoted-Printable và duyệt từng phần MIME |
| `text.py` | `DecodeReport`, `decode_text` (đổi byte sang chữ theo bảng mã) và `limit_bytes` |

```python
from src.config import Config
from src.decoder import decode_event

decode_event(event, payload, Config())  # payload là bytes; event đọc từ --events truyền None
```

Hàm tự bắt các lỗi không lường trước để không làm gián đoạn pipeline; lỗi chỉ được ghi nhận vào `decode_status` và `decode_errors` của chính event đó.

## Quy tắc chọn bộ giải mã

| Giao thức / Trường hợp | Việc decoder thực hiện |
| --- | --- |
| `HTTP` | Giải mã một lượt URI, tách tham số `query`, giải mã `body` theo `Content-Type`/`charset`, tách `form` nếu là `application/x-www-form-urlencoded`, đổi thực thể HTML nếu là nội dung chữ |
| `SMTP` (`message_type == "data"`) | Gỡ dấu hiệu SMTP (`DATA`, dấu `.` cuối thư, dot-stuffing), giải mã header MIME và từng phần MIME theo `Content-Transfer-Encoding` |
| `DNS` | Không cần giải mã thêm (`decode_status: "not_applicable"`) |
| Giao thức khác / lệnh SMTP có payload | Đọc toàn bộ payload theo UTF-8 vào `decoded.text` |
| Không có payload | Trả `decode_status: "not_applicable"` |

Khi có byte gốc từ gói tin, decoder ưu tiên đọc từ byte gốc để phát hiện chính xác vị trí byte lỗi (trước khi parser thay bằng ``). Khi đọc từ `--events` (`payload=None`), decoder dựng lại dữ liệu từ các trường chữ do parser để lại.

## Cấu trúc trường `decoded`

Mọi event đều có đủ 7 khóa sau (khóa không dùng tới nhận `null`, `[]` hoặc `{}`):

| Khóa | Nội dung | Ví dụ |
| --- | --- | --- |
| `uri` | URI HTTP sau khi giải mã `%XX` một lượt | `/search?q=' OR 1=1` |
| `query` | Danh sách cặp `[tên, giá trị]` sau dấu `?` | `[["q", "' OR 1=1"]]` |
| `form` | Danh sách cặp `[tên, giá trị]` của body dạng form | `[["user", "admin'--"]]` |
| `body` | Body HTTP dạng chữ, hoặc phần nội dung chữ nối từ các phần text của thư SMTP | `<script>alert(1)</script>` |
| `headers` | Header thư SMTP đã giải mã, tên viết thường | `{"subject": "Báo cáo IDS"}` |
| `mime_parts` | Danh sách từng phần MIME (`content_type`, `charset`, `transfer_encoding`, `filename`, `size`, `body`, `status`) | |
| `text` | Payload dạng chữ với các gói khác HTTP/SMTP data/DNS | `EHLO mail.test` |

## Trạng thái `decode_status`

| Giá trị | Ý nghĩa |
| --- | --- |
| `ok` | Giải mã thành công, không có lỗi |
| `partial` | Giải mã được một phần nhưng có lỗi (byte sai UTF-8, `%` không đúng `%XX`, cắt vượt `max_payload_bytes`, MIME thiếu boundary đóng, vượt `max_mime_parts`...) |
| `error` | Gặp lỗi và không giải mã được phần nào (body HTTP nén `gzip`, Base64/encoding MIME hỏng...) |
| `not_applicable` | Không có dữ liệu cần giải mã |

## Quy tắc xử lý chi tiết

- **Giải mã một lượt:** Không giải mã lặp để tránh làm sai lệch dữ liệu tấn công (`%2527` chỉ thành `%27`, `&amp;lt;` chỉ thành `&lt;`).
- **Percent-encoding và dấu `+`:** Trong `uri`, dấu `+` giữ nguyên; trong `query` và `form`, `+` được đổi thành khoảng trắng còn `%2B` thành `+`. Chuỗi `%` lỗi dạng (`%ZZ`, `%4`) được giữ nguyên và ghi lỗi.
- **Bảng mã của HTTP body và form:** Đọc theo `charset` khai báo trong `Content-Type`, mặc định dùng `utf-8`. Với form `application/x-www-form-urlencoded`, các byte `%XX` cũng được giải mã trực tiếp theo đúng `charset` này (ví dụ `latin-1`). Bảng mã lạ tạm fallback về UTF-8 kèm thông báo lỗi.
- **Thực thể HTML:** Chỉ giải mã ở body dạng `text/...`, `application/xhtml+xml`, `application/xml` hoặc khi không ghi `Content-Type`; giữ nguyên ở JSON, form hoặc dữ liệu nhị phân.
- **MIME:** Chọn bộ giải mã đúng theo `Content-Transfer-Encoding` (`7bit`, `8bit`, `binary`, `base64`, `quoted-printable`). Base64 thiếu `=` ở cuối được tự bổ sung; phần không phải text (file đính kèm) chỉ ghi kích thước `size`.
- **Giới hạn cấu hình:** Cắt dữ liệu vượt `max_payload_bytes` và dừng duyệt thêm phần MIME sau `max_mime_parts` (xem [cấu hình chung](../../README.md#cấu-hình)).

## Giới hạn hiện tại

- Chỉ giải mã trên phạm vi **một gói tin**; HTTP hoặc thư nhiều gói chỉ giải mã phần nằm trong gói hiện tại.
- Chưa giải nén `Content-Encoding: gzip/deflate`, chưa ghép `Transfer-Encoding: chunked` và chưa giải mã TLS/HTTPS.

[Quay lại kiến trúc chung](../../README.md)
