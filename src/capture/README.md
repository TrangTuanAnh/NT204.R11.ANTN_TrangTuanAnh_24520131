# Capture - Đọc dữ liệu đầu vào

Module Capture cung cấp dữ liệu đầu vào cho `main.py` từ ba nguồn: bắt gói trực tiếp từ card mạng, đọc file PCAP hoặc đọc file event JSON Lines có sẵn. Module này chỉ lo phần thu nhận dữ liệu; việc phân tích, giải mã và theo dõi flow do các module phía sau xử lý.

## Các file chính

| File | Hàm | Vai trò |
| --- | --- | --- |
| `interfaces.py` | `list_interfaces()` | Liệt kê tên các interface mà Scapy nhìn thấy |
| `live.py` | `capture_live(interface, process_packet, count=0, timeout=None, *, on_idle=None, idle_interval=1.0)` | Bắt gói trực tiếp và gọi callback xử lý từng gói |
| `pcap.py` | `iter_pcap(path)` | Đọc lần lượt `(packet, timestamp)` từ file PCAP |
| `events.py` | `iter_events(path, max_line_bytes)` | Đọc lần lượt từng event từ file JSON Lines |
| `__init__.py` | Xuất `list_interfaces`, `capture_live`, `iter_pcap` | Cho phép import trực tiếp từ `src.capture` |

```python
from src.capture.events import iter_events
from src.capture.interfaces import list_interfaces
from src.capture.live import capture_live
from src.capture.pcap import iter_pcap
```

## Bắt gói trực tiếp (`live.py`)

Quy trình bắt gói:

1. Kiểm tra interface truyền vào có tồn tại trong danh sách card mạng hay không. Trên Windows, có thể truyền tên card (như `"Wi-Fi"`), GUID hoặc tên thiết bị Npcap.
2. Mở bắt gói với `store=False` để không tích lũy packet trong RAM.
3. Gọi `process_packet(packet, float(packet.time))` ngay trong luồng bắt gói cho từng packet nhận được.

Có hai chế độ chạy:

- **Không có `on_idle` (`--parse-only`):** Gọi trực tiếp hàm `sniff()` của Scapy.
- **Có `on_idle` (pipeline đầy đủ):** Dùng `AsyncSniffer` chạy trên luồng phụ, còn luồng chính cứ mỗi `idle_interval` giây lại gọi `on_idle()` để đóng các flow đã hết hạn ngay cả khi mạng im lặng. Do Scapy 2.8+ không nhận `timeout` cho `AsyncSniffer`, luồng chính tự đếm thời gian `timeout` kể từ khi mở card xong, rồi dừng và chờ luồng bắt gói thoát hẳn trong khối `finally`. Mọi lỗi mở card hoặc lỗi khi xử lý gói đều được chuyển về luồng chính.

Trên Windows cần cài Npcap và chạy với quyền bắt gói phù hợp. `count=0` nghĩa là không giới hạn số gói; `timeout=None` nghĩa là chạy cho tới khi bấm Ctrl+C.

## Đọc file PCAP (`pcap.py`)

`iter_pcap` đọc từng record trực tiếp theo cấu trúc nhị phân của PCAP (không nạp toàn bộ file vào bộ nhớ) và trả về `(packet, float(packet.time))`:

- Nếu record còn nguyên nhưng dữ liệu bên trong bị thiếu một phần, parser vẫn đọc các trường hợp lệ và đánh dấu `partial`.
- Nếu file bị cắt cụt giữa header hoặc thân record (hoặc độ dài record lớn hơn `snaplen`), hàm báo `ValueError` và dừng đọc; các flow đang mở sẽ được đóng với lý do `source_error`.
- Hiện tại chỉ hỗ trợ định dạng PCAP chuẩn, chưa hỗ trợ PCAPNG.

## Đọc file event JSON Lines (`events.py`)

`iter_events` phục vụ nguồn `--events` và `--detections`:

- Bỏ qua dòng trống và tự loại bỏ UTF-8 BOM ở đầu file nếu có.
- Dòng hỏng (sai UTF-8, không phải JSON, không phải JSON object hoặc vượt quá `max_event_bytes` byte) không làm dừng chương trình mà được chuyển thành event có `status: "malformed"` và `errors` ghi rõ số dòng lỗi để Preprocessor hoặc Alert Manager xử lý tiếp.
- Giá trị `NaN` / `Infinity` không chuẩn trong JSON được giữ lại ở dạng chuỗi để bước kiểm tra sau báo không hợp lệ.

[Quay lại kiến trúc chung](../../README.md)
