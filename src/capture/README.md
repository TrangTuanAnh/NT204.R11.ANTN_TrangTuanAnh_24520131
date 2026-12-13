# Capture

Module này lấy dữ liệu đầu vào cho hệ thống từ card mạng, file PCAP hoặc file JSON Lines. Việc phân tích nội dung thuộc về các module sau.

| File | Hàm | Công dụng |
| --- | --- | --- |
| `interfaces.py` | `list_interfaces()` | Liệt kê card mạng |
| `live.py` | `capture_live(interface, process_packet, count, timeout, ...)` | Bắt gói trực tiếp, gọi `process_packet` cho từng gói |
| `pcap.py` | `iter_pcap(path)` | Đọc lần lượt từng cặp `(packet, timestamp)` |
| `events.py` | `iter_events(path, max_line_bytes)` | Đọc từng dòng của file JSON Lines |

```python
from src.capture.pcap import iter_pcap

for packet, timestamp in iter_pcap("traffic.pcap"):
    ...
```

## Bắt gói trực tiếp

Gói tin được xử lý ngay khi nhận và không được giữ lại trong bộ nhớ. `count=0` nghĩa là không giới hạn số gói, `timeout=None` nghĩa là chạy cho đến khi người dùng nhấn Ctrl+C. Trên Windows cần cài Npcap; tên card có thể là tên thường gọi như `"Wi-Fi"`, GUID hoặc tên thiết bị Npcap.

Khi chạy đầy đủ các bước, một thread phụ bắt gói còn thread chính gọi `on_idle()` theo chu kỳ `idle_interval` giây. Nhờ đó các kết nối quá hạn vẫn được đóng khi mạng không có gói mới. Thread chính tự tính thời gian `timeout`, vì `AsyncSniffer` của Scapy từ bản 2.8 không còn nhận tham số này. Lỗi xảy ra ở thread phụ được chuyển về thread chính để báo cho người dùng.

Chế độ `--parse-only` không cần đóng kết nối nên gọi thẳng `sniff()` của Scapy.

## Đọc file PCAP

Các record được đọc lần lượt, không nạp cả file. Nếu file bị cắt cụt giữa một record, hàm báo `ValueError`; các gói đọc được trước đó vẫn đã được xử lý, và những luồng đang mở được ghi ra với lý do `source_error`. Trường hợp record nguyên vẹn nhưng gói bên trong bị thiếu byte thì Parser đánh dấu `partial`.

Định dạng PCAPNG chưa được hỗ trợ.

## Đọc file JSON Lines

Hàm này dùng cho cả `--events` và `--detections`. Dòng trống được bỏ qua. Dòng hỏng, chẳng hạn không phải JSON hoặc dài hơn `max_event_bytes`, được chuyển thành event có `status: "malformed"` kèm số dòng, để bước sau ghi nhận lỗi thay vì dừng chương trình.

[Về trang chính](../../README.md)
