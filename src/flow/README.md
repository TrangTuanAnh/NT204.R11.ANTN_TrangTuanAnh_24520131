# Flow Tracker

Flow Tracker ghép các gói tin của cùng một kết nối thành luồng (flow), theo dõi trạng thái TCP và thống kê số gói, số byte. Thông tin này giúp rule phân biệt được gói từ client với gói từ server, và kết nối đã thiết lập với kết nối chưa thiết lập.

```python
from src.config import Config
from src.flow import FlowTracker

tracker = FlowTracker(Config())
finished = tracker.track(event)             # gắn flow_id, direction, flow_state vào event
finished += tracker.observe_time(now)       # đóng các luồng quá hạn tính đến thời điểm now
finished += tracker.finish("end_of_input")  # đóng mọi luồng còn lại
```

Các hàm trên trả về danh sách luồng vừa kết thúc. `tracker.py` quản lý bảng luồng, `model.py` định nghĩa một luồng, `tcp_state.py` xử lý trạng thái TCP.

## Xác định luồng và chiều gói tin

Một luồng được xác định bởi giao thức và hai cặp địa chỉ, cổng. Hai cặp này được sắp xếp trước khi tra bảng, nên gói đi và gói về luôn thuộc cùng một luồng.

Bên gửi gói đầu tiên là `endpoint_a`. Gói đi từ `endpoint_a` có `direction` là `forward`, gói theo chiều ngược lại là `backward`. Có một ngoại lệ: nếu gói đầu tiên quan sát được là SYN/ACK thì bên nhận mới là client, nên bên nhận được chọn làm `endpoint_a`.

`flow_id` được tính từ thông tin kết nối, thời điểm bắt đầu và thứ tự tạo luồng. Chạy lại cùng một file cho ra cùng `flow_id`, còn kết nối mới trên cùng địa chỉ và cổng nhận `flow_id` khác.

## Trạng thái TCP

```mermaid
stateDiagram-v2
    [*] --> NEW
    NEW --> HANDSHAKE: SYN/ACK
    HANDSHAKE --> ESTABLISHED: ACK
    NEW --> ESTABLISHED: ACK, khi không thấy SYN
    ESTABLISHED --> CLOSING: FIN
    CLOSING --> CLOSED: đủ hai FIN và ACK
    ESTABLISHED --> RESET: RST
```

Sơ đồ lược bớt một số đường: FIN và RST được chấp nhận ở mọi trạng thái chưa kết thúc.

Trạng thái chỉ dựa vào cờ và chiều của gói, không kiểm tra số sequence và acknowledgment. `handshake_observed` chỉ là `true` khi quan sát đủ ba bước bắt tay; nếu việc thu thập bắt đầu giữa kết nối, luồng vẫn lên `ESTABLISHED` nhưng trường này là `false`.

Gói SYN xuất hiện trên một luồng đang `ESTABLISHED` hoặc `CLOSING` được coi là kết nối mới: luồng cũ bị đóng và một luồng mới được tạo. UDP không có trạng thái nên `flow_state` là `null`.

## Khi nào luồng kết thúc

Lý do kết thúc được ghi vào `end_reason`:

| Giá trị | Nguyên nhân |
| --- | --- |
| `tcp_closed` | Hai bên đã gửi FIN và được xác nhận |
| `tcp_reset` | Có gói RST |
| `idle_timeout` | Không có gói mới trong `tcp_idle_timeout` hoặc `udp_idle_timeout` giây |
| `new_connection` | Có kết nối mới trên cùng địa chỉ và cổng |
| `table_full` | Số luồng đạt `max_active_flows`; luồng lâu không hoạt động nhất bị đóng |
| `end_of_input` | Đọc hết file |
| `capture_stopped` | Bắt đủ số gói hoặc hết thời gian |
| `interrupted` | Người dùng nhấn Ctrl+C |
| `source_error` | Nguồn dữ liệu gặp lỗi |

Khi đọc từ file, thời gian hiện tại được lấy theo timestamp lớn nhất đã gặp. Khi bắt gói trực tiếp, hệ thống còn kiểm tra định kỳ theo đồng hồ máy. Gói đến sai thứ tự thời gian không làm luồng của nó bị đóng sớm.

## Dữ liệu đầu ra

Mỗi luồng kết thúc cho một bản tổng kết gồm:

- định danh: `flow_id`, `protocol`, `application_protocol`, `endpoint_a`, `endpoint_b`;
- thời gian: `start_time`, `last_seen`, `duration`;
- số gói và số byte, tính chung và tính riêng cho từng chiều;
- số cờ SYN, ACK, FIN, RST, trạng thái cuối và `end_reason`.

Ngoài ra, `tracker.last_context` giữ thông tin luồng của gói vừa xử lý để [Detection](../detection/README.md) sử dụng. Thông tin này vẫn còn cả khi luồng vừa bị đóng bởi chính gói đó.

## Giới hạn

Gói truyền lại đến sau khi luồng đã đóng sẽ tạo một luồng ngắn mới. Gói có địa chỉ và cổng nguồn trùng với đích không phân biệt được chiều. Bảng luồng chỉ tồn tại trong một lần chạy.

[Về trang chính](../../README.md)
