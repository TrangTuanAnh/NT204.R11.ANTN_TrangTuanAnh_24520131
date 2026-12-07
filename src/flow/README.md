# Flow Tracker - Theo dõi phiên kết nối hai chiều

Flow Tracker nhận các event có `processing_action == "process"` từ [Preprocessor](../preprocessor/README.md), gom gói hai chiều theo 5-tuple thành flow, cập nhật trạng thái kết nối TCP và bộ đếm thống kê. Khi flow kết thúc hoặc hết hạn, bản tổng kết được ghi ra file flow (mặc định `output/flows.jsonl`) và xóa khỏi bảng đang hoạt động.

## Các file và cách gọi

| File | Nội dung |
| --- | --- |
| `tracker.py` | `FlowTracker` (quản lý bảng flow, timeout, giới hạn số flow) và `flow_key()` |
| `model.py` | `Flow` (bộ đếm hai chiều, `context()`, `summary()`) và `Endpoint` `(ip, port)` |
| `tcp_state.py` | `TcpConnection` theo dõi trạng thái bắt tay và đóng kết nối TCP |

```python
from src.config import Config
from src.flow import FlowTracker

tracker = FlowTracker(Config())
finished = tracker.track(event)             # gắn flow_id, direction, flow_state vào event
finished += tracker.observe_time(now)       # đóng các flow quá hạn tới thời điểm now
finished += tracker.finish("end_of_input")  # đóng toàn bộ flow còn mở khi kết thúc nguồn
```

## Khóa flow và chiều giao tiếp

- **Khóa flow:** `(protocol, min(endpoint_1, endpoint_2), max(endpoint_1, endpoint_2))`, nên hai chiều A->B và B->A luôn tra về cùng một flow. TCP và UDP dùng chung IP/port là hai flow riêng.
- **`endpoint_a` và `endpoint_b`:** Bên gửi gói đầu tiên của flow được chọn làm `endpoint_a` (chiều đi là `forward`, chiều về là `backward`), không phụ thuộc IP nào lớn hơn. Riêng trường hợp gói đầu tiên nhìn thấy là `SYN/ACK` (bị lỡ gói `SYN`), bên nhận `SYN/ACK` được chọn làm `endpoint_a`.
- **`flow_id`:** 16 ký tự hex đầu của SHA-256 tính từ khóa flow, timestamp mở flow và thứ tự tạo flow. Chạy lại cùng dữ liệu cho kết quả lặp lại ổn định; phiên mới trên cùng 5-tuple sau khi phiên cũ đóng sẽ có `flow_id` mới.

## Máy trạng thái TCP

Trạng thái dựa vào cờ TCP và chiều gói (`forward`/`backward`), không yêu cầu đối chiếu số `seq`/`ack` nên vẫn hoạt động đúng với gói tổng hợp có `seq=ack=0`.

```mermaid
stateDiagram-v2
    [*] --> NEW: flow mới (SYN)
    NEW --> HANDSHAKE: SYN/ACK
    NEW --> ESTABLISHED: ACK đầu tiên khi chưa thấy SYN (midstream)
    HANDSHAKE --> ESTABLISHED: ACK
    NEW --> CLOSING: FIN
    HANDSHAKE --> CLOSING: FIN
    ESTABLISHED --> CLOSING: FIN
    CLOSING --> CLOSED: cả hai chiều đã gửi FIN và đều đã được ACK
    NEW --> RESET: RST
    HANDSHAKE --> RESET: RST
    ESTABLISHED --> RESET: RST
    CLOSING --> RESET: RST
```

| Trạng thái | Ý nghĩa |
| --- | --- |
| `NEW` | Mới thấy `SYN`, đang chờ `SYN/ACK` (nếu nhận `ACK` ngay sau `SYN` mà chưa có `SYN/ACK` thì vẫn giữ `NEW`) |
| `HANDSHAKE` | Đã thấy `SYN/ACK`, đang chờ gói `ACK` hoàn tất bắt tay |
| `ESTABLISHED` | Kết nối đã thông (hoặc bắt gặp kết nối đang chạy dở chưa thấy `SYN`). `handshake_observed` là `true` chỉ khi thấy đủ 3 bước `SYN -> SYN/ACK -> ACK` |
| `CLOSING` | Đã có ít nhất một bên gửi `FIN` |
| `CLOSED` | Cả hai chiều đã gửi `FIN` và hai `FIN` đều đã được phía đối diện xác nhận `ACK` (hỗ trợ cả đóng 4 bước, 3 bước và đóng đồng thời) |
| `RESET` | Gặp cờ `RST`, kết nối ngắt ngang |

Gói `SYN` thuần (không kèm `ACK`, `RST`, `FIN`) tới trên một flow đang ở trạng thái `ESTABLISHED` hoặc `CLOSING` được coi là kết nối mới: flow cũ đóng lại với lý do `new_connection`, còn gói `SYN` mở flow mới. Nếu gói chứa `SYN+RST` thì vẫn tính là `RST` để đóng flow hiện tại với lý do `tcp_reset` chứ không tách thành hai flow.

Với UDP, `flow_state` và các trường cờ TCP đều là `null`.

## Lý do kết thúc flow (`end_reason`)

| Giá trị | Khi nào xảy ra |
| --- | --- |
| `tcp_closed` | Kết nối TCP đạt trạng thái `CLOSED` |
| `tcp_reset` | Gặp cờ `RST` |
| `idle_timeout` | Quá `tcp_idle_timeout` (TCP) hoặc `udp_idle_timeout` (UDP) giây không có gói mới |
| `new_connection` | Gặp gói `SYN` thuần mở kết nối mới trên cùng 5-tuple |
| `table_full` | Số flow mở đạt `max_active_flows`; đóng flow ít hoạt động gần nhất để nhường chỗ |
| `end_of_input` | Đọc hết file PCAP hoặc file event |
| `capture_stopped` | Bắt live kết thúc do đủ `--count` hoặc hết `--timeout` |
| `interrupted` | Người dùng dừng bằng Ctrl+C |
| `source_error` | Nguồn dữ liệu lỗi giữa chừng (ví dụ PCAP bị cắt) |

## Cơ chế hết hạn (Idle Timeout)

- Flow hết hạn khi thời điểm hiện tại đạt tới `activity_time + timeout`.
- Với PCAP/`--events`, thời điểm hiện tại là timestamp lớn nhất đã quan sát (`_now`); khi bắt live, luồng chính còn gọi định kỳ `expire_idle()` mỗi `live_check_interval` giây theo đồng hồ máy để đóng flow khi mạng im lặng. Timestamp không hữu hạn (`NaN`/`Inf`) được bỏ qua.
- `activity_time` được cập nhật theo `max(timestamp, _now)` mỗi khi flow nhận gói, nhờ vậy nếu trong file có gói lệch thứ tự thời gian (timestamp nhỏ hơn `_now`) mở flow mới thì flow đó không bị đánh dấu hết hạn ngay lập tức, trong khi `start_time`, `last_seen` và `duration` vẫn phản ánh đúng thời gian thật của các gói.
- Bảng ghi nhớ mốc hết hạn sớm nhất (`_next_deadline`) nên không cần duyệt toàn bộ flow sau mỗi gói.

## Thống kê đầu ra và ngữ cảnh cho Rule Engine

Mỗi bản tổng kết flow gồm: `flow_id`, `protocol`, `application_protocol` (giao thức ứng dụng đầu tiên nhận diện được), `endpoint_a`, `endpoint_b`, `start_time`, `last_seen`, `duration` (làm tròn 6 chữ số thập phân), `packet_count`, `byte_count` (dùng `captured_length`, thiếu thì lấy `network.total_length`), bộ đếm hai chiều (`forward_*`, `backward_*`), bộ đếm cờ (`SYN_count`, `ACK_count`, `FIN_count`, `RST_count`), `state`, `handshake_observed` và `end_reason`.

Sau mỗi lần `track(event)`, `tracker.last_context` giữ lại trạng thái ngay sau gói vừa xử lý (`flow_id`, `protocol`, `application_protocol`, `direction`, `to_server`, `state`, `established`, `handshake_observed`, `packet_count`, `byte_count`) để [Detection](../detection/README.md) sử dụng, kể cả khi flow vừa bị đóng và xóa khỏi bảng ngay tại gói đó.

## Giới hạn hiện tại

- Không kiểm tra số `sequence`/`acknowledgment` và không theo dõi gói self-loop có cả IP lẫn port nguồn trùng đích.
- Gói truyền lại đến sau khi flow đã `CLOSED` và bị xóa khỏi bảng sẽ mở một flow ngắn mới.
- Bảng flow chỉ tồn tại trong bộ nhớ của một lần chạy.

[Quay lại kiến trúc chung](../../README.md)
