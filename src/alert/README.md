# Alert - Từ Detection Event tới cảnh báo

Module này nhận [Detection Event](../detection/README.md) của Core Engine và biến thành **cảnh báo** để người vận hành theo dõi: phân mức, bỏ cảnh báo không cần, gom các lần khớp lặp lại để không bị ngập cảnh báo, rồi lưu bền vững. Module chạy độc lập với Core Engine: chỉ cần các `dict` Detection Event, lấy trực tiếp khi chạy hoặc đọc từ file bằng `--detections`.

```text
Detection Event → kiểm tra → phân mức → lọc → gom nhóm → kho cảnh báo
                  validation  severity   filtering  aggregation   repository
```

## Các file và cách gọi

| File | Nội dung |
| --- | --- |
| `manager.py` | `AlertManager`: nối các bước, đếm số liệu của lần chạy |
| `validation.py` | `check_detection`: kiểm tra và chuẩn hóa một Detection Event |
| `severity.py` | `SeverityPolicy`: **nơi duy nhất** đổi priority/classtype thành mức nghiêm trọng |
| `filtering.py` | `AlertFilter`: lọc theo cấu hình |
| `aggregation.py` | `Aggregator`: gom theo khóa và cửa sổ thời gian |
| `model.py` | `Alert`: Alert Object và cách đổi sang/từ dữ liệu JSON |
| `repository.py` | Kho cảnh báo SQLite và JSON Lines, cùng hàm truy vấn |
| `output.py` | Viết cảnh báo thành một dòng ngắn |

```python
from src.alert.manager import AlertManager
from src.alert.repository import open_repository
from src.config import Config

with open_repository("sqlite", Path("output/alerts.db")) as repository:
    manager = AlertManager(Config(), repository)
    manager.process(detection)   # trả cảnh báo mới/được gom, hoặc None nếu bị từ chối hay lọc
    manager.flush()
    print(manager.summary())
```

## Kiểm tra đầu vào

| Trường | Nếu thiếu hoặc sai |
| --- | --- |
| `timestamp` (số giây từ 1970 hoặc chuỗi ISO 8601), `sid` (số nguyên ≥ 1), `src_ip`, `dst_ip` (địa chỉ IPv4/IPv6) | **Từ chối** event, ghi lý do vào thống kê |
| `msg`, `protocol`; `src_port`, `dst_port` của TCP/UDP | Vẫn tạo cảnh báo, `status` là `partial`, ghi lý do |
| `priority`, `rev`, `classtype`, `application_protocol`, `flow_id` | Được phép `null`; giá trị sai thì bỏ và đánh dấu `partial` |

Giá trị được chuẩn hóa: địa chỉ IP viết theo dạng chuẩn, tên giao thức viết hoa, số viết dạng chuỗi chữ số được đổi thành số. Dòng hỏng trong file đầu vào được tính là một event bị từ chối, các dòng sau vẫn được xử lý.

## Mức nghiêm trọng

1. Rule có `priority`: tra bảng `severity_by_priority` (mặc định 1 → `CRITICAL`, 2 → `HIGH`, 3 → `MEDIUM`, 4 → `LOW`). Priority ngoài bảng nhận `default_severity`.
2. Rule không có `priority`: lấy priority mặc định của `classtype` trong bảng `classtype_priority`, rồi tra như bước 1. Cách này giống Snort dùng file `classification.config`.
3. Không có cả hai: `default_severity`.

Cảnh báo ghi `severity_source` là `priority`, `classtype` hoặc `default` để biết mức từ đâu ra. Bảng mặc định của `classtype_priority` lấy từ `default_classifications` trong [snort_defaults.lua của Snort 3](https://github.com/snort3/snort3/blob/master/lua/snort_defaults.lua) (38 classtype, phủ mọi classtype mà bộ rule cộng đồng dùng). Rule của bộ cộng đồng đều có `classtype` và không có `priority`.

## Lọc

Cảnh báo bị loại nếu `sid` nằm trong `suppressed_sids`, IP nguồn/đích thuộc `suppressed_src_ips`/`suppressed_dst_ips` (địa chỉ hoặc dải CIDR), giao thức vận chuyển hoặc ứng dụng nằm trong `suppressed_protocols`, hoặc mức thấp hơn `min_severity`. Cảnh báo bị loại **không được lưu**; thống kê đếm theo lý do đầu tiên thỏa, theo thứ tự vừa nêu.

## Gom nhóm

- **Khóa:** `(sid, src_ip, dst_ip)`.
- Một lần khớp được cộng vào nhóm nếu sau khi cộng, nhóm không dài hơn `aggregation_window` giây, tính từ lần khớp sớm nhất tới lần muộn nhất (đúng bằng cửa sổ vẫn tính). Vì tính từ lần đầu, một nguồn khớp liên tục tạo ra lần lượt nhiều cảnh báo chứ không phải một nhóm kéo dài mãi.
- Event đến sai thứ tự vẫn được gom nếu thỏa điều kiện trên; `first_seen`, `last_seen` cập nhật theo.
- Nhóm giữ mức cao nhất; thông tin còn thiếu được bổ sung từ lần khớp sau; port và `flow_id` lấy của lần đầu.
- Chỉ gom trong một lần chạy. `aggregation_enabled: false` thì mỗi Detection Event là một cảnh báo.

## Kho cảnh báo

| | SQLite (mặc định) | JSON Lines |
| --- | --- | --- |
| Ghi | Mỗi cảnh báo một dòng trong bảng `alerts`, gom thì cập nhật dòng đó | Mỗi lần lưu ghi thêm một dòng; dòng cuối của một `alert_id` là mới nhất |
| Đọc | Truy vấn SQL có chỉ mục theo thời gian, mức, `sid`, IP | Đọc cả file rồi lọc |
| Dữ liệu hỏng | File không phải SQLite thì báo lỗi | Dòng hỏng được cảnh báo rồi bỏ qua; dòng ghi dở không làm hỏng dòng sau |

`alert_id` dạng `A000001`, đánh tiếp theo kho nên không trùng giữa các lần chạy. `query(AlertQuery(...))` lọc theo khoảng thời gian (so với `first_seen`, tính cả hai đầu), mức, `sid`, IP nguồn, IP đích; kết quả xếp theo thời điểm đầu tiên. Mở ở chế độ chỉ đọc thì không tạo file mới. Cảnh báo được chốt xuống đĩa sau mỗi gói có Detection Event, nên dừng bằng Ctrl+C vẫn giữ được.

Khi bắt live, gói được xử lý ở luồng bắt gói còn việc đóng flow hết hạn chạy ở luồng chính; kết nối SQLite cho phép dùng từ nhiều luồng và `main.py` dùng khóa để hai luồng không ghi cùng lúc.

[Về README chung](../../README.md)
