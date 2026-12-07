# Output - Ghi dữ liệu JSON Lines và kiểm tra đường dẫn

Module Output chịu trách nhiệm ghi từng bản ghi dạng `dict` xuống file theo định dạng JSON Lines (mỗi dòng một JSON object độc lập) và kiểm tra an toàn đường dẫn đầu ra.

Ở chế độ chạy đầy đủ có nạp rule, `main.py` mở đồng thời 3 writer: event (`--output`, mặc định `output/ids.jsonl`), flow (`--flow-output`, mặc định `output/flows.jsonl`) và Detection Event (`--detection-output`, mặc định `output/detections.jsonl`). Khi chạy `--parse-only` chỉ mở writer cho event.

## Các file và cách dùng

| File | Nội dung |
| --- | --- |
| `jsonl.py` | Lớp `JsonLinesWriter`: tạo thư mục cha nếu cần, mở file UTF-8 ở chế độ ghi nối tiếp (`append`), chuyển `dict` thành một dòng JSON và `flush()` ngay sau mỗi lần ghi |
| `paths.py` | Hàm `same_file(first, second)`: kiểm tra hai đường dẫn có trỏ cùng một file (tính cả đường dẫn tương đối khác nhau và hard link) để `main.py` và `report.py` chặn ghi đè lên file đầu vào hoặc kho cảnh báo |
| `__init__.py` | Xuất lại `JsonLinesWriter` |

```python
from src.output.jsonl import JsonLinesWriter

event = {"packet_id": 1, "status": "unknown", "errors": []}
with JsonLinesWriter("output/ids.jsonl") as writer:
    writer.write(event)
```

## Lưu ý hoạt động

- `JsonLinesWriter` mở file ở chế độ nối tiếp (`"a"`), nên chạy nhiều lần cùng một đường dẫn output sẽ ghi tiếp vào cuối file cũ.
- Gọi `write()` ngoài khối `with` sẽ báo `RuntimeError`. Lỗi I/O khi mở hoặc ghi file được truyền ra cho `main.py` xử lý và trả mã thoát `1`.

[Quay lại kiến trúc chung](../../README.md)
