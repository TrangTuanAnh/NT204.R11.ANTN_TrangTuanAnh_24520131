# Output

Module này ghi kết quả ra file JSON Lines, mỗi dòng một bản ghi JSON độc lập. Ba file event, luồng và Detection Event đều được ghi qua đây.

```python
from src.output.jsonl import JsonLinesWriter

with JsonLinesWriter("output/ids.jsonl") as writer:
    writer.write({"packet_id": 1, "status": "unknown", "errors": []})
```

`JsonLinesWriter` trong `jsonl.py` tự tạo thư mục nếu chưa có và ghi ngay xuống file sau mỗi bản ghi, nên dữ liệu đã xử lý không bị mất nếu chương trình dừng giữa chừng. File được mở ở chế độ ghi nối tiếp: chạy lại với cùng đường dẫn sẽ thêm vào cuối file cũ. Muốn có kết quả riêng cho từng lần chạy thì dùng tên file khác.

`same_file` trong `paths.py` kiểm tra hai đường dẫn có trỏ đến cùng một file hay không, kể cả khi viết khác nhau hoặc là hard link. `main.py` và `report.py` dùng hàm này để không ghi đè lên file đầu vào.

Gọi `write()` ngoài khối `with` gây `RuntimeError`. Lỗi khi mở hoặc ghi file được chuyển cho `main.py`, chương trình kết thúc với mã thoát 1.

[Về trang chính](../../README.md)
