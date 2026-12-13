# Kiểm thử

Bộ kiểm thử có 910 bài tự động, đọc dữ liệu có sẵn nên không cần card mạng. Chạy từ thư mục gốc:

```powershell
python -m pytest                 # toàn bộ, khoảng một phút
python -m pytest TEST/BT2        # các ca của một bài tập
python -m pytest TEST/extra      # phần mở rộng
```

## Nội dung

| Thư mục | Nội dung |
| --- | --- |
| [BT1](BT1/README.md) | 12 ca theo đề Bài tập 1: thu thập và phân tích gói tin |
| [BT2](BT2/README.md) | 14 ca theo đề Bài tập 2: giải mã, chuẩn hóa, theo dõi luồng |
| [BT3](BT3/README.md) | 14 ca theo đề Bài tập 3: nạp và so khớp rule |
| [BT4](BT4/README.md) | 14 ca theo đề Bài tập 4: cảnh báo và báo cáo |
| [extra](extra/README.md) | Kiểm thử từng module, lưu lượng lớn, rule cộng đồng, bắt gói trực tiếp |
| `support` | Hàm dùng chung: dựng gói tin, đọc ghi JSON Lines, đối chiếu kết quả |

Mỗi ca trong BT1 đến BT4 là một thư mục gồm dữ liệu đầu vào, đáp án `expected.json`, kết quả chạy đã lưu và README mô tả ca đó. Khi chạy pytest, chương trình được chạy lại trên đầu vào, kết quả mới được so với đáp án và với kết quả đã lưu.

## Tạo lại kết quả đã lưu

Khi thay đổi đầu vào hoặc đáp án, chạy `run_cases.py` của bài tương ứng. Kết quả cũ chỉ bị ghi đè khi có `--overwrite`:

```powershell
python TEST/BT2/run_cases.py --case T07 --overwrite
python TEST/BT3/run_cases.py --case 07 --overwrite
python TEST/BT4/run_cases.py --case TC07 --overwrite
python TEST/extra/alert_report_traffic/run_traffic.py --overwrite
```

Bài tập 1 dùng dữ liệu tạo từ đầu nên không có script này.

## Thêm bài kiểm thử

Ca theo đề bài mới đặt trong thư mục `BTn`, bố trí như BT2 đến BT4. Bài kiểm thử cho một module đặt trong `TEST/extra/modules/<tên module>/`. Tên file kiểm thử không được trùng nhau giữa các thư mục, nếu trùng pytest sẽ báo lỗi khi thu thập.

[Về trang chính](../README.md)
