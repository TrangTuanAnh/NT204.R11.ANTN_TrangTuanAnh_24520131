# Kết quả kiểm thử Bài tập 4 - Alert & Report

Thư mục này lưu kết quả 14 ca kiểm thử bắt buộc TC01–TC14. Mỗi ca một thư mục gồm Detection Event đầu vào, cấu hình, giá trị mong đợi, nội dung kho cảnh báo, báo cáo, kết quả đối chiếu và README riêng. Kiểm thử thêm trên traffic lớn nằm ở [extra/alert_report_traffic](../extra/alert_report_traffic/README.md).

- Đầu vào là Detection Event tổng hợp cùng cấu trúc với kết quả của Core Engine, đưa vào bằng `main.py --detections`; báo cáo lấy bằng `report.py`.
- Giá trị mong đợi khai báo trong [cases.py](cases.py), **tính tay** theo đề bài và các quy tắc ghi trong README của module [alert](../../src/alert/README.md) và [report](../../src/report/README.md).
- Mỗi ca còn có một phép đối chiếu "báo cáo khớp dữ liệu trong kho": số liệu được tính lại từ `alerts.jsonl` bằng mã riêng trong [run_cases.py](run_cases.py), rồi so với cả báo cáo JSON và báo cáo chữ.
- Kho SQLite không lưu vào repo (file nhị phân); nội dung kho được xuất ra `alerts.jsonl`.

| Ca | Nội dung xác nhận | Kết quả quan sát | Đối chiếu |
| --- | --- | --- | --- |
| [TC01 Detection Event hợp lệ](tc01_valid_detection/README.md) | Alert Object đủ trường bắt buộc, `alert_id` duy nhất. | Hai cảnh báo `A000001`, `A000002`, các trường chép đúng, priority 1 thành `CRITICAL`. | ĐẠT (26/26) |
| [TC02 Priority → severity](tc02_priority_severity/README.md) | Ánh xạ đúng theo cấu hình. | Chín mức đúng, gồm bảng bị đổi, priority ngoài bảng, classtype và mức mặc định. | ĐẠT (21/21) |
| [TC03 Event thiếu trường](tc03_missing_fields/README.md) | Không crash; reject/partial kèm lý do. | 6 dòng bị từ chối kèm lý do, 2 cảnh báo `partial`, event đúng ở cuối vẫn được lưu. | ĐẠT (24/24) |
| [TC04 Lọc theo severity](tc04_severity_filter/README.md) | Cảnh báo dưới ngưỡng bị loại. | Chỉ `CRITICAL` và `HIGH` được lưu; 3 event bị lọc theo `min_severity`. | ĐẠT (12/12) |
| [TC05 Lọc theo SID](tc05_sid_filter/README.md) | SID bị chặn không được lưu. | Cả hai lần khớp của sid bị chặn không có trong kho; truy vấn sid đó trả rỗng. | ĐẠT (9/9) |
| [TC06 Hai event khác nhau](tc06_different_events/README.md) | Tạo cảnh báo độc lập. | Khác sid, IP nguồn hoặc IP đích đều tạo cảnh báo riêng `count` 1. | ĐẠT (12/12) |
| [TC07 Lặp trong cửa sổ](tc07_inside_window/README.md) | Gom đúng `count`, `first_seen`, `last_seen`. | Một cảnh báo `count` 5 từ giây 0 đến 60, gồm event đến sai thứ tự. | ĐẠT (13/13) |
| [TC08 Ngoài cửa sổ](tc08_outside_window/README.md) | Tạo nhóm mới. | Ba cảnh báo `count` 2, 2, 1. | ĐẠT (15/15) |
| [TC09 Repository](tc09_repository/README.md) | Lưu và đọc lại không mất trường. | SQLite và JSON Lines cho cùng dữ liệu; chữ Việt, IPv6, `null`, lý do giữ nguyên; mã không trùng qua hai lần chạy. | ĐẠT (24/24) |
| [TC10 Query](tc10_query/README.md) | Truy vấn theo thời gian và tiêu chí khác. | Tám truy vấn đúng: thời gian, severity, sid, IP, biên phút và ngày, khoảng không có dữ liệu. | ĐẠT (11/11) |
| [TC11 Thống kê severity](tc11_severity_statistics/README.md) | Tổng và phân bố đúng. | 7 cảnh báo, 10 event; khoảng 08:00–08:59 không tính cảnh báo lúc 10:00. | ĐẠT (11/11) |
| [TC12 Top SID/IP](tc12_top_n/README.md) | Xếp hạng Top-N đúng. | Top-3 SID, classtype, IP nguồn, IP đích đúng thứ tự, gồm trường hợp bằng nhau. | ĐẠT (10/10) |
| [TC13 Giao thức và thời gian](tc13_protocol_time/README.md) | Thống kê giao thức và theo thời gian đúng. | TCP 3, UDP 2, IP 1; ba mốc giờ; báo cáo theo phút. | ĐẠT (9/9) |
| [TC14 Report output](tc14_report_output/README.md) | Có bản chữ và JSON, số liệu nhất quán. | Khoảng 15–16/11 theo `+07:00`: 3 cảnh báo, 4 event ở cả hai bản. | ĐẠT (15/15) |

## Chạy lại

Từ thư mục gốc repo:

```powershell
python TEST/BT4/run_cases.py --case TC07 --overwrite   # một ca
python TEST/BT4/run_cases.py --overwrite               # cả 14 ca
python -m pytest TEST/BT4                              # đối chiếu, không ghi đè kết quả đã lưu
```

Không có `--overwrite` thì script từ chối ghi đè kết quả đã có. Trường thay đổi giữa các lần chạy là `run_at` trong `result.json`.

## Chạy thử bằng `main.py` và `report.py`

Mỗi ca có sẵn lệnh trong README của ca. Ví dụ ca TC07, xem việc gom nhóm (xóa file kho cũ trước khi chạy lại):

```powershell
Remove-Item output\tc07_* -ErrorAction SilentlyContinue
python main.py --detections TEST/BT4/tc07_inside_window/input.jsonl --config TEST/BT4/tc07_inside_window/config.json --alert-store output/tc07_alerts.db --alert-summary output/tc07_summary.json --show-alerts
python report.py --store output/tc07_alerts.db --config TEST/BT4/tc07_inside_window/config.json --list
```

Kết quả cần thấy: lúc chạy in một cảnh báo mới (`count=1` lúc được tạo) và dòng tổng kết `nhan 5 detection, tao 1, gom 4`; lệnh `--list` cho thấy cảnh báo đó với `count=5`.

[Về README phần kiểm thử](../README.md)
