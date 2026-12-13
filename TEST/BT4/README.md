# Kiểm thử Bài tập 4: cảnh báo và báo cáo

Thư mục này gồm 14 ca theo yêu cầu đề bài. Tất cả đều đạt. Cột cuối là số giá trị khớp với đáp án trên tổng số giá trị được kiểm tra.

| Ca kiểm thử | Nội dung kiểm tra | Đối chiếu đạt |
| --- | --- | ---: |
| [TC01 Detection Event hợp lệ](tc01_valid_detection/README.md) | Alert Object đủ trường bắt buộc, `alert_id` duy nhất | 26/26 |
| [TC02 Priority -> severity](tc02_priority_severity/README.md) | Ánh xạ mức nghiêm trọng theo cấu hình | 21/21 |
| [TC03 Event thiếu trường](tc03_missing_fields/README.md) | Không crash; đánh dấu `rejected`/`partial` kèm lý do | 24/24 |
| [TC04 Lọc theo severity](tc04_severity_filter/README.md) | Cảnh báo dưới ngưỡng `min_severity` bị loại | 12/12 |
| [TC05 Lọc theo SID](tc05_sid_filter/README.md) | SID trong `suppressed_sids` không được lưu | 9/9 |
| [TC06 Hai event khác nhau](tc06_different_events/README.md) | Khác khóa gom nhóm tạo cảnh báo độc lập | 12/12 |
| [TC07 Lặp trong cửa sổ](tc07_inside_window/README.md) | Gom đúng `count`, `first_seen`, `last_seen` | 13/13 |
| [TC08 Ngoài cửa sổ](tc08_outside_window/README.md) | Vượt quá cửa sổ tạo nhóm mới | 15/15 |
| [TC09 Repository](tc09_repository/README.md) | Lưu và đọc lại không mất trường | 24/24 |
| [TC10 Query](tc10_query/README.md) | Truy vấn theo thời gian và bộ lọc | 11/11 |
| [TC11 Thống kê severity](tc11_severity_statistics/README.md) | Tổng và phân bố severity đúng | 11/11 |
| [TC12 Top SID/IP](tc12_top_n/README.md) | Xếp hạng Top-N và xử lý đồng hạng | 10/10 |
| [TC13 Giao thức và thời gian](tc13_protocol_time/README.md) | Thống kê giao thức và timeline theo giờ/phút | 9/9 |
| [TC14 Report output](tc14_report_output/README.md) | Nhất quán giữa báo cáo chữ và JSON | 15/15 |

Chi tiết từng giá trị nằm trong README của mỗi ca. Đầu vào là các Detection Event soạn sẵn, đưa vào qua `--detections`, nên phần cảnh báo được kiểm tra độc lập với phần so khớp rule. Kiểm thử từ gói tin đến báo cáo nằm ở [extra/alert_report_traffic](../extra/alert_report_traffic/README.md).

Ngoài đáp án khai báo trong [cases.py](cases.py), [run_cases.py](run_cases.py) còn tự tính lại số liệu từ danh sách cảnh báo rồi so với báo cáo. Nội dung kho SQLite được lưu thêm dưới dạng `alerts.jsonl` để đọc được trên Git.

## Chạy lại

```powershell
python -m pytest TEST/BT4                              # đối chiếu, không ghi đè
python TEST/BT4/run_cases.py --case TC07 --overwrite   # tạo lại một ca
python TEST/BT4/run_cases.py --overwrite               # tạo lại cả 14 ca
```

## Chạy thử việc gộp cảnh báo

[Ca TC07](tc07_inside_window/README.md) có năm lần khớp giống nhau trong vòng 60 giây:

```powershell
Remove-Item output\tc07_* -ErrorAction SilentlyContinue
python main.py --detections TEST/BT4/tc07_inside_window/input.jsonl --config TEST/BT4/tc07_inside_window/config.json --alert-store output/tc07_alerts.db --alert-summary output/tc07_summary.json --show-alerts
python report.py --store output/tc07_alerts.db --config TEST/BT4/tc07_inside_window/config.json --list
```

Lệnh đầu in một cảnh báo với `count=1`, vì cảnh báo được in ngay khi tạo, rồi báo `nhan 5 detection, tao 1, gom 4`. Lệnh sau đọc lại từ kho và hiện `count=5`.

[Về trang kiểm thử](../README.md)
