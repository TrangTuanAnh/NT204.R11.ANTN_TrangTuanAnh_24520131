# Bài tập 4 - Các ca kiểm thử bắt buộc

Thư mục này lưu kết quả 14 ca kiểm thử bắt buộc `TC01`–`TC14` cho phần Alert Manager và Report. Phần tích hợp từ gói tin PCAP tới báo cáo trên traffic lớn nằm ở [extra/alert_report_traffic](../extra/alert_report_traffic/README.md).

- Mỗi ca đưa các Detection Event mẫu vào qua `main.py --detections` và kiểm tra kết quả truy vấn/báo cáo bằng `report.py`.
- Giá trị mong đợi được khai báo trong [cases.py](cases.py); ngoài ra [run_cases.py](run_cases.py) tự tính lại số liệu độc lập từ `alerts.jsonl` để đối chiếu chéo với cả báo cáo JSON và báo cáo chữ.
- Nội dung kho SQLite được xuất sang `alerts.jsonl` để tiện đọc và theo dõi trong Git.

| Ca | Nội dung xác nhận | Kết quả quan sát | Đối chiếu |
| --- | --- | --- | --- |
| [TC01 Detection Event hợp lệ](tc01_valid_detection/README.md) | Alert Object đủ trường bắt buộc, `alert_id` duy nhất | Hai cảnh báo `A000001`, `A000002` chép đúng thông tin; priority `1` thành `CRITICAL` | ĐẠT (26/26) |
| [TC02 Priority -> severity](tc02_priority_severity/README.md) | Ánh xạ mức nghiêm trọng theo cấu hình | Đúng cả 9 mức: bảng tùy chỉnh, priority ngoài bảng, classtype và mức mặc định | ĐẠT (21/21) |
| [TC03 Event thiếu trường](tc03_missing_fields/README.md) | Không crash; đánh dấu `rejected`/`partial` kèm lý do | 6 dòng bị từ chối kèm lý do, 2 cảnh báo `partial`, event đúng ở cuối vẫn lưu bình thường | ĐẠT (24/24) |
| [TC04 Lọc theo severity](tc04_severity_filter/README.md) | Cảnh báo dưới ngưỡng `min_severity` bị loại | Chỉ `CRITICAL` và `HIGH` được lưu; 3 event dưới ngưỡng bị lọc | ĐẠT (12/12) |
| [TC05 Lọc theo SID](tc05_sid_filter/README.md) | SID trong `suppressed_sids` không được lưu | Hai lần khớp của SID bị chặn đều bị bỏ qua; truy vấn SID đó trả rỗng | ĐẠT (9/9) |
| [TC06 Hai event khác nhau](tc06_different_events/README.md) | Khác khóa gom nhóm tạo cảnh báo độc lập | Khác `sid`, `src_ip` hoặc `dst_ip` đều sinh cảnh báo riêng với `count=1` | ĐẠT (12/12) |
| [TC07 Lặp trong cửa sổ](tc07_inside_window/README.md) | Gom đúng `count`, `first_seen`, `last_seen` | 1 cảnh báo `count=5` từ giây 0 đến 60 (gồm cả event đến lệch thứ tự) | ĐẠT (13/13) |
| [TC08 Ngoài cửa sổ](tc08_outside_window/README.md) | Vượt quá cửa sổ tạo nhóm mới | Tách thành 3 cảnh báo có `count` lần lượt `2`, `2`, `1` | ĐẠT (15/15) |
| [TC09 Repository](tc09_repository/README.md) | Lưu và đọc lại không mất trường | SQLite và JSON Lines cho cùng dữ liệu (tiếng Việt, IPv6, `null`, `reasons`); ID không trùng qua 2 lần chạy | ĐẠT (24/24) |
| [TC10 Query](tc10_query/README.md) | Truy vấn theo thời gian và bộ lọc | 8 truy vấn đúng theo thời gian, severity, SID, IP, biên phút/ngày và khoảng trống | ĐẠT (11/11) |
| [TC11 Thống kê severity](tc11_severity_statistics/README.md) | Tổng và phân bố severity đúng | 7 cảnh báo, 10 event; khoảng `08:00–08:59` loại trừ đúng cảnh báo lúc `10:00` | ĐẠT (11/11) |
| [TC12 Top SID/IP](tc12_top_n/README.md) | Xếp hạng Top-N và xử lý đồng hạng | Top-3 SID, classtype, IP nguồn và IP đích đúng thứ tự | ĐẠT (10/10) |
| [TC13 Giao thức và thời gian](tc13_protocol_time/README.md) | Thống kê giao thức và timeline theo giờ/phút | TCP 3, UDP 2, IP 1; chia đúng 3 mốc giờ và thống kê theo phút | ĐẠT (9/9) |
| [TC14 Report output](tc14_report_output/README.md) | Nhất quán giữa báo cáo chữ và JSON | Khoảng `15–16/11` theo `+07:00`: 3 cảnh báo, 4 event khớp nhau ở cả 2 bản | ĐẠT (15/15) |

## Chạy lại và kiểm thử

```powershell
python TEST/BT4/run_cases.py --case TC07 --overwrite   # tạo lại một ca
python TEST/BT4/run_cases.py --overwrite               # tạo lại cả 14 ca
python -m pytest TEST/BT4                              # đối chiếu bằng pytest
```

## Chạy thử nhanh ca TC07

```powershell
Remove-Item output\tc07_* -ErrorAction SilentlyContinue
python main.py --detections TEST/BT4/tc07_inside_window/input.jsonl --config TEST/BT4/tc07_inside_window/config.json --alert-store output/tc07_alerts.db --alert-summary output/tc07_summary.json --show-alerts
python report.py --store output/tc07_alerts.db --config TEST/BT4/tc07_inside_window/config.json --list
```

Khi chạy, màn hình in 1 cảnh báo mới tạo (`count=1`) và dòng tổng kết `nhan 5 detection, tao 1, gom 4`; lệnh `report.py --list` hiển thị cảnh báo đó với `count=5`.

[Về README kiểm thử](../README.md)
