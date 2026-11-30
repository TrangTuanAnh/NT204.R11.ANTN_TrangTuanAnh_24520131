# Alert và Report trên traffic lớn

Chạy PCAP của bộ [scan_and_attack](../mixed_traffic/scan_and_attack/README.md) (2.013 gói: quét port, SYN flood, dò mật khẩu, tấn công web) qua toàn bộ hệ thống: so khớp rule, quản lý cảnh báo rồi xuất báo cáo. Đây là kiểm thử bổ sung, ngoài 14 ca bắt buộc trong [TEST/BT4](../../BT4/README.md).

Cấu hình: cửa sổ gom 10 giây, báo cáo theo phút. 444 lần khớp rule được gom thành **236 cảnh báo** mang 444 event (bị lọc: 0).

## Vì sao kết quả đối chiếu đáng tin

Đáp án không lấy từ output của module Alert hay Report: danh sách gói khớp rule là đáp án đã lưu của bộ traffic (tính bằng điều kiện rule viết riêng), thời điểm và địa chỉ đọc thẳng từ PCAP bằng Scapy, việc lọc, gom nhóm và đếm được viết lại trong [run_traffic.py](run_traffic.py). Bài kiểm thử [test_alert_report_traffic.py](test_alert_report_traffic.py) còn thử nhiều cấu hình khác: cửa sổ ngắn, cửa sổ dài, tắt gom, lọc theo mức và theo sid, kho JSON Lines.

## Chạy lại

```powershell
python TEST/extra/alert_report_traffic/run_traffic.py               # chạy và đối chiếu
python TEST/extra/alert_report_traffic/run_traffic.py --overwrite   # ghi lại kết quả đã lưu
```

## Kết quả: ĐẠT (13/13)

| Phép đối chiếu | Kết quả |
| --- | --- |
| số lần khớp đưa vào Alert | ĐẠT |
| số cảnh báo tạo mới | ĐẠT |
| số lần khớp được gom | ĐẠT |
| số lần khớp bị lọc | ĐẠT |
| không event nào bị từ chối | ĐẠT |
| từng cảnh báo (khóa, mức, count, thời gian) | ĐẠT |
| alert_id không trùng | ĐẠT |
| tổng số cảnh báo và event trong báo cáo | ĐẠT |
| phân bố severity | ĐẠT |
| top_sids | ĐẠT |
| top_source_ips | ĐẠT |
| top_destination_ips | ĐẠT |
| cảnh báo theo phút | ĐẠT |

## Các file

- `config.json`: cấu hình của lần chạy.
- `alerts.jsonl`: nội dung kho cảnh báo.
- `alert_summary.json`: số lần khớp nhận vào, tạo mới, gom, bị lọc.
- `report.txt`, `report.json`: báo cáo.
- `result.json`: kết quả đối chiếu.

[Về README phần mở rộng](../README.md)
