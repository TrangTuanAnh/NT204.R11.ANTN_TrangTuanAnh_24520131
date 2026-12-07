# Kiểm thử mở rộng (`TEST/extra`)

Thư mục này chứa các bài kiểm thử bổ sung ngoài danh sách ca bắt buộc của [BT1](../BT1/README.md), [BT2](../BT2/README.md), [BT3](../BT3/README.md) và [BT4](../BT4/README.md).

| Thư mục | Nội dung | Liên quan |
| --- | --- | --- |
| [live_capture](live_capture/README.md) | Bắt gói thực tế trên Wi-Fi qua Npcap (chạy thủ công, không nằm trong pytest) | BT1 |
| [snort_community_rules](snort_community_rules/README.md) | Nạp nguyên bộ `rules/community.rules` (ca bổ sung **B1** của BT3) | BT3 |
| [mixed_traffic](mixed_traffic/README.md) | Hai bộ traffic tổng hợp ~2.000 gói kiểm tra nhiều flow đan xen, quét port, SYN flood và tấn công web | BT1–BT3 |
| [alert_report_traffic](alert_report_traffic/README.md) | Kiểm tra đầu-cuối Alert và Report trên bộ traffic lớn `scan_and_attack` | BT4 |
| [modules](modules) | Bộ unit test chi tiết theo từng module trong `src/` | BT1–BT4 |

## Ca bổ sung B1 - Bộ rule cộng đồng Snort

| Ca kiểm thử | Nội dung xác nhận | Kết quả quan sát | Đối chiếu |
| --- | --- | --- | --- |
| [B1 Bộ rule Snort](snort_community_rules/README.md) | Nạp `rules/community.rules` không làm dừng chương trình | 568 rule đều đúng cú pháp nhưng dùng keyword ngoài phạm vi nên xếp `unsupported`, thoát mã `0` | ĐẠT (10/10) |

Có thể chạy lại ca này bằng `python TEST/BT3/run_cases.py --case B1 --overwrite` và đối chiếu tự động qua [test_bt3_cases.py](../BT3/test_bt3_cases.py).

## Bộ unit test theo module (775 test)

Tất cả unit test dưới `TEST/extra/modules/` dùng dữ liệu tạo sẵn trong bộ nhớ hoặc PCAP/event tổng hợp (kèm fixture trong [conftest.py](../conftest.py)), không gửi gói ra mạng thật.

| Thư mục | Phạm vi kiểm tra | Số test |
| --- | --- | ---: |
| [modules/capture](modules/capture) | Đọc JSON Lines và bắt live với mock `AsyncSniffer` | 12 |
| [modules/parser](modules/parser) | Trích payload, Ethernet padding, HTTP, DNS (gồm MX/SOA/SRV) và SMTP | 11 |
| [modules/decoder](modules/decoder) | Decode URI/query/form (gồm charset), HTML entity, MIME, bảng mã và giới hạn byte | 37 |
| [modules/preprocessor](modules/preprocessor) | Kiểm tra trường hợp lệ, kích thước header, chuẩn hóa và chính sách `skip`/`drop` | 74 |
| [modules/flow](modules/flow) | Flow hai chiều, máy trạng thái TCP, timeout, bảng đầy và gói lệch thứ tự thời gian | 33 |
| [modules/rules](modules/rules) | Nạp file rule, phân loại `valid`/`invalid`/`unsupported`, chỉ mục và báo cáo nạp rule | 180 |
| [modules/detection](modules/detection) | So khớp header, flow, flags, dsize, content (tối ưu quay lui, đa buffer) và Detection Event | 123 |
| [modules/pipeline](modules/pipeline) | Tích hợp pipeline, cô lập lỗi và CLI `main.py` | 71 |
| [modules/alert](modules/alert) | Cấu hình, kiểm tra đầu vào, severity, lọc, gom nhóm, SQLite/JSONL và định dạng in | 183 |
| [modules/report](modules/report) | Phân tích khoảng thời gian, thống kê báo cáo và CLI `report.py` | 51 |

```powershell
python -m pytest TEST/extra                # chạy toàn bộ phần mở rộng
python -m pytest TEST/extra/modules/flow   # chạy riêng unit test một module
```

[Về README kiểm thử](../README.md)
