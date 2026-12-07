# Bài tập 3 - Các ca kiểm thử bắt buộc

Thư mục này lưu kết quả 14 ca kiểm thử bắt buộc của Bài tập 3 (Core Engine). Ca bổ sung chạy với bộ rule cộng đồng của Snort được đặt tại [extra/snort_community_rules](../extra/snort_community_rules/README.md).

Mỗi ca có gói tin PCAP tổng hợp dựng bằng Scapy, file `.rules`, cấu hình, kết quả mong đợi khai báo trong [cases.py](cases.py), kết quả chương trình ghi ra và README riêng. Các bộ đếm `rejected`, `content_checks`, `candidate_rules` lấy từ mục `engine` trong `rule_report.json`.

| Ca | Nội dung xác nhận | Kết quả quan sát | Đối chiếu |
| --- | --- | --- | --- |
| [01 Nạp file rule](case01_rule_loading/README.md) | Lọc comment/dòng trống, ghép rule nhiều dòng, bật/tắt bằng config | 3 dòng comment và 2 dòng trống bị bỏ; rule nhiều dòng được ghép; rule/file tắt bị bỏ qua | ĐẠT (21/21) |
| [02 Rule sai cú pháp](case02_syntax_errors/README.md) | Rule sai mang status `invalid` kèm lý do; engine chạy tiếp | 12 rule sai có lý do riêng; rule hợp lệ đứng sau vẫn nạp và khớp bình thường | ĐẠT (22/22) |
| [03 Keyword ngoài phạm vi](case03_out_of_scope_keywords/README.md) | Rule có thành phần ngoài phạm vi bị xếp `unsupported` | `pcre`, `byte_test`, `http_uri`, `metadata`, `drop`, `icmp`, `flow:from_client` đều bị bỏ | ĐẠT (17/17) |
| [04 Parse header](case04_header_object/README.md) | Parse đúng `any`, IP đơn, CIDR, port đơn, khoảng port | `10.0.0.5` -> `10.0.0.5/32`; `:1023` -> `[0, 1023]`; `1024:` -> `[1024, 65535]` | ĐẠT (23/23) |
| [05 Direction](case05_direction/README.md) | Chiều `->` một chiều và `<>` hai chiều | Rule `->` khớp 1 gói; rule `<>` khớp 2 gói kèm `reversed_direction`; client khác không khớp | ĐẠT (12/12) |
| [06 Indexer](case06_indexer/README.md) | Lập chỉ mục chọn đúng rule theo IP, TCP, UDP và any | Đúng tập rule cho cả 8 gói (ICMP chỉ xét rule `ip`); 20 lượt xét thay vì 64 | ĐẠT (13/13) |
| [07 Header không khớp](case07_header_mismatch/README.md) | Rule trượt header không đi tới bước tìm content | 2 rule loại ở chỉ mục, 2 rule loại ở header; `content_checks == 1` dù 5 rule có chuỗi khớp | ĐẠT (10/10) |
| [08 flow](case08_flow/README.md) | `flow:to_server,established` khớp đúng theo Flow Tracker | Gói SYN không khớp; request khớp `to_server`; response khớp `to_client`; FIN kèm dữ liệu vẫn `established` | ĐẠT (16/16) |
| [09 nocase](case09_nocase/README.md) | Phân biệt và không phân biệt hoa thường với `nocase` | `admin` không `nocase` trượt `/ADMIN`; có `nocase` khớp ở byte 5; viết hex cho kết quả tương đương | ĐẠT (8/8) |
| [10 offset/depth](case10_offset_depth/README.md) | Giới hạn vùng tìm kiếm tuyệt đối từ đầu buffer | 2 rule khớp; 4 rule trượt vì vùng tìm không chứa trọn chuỗi | ĐẠT (7/7) |
| [11 distance/within](case11_distance_within/README.md) | Tìm kiếm tương đối giữa các `content` liên tiếp | 4 rule khớp (gồm cả quay lui và `distance` âm); 2 rule không khớp | ĐẠT (12/12) |
| [12 flags và dsize](case12_flags_dsize/README.md) | So khớp cờ TCP và kích thước payload | Đúng mọi dạng `flags` (`+`, `*`, `!`, `0`, cờ bỏ qua) và `dsize` (`=`, `>`, `<`, `min<>max`) | ĐẠT (11/11) |
| [13 Nhiều rule](case13_several_rules/README.md) | Một event khớp đồng thời nhiều rule | Gói GET sinh đủ 4 Detection Event; rule không thỏa không sinh kết quả | ĐẠT (12/12) |
| [14 Detection Event](case14_detection_event/README.md) | Đủ `sid`, `msg`, `flow`, 5-tuple, protocol và chi tiết khớp | Đủ mọi trường; `../` khớp trong `payload` ở byte 5, `..%2f` khớp qua vùng `application` | ĐẠT (22/22) |

## Chạy lại và kiểm thử

```powershell
python TEST/BT3/run_cases.py --case 07 --overwrite   # tạo lại một ca
python TEST/BT3/run_cases.py --overwrite             # tạo lại cả 14 ca và ca B1
python -m pytest TEST/BT3                            # đối chiếu bằng pytest
```

## Chạy thử nhanh bằng `main.py`

Lưu ý: chương trình ghi nối tiếp vào các file output, nên xóa file demo cũ trước khi chạy lại (`Remove-Item output\demo_* -ErrorAction SilentlyContinue`).

### 1. Phát hiện Directory traversal ([ca 14](case14_detection_event/README.md))

```powershell
python main.py --pcap TEST/BT3/case14_detection_event/input.pcap --rules TEST/BT3/case14_detection_event/input.rules --output output/demo_events.jsonl --flow-output output/demo_flows.jsonl --detection-output output/demo_detections.jsonl --rule-report output/demo_rule_report.json
Get-Content output/demo_detections.jsonl | ForEach-Object { ($_ | ConvertFrom-Json) | Select-Object packet_id, sid, msg, src_ip, dst_ip, flow_id }
```

Kết quả tạo 2 Detection Event cho rule `100001` trên luồng `10.0.0.5:52133 -> 192.168.1.20:80` (gói 4 khớp `../` trực tiếp ở `payload`, gói 5 khớp `..%2f` sau giải mã ở `application`).

### 2. Rule sai cú pháp không làm dừng chương trình ([ca 02](case02_syntax_errors/README.md))

```powershell
python main.py --pcap TEST/BT3/case02_syntax_errors/input.pcap --rules TEST/BT3/case02_syntax_errors/input.rules --config TEST/BT3/case02_syntax_errors/config.json --output output/demo_e2.jsonl --flow-output output/demo_f2.jsonl --detection-output output/demo_d2.jsonl --rule-report output/demo_r2.json
```

Màn hình báo `2 hop le, 12 sai cu phap` kèm lý do từng rule sai; 2 rule hợp lệ vẫn được dùng để phát hiện gói tin.

### 3. Nạp bộ rule cộng đồng của Snort ([ca B1](../extra/snort_community_rules/README.md))

```powershell
python main.py --pcap TEST/extra/snort_community_rules/input.pcap --rules rules/community.rules --output output/demo_e3.jsonl --flow-output output/demo_f3.jsonl --detection-output output/demo_d3.jsonl --rule-report output/demo_r3.json
```

Màn hình báo `0 hop le, 0 sai cu phap, 568 ngoai pham vi (da bo)` vì toàn bộ 568 rule đều có keyword ngoài phạm vi (xem thêm [Giới hạn hiện tại](../../README.md#giới-hạn-hiện-tại)).

[Về README kiểm thử](../README.md)
