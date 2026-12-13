# Kiểm thử Bài tập 3: nạp và so khớp rule

Thư mục này gồm 14 ca theo yêu cầu đề bài. Tất cả đều đạt. Cột cuối là số giá trị khớp với đáp án trên tổng số giá trị được kiểm tra.

| Ca kiểm thử | Nội dung kiểm tra | Đối chiếu đạt |
| --- | --- | ---: |
| [01 Nạp file rule](case01_rule_loading/README.md) | Lọc comment/dòng trống, ghép rule nhiều dòng, bật/tắt bằng config | 21/21 |
| [02 Rule sai cú pháp](case02_syntax_errors/README.md) | Rule sai mang status `invalid` kèm lý do; engine chạy tiếp | 22/22 |
| [03 Keyword ngoài phạm vi](case03_out_of_scope_keywords/README.md) | Rule có thành phần ngoài phạm vi bị xếp `unsupported` | 17/17 |
| [04 Parse header](case04_header_object/README.md) | Parse đúng `any`, IP đơn, CIDR, port đơn, khoảng port | 23/23 |
| [05 Direction](case05_direction/README.md) | Chiều `->` một chiều và `<>` hai chiều | 12/12 |
| [06 Indexer](case06_indexer/README.md) | Lập chỉ mục chọn đúng rule theo IP, TCP, UDP và any | 13/13 |
| [07 Header không khớp](case07_header_mismatch/README.md) | Rule trượt header không đi tới bước tìm content | 10/10 |
| [08 flow](case08_flow/README.md) | `flow:to_server,established` khớp đúng theo Flow Tracker | 16/16 |
| [09 nocase](case09_nocase/README.md) | Phân biệt và không phân biệt hoa thường với `nocase` | 8/8 |
| [10 offset/depth](case10_offset_depth/README.md) | Giới hạn vùng tìm kiếm tuyệt đối từ đầu buffer | 7/7 |
| [11 distance/within](case11_distance_within/README.md) | Tìm kiếm tương đối giữa các `content` liên tiếp | 12/12 |
| [12 flags và dsize](case12_flags_dsize/README.md) | So khớp cờ TCP và kích thước payload | 11/11 |
| [13 Nhiều rule](case13_several_rules/README.md) | Một event khớp đồng thời nhiều rule | 12/12 |
| [14 Detection Event](case14_detection_event/README.md) | Đủ `sid`, `msg`, `flow`, 5-tuple, protocol và chi tiết khớp | 22/22 |

Chi tiết từng giá trị nằm trong README của mỗi ca. Đầu vào và đáp án được khai báo trong [cases.py](cases.py). Ca bổ sung B1, nạp bộ rule cộng đồng của Snort, nằm ở [extra/snort_community_rules](../extra/snort_community_rules/README.md).

## Chạy lại

```powershell
python -m pytest TEST/BT3                            # đối chiếu, không ghi đè
python TEST/BT3/run_cases.py --case 07 --overwrite   # tạo lại một ca
python TEST/BT3/run_cases.py --overwrite             # tạo lại cả 14 ca và ca B1
```

## Chạy thử bằng `main.py`

Chương trình ghi nối tiếp vào file kết quả, nên xóa file của lần chạy trước để dễ theo dõi:

```powershell
Remove-Item output\demo_* -ErrorAction SilentlyContinue
```

### Phát hiện directory traversal

[Ca 14](case14_detection_event/README.md) có hai request tấn công, một viết thẳng `../` và một viết `..%2f`:

```powershell
python main.py --pcap TEST/BT3/case14_detection_event/input.pcap --rules TEST/BT3/case14_detection_event/input.rules --output output/demo_events.jsonl --flow-output output/demo_flows.jsonl --detection-output output/demo_detections.jsonl --rule-report output/demo_rule_report.json
Get-Content output/demo_detections.jsonl | ForEach-Object { ($_ | ConvertFrom-Json) | Select-Object packet_id, sid, msg, src_ip, dst_ip, flow_id }
```

Rule `100001` khớp với cả hai. Gói 4 khớp trên byte gốc, gói 5 khớp trên nội dung đã giải mã.

### Nạp file có rule sai

[Ca 02](case02_syntax_errors/README.md) có 12 rule sai cú pháp xen với 2 rule đúng:

```powershell
python main.py --pcap TEST/BT3/case02_syntax_errors/input.pcap --rules TEST/BT3/case02_syntax_errors/input.rules --config TEST/BT3/case02_syntax_errors/config.json --output output/demo_e2.jsonl --flow-output output/demo_f2.jsonl --detection-output output/demo_d2.jsonl --rule-report output/demo_r2.json
```

Màn hình báo `2 hop le, 12 sai cu phap` kèm lý do của từng rule sai. Hai rule đúng vẫn được dùng để phát hiện.

### Nạp bộ rule cộng đồng của Snort

```powershell
python main.py --pcap TEST/extra/snort_community_rules/input.pcap --rules rules/community.rules --output output/demo_e3.jsonl --flow-output output/demo_f3.jsonl --detection-output output/demo_d3.jsonl --rule-report output/demo_r3.json
```

Màn hình báo `0 hop le, 0 sai cu phap, 568 ngoai pham vi (da bo)`, do mọi rule trong file đều dùng từ khóa chưa hỗ trợ (xem [Giới hạn hiện tại](../../README.md#giới-hạn-hiện-tại)).

[Về trang kiểm thử](../README.md)
