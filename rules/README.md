# Bộ rule Snort

Thư mục này chứa bộ rule cộng đồng (Community Rules) của Snort dùng để thử nghiệm phần nạp rule của Core Engine. Hệ thống không viết cứng chữ ký tấn công trong code mà đọc hoàn toàn từ các file `.rules`.

| File | Nội dung |
| --- | --- |
| `community.rules` | Bộ rule cộng đồng của Snort 2 (giữ nguyên gốc, không chỉnh sửa) |
| `LICENSE` | Giấy phép GNU GPL v2 đi kèm bộ rule |
| `AUTHORS` | Danh sách tác giả bộ rule |

## Nguồn tải và mã kiểm tra

- Nguồn: `https://www.snort.org/downloads/community/community-rules.tar.gz` (tải ngày 02/11/2026).
- SHA-256 file nén: `631d4251af4af8528a83fb43f9255ae6cbbce37b853dbe00dbfc9d86e1f6685f`.
- SHA-256 `community.rules`: `21d3087b048c849f6484f91fff959f2b6ab343a454df8a766616c5f3e777f2f7`.

## Kết quả khi nạp vào hệ thống

Chạy thử với bộ rule này trên PCAP mẫu:

```powershell
python main.py --pcap TEST/extra/snort_community_rules/input.pcap --rules rules/community.rules --output output/snort_events.jsonl --flow-output output/snort_flows.jsonl --detection-output output/snort_detections.jsonl --rule-report output/snort_rule_report.json
```

File có 4.038 dòng, trong đó có 568 rule đang bật (còn lại là comment hoặc rule bị tắt sẵn bằng dấu `#`):

| Kết quả | Số rule |
| --- | ---: |
| `valid` | 0 |
| `invalid` | 0 |
| `unsupported` | 568 |

Cả 568 rule đều đúng cú pháp nhưng bị đánh dấu `unsupported` vì có chứa các keyword ngoài phạm vi hỗ trợ (toàn bộ 568 rule đều có `metadata`). Thống kê các keyword gặp nhiều nhất:

| Keyword | Số rule sử dụng |
| --- | ---: |
| `metadata` | 568 |
| `fast_pattern` | 425 |
| `reference` | 423 |
| `http_uri` | 216 |
| `flowbits` | 199 |
| `pcre` | 185 |

Vì nguyên tắc an toàn là bỏ cả rule nếu có thành phần ngoài phạm vi (tránh khớp rộng sai ý định), không rule nào trong file này được đưa vào so khớp. Chi tiết xem trong [kết quả lưu tại TEST/extra/snort_community_rules](../TEST/extra/snort_community_rules/README.md).

Các rule tự viết trong phạm vi hỗ trợ vẫn chạy bình thường qua `--rules`, xem thêm ví dụ ở [TEST/BT3](../TEST/BT3/README.md).

[Về trang chính](../README.md)
