# Rules

Module này đọc file `.rules`, kiểm tra cú pháp từng rule và lập chỉ mục để tra nhanh. Việc so khớp với gói tin nằm ở [Detection](../detection/README.md).

```python
from src.config import Config
from src.rules.rule_set import load_rule_set

rule_set = load_rule_set(Config(rule_files=["rules/local.rules"]))
print(rule_set.report["summary"])
candidates = rule_set.repository.candidates("TCP", 40000, 80)
```

| File | Công dụng |
| --- | --- |
| `loader.py` | Đọc file, bỏ comment, nối rule viết trên nhiều dòng |
| `parser.py` | Phân tích một rule và kết luận rule có dùng được không |
| `header.py`, `options.py` | Phân tích phần header và phần trong ngoặc |
| `model.py` | Các lớp dữ liệu như `Rule`, `AddressSet`, `ContentOption` |
| `repository.py` | Lưu rule hợp lệ và lập chỉ mục |
| `rule_set.py` | Kết hợp các bước trên và tạo báo cáo nạp rule |

## Kết quả kiểm tra rule

| Kết luận | Ý nghĩa |
| --- | --- |
| `valid` | Dùng được |
| `invalid` | Sai cú pháp, sai giá trị, thiếu `msg` hoặc `sid`, trùng `sid`, dùng biến chưa khai báo |
| `unsupported` | Đúng cú pháp nhưng có thành phần ngoài phạm vi |
| `disabled` | Bị tắt bằng `disabled_sids` |

Chỉ rule `valid` được đưa vào so khớp. Các rule còn lại được ghi vào báo cáo kèm lý do và không ảnh hưởng đến rule khác trong file. Riêng trường hợp file rule không tồn tại hoặc không đọc được, chương trình dừng với mã thoát 2.

Rule `unsupported` bị bỏ toàn bộ thay vì chỉ bỏ phần không hỗ trợ. Ví dụ, rule gồm `content:"GET"` và `pcre` mà bỏ `pcre` thì sẽ khớp với mọi request GET.

## Cú pháp được hỗ trợ

| Nhóm | Thành phần |
| --- | --- |
| Hành động | `alert` |
| Giao thức | `tcp`, `udp`, `ip` |
| Địa chỉ | `any`, IPv4, CIDR |
| Cổng | `any`, cổng đơn, khoảng `a:b`, `:b`, `a:` |
| Kết hợp địa chỉ, cổng | Danh sách `[a, b]`, phủ định `!a`, biến `$TEN` khai báo trong `rule_variables` |
| Chiều | `->`, `<>` |
| Nội dung | `content`, `nocase`, `offset`, `depth`, `distance`, `within` |
| Gói tin | `flags`, `dsize` |
| Luồng | `flow` với `to_server`, `to_client`, `established`, `not_established` |
| Thông tin | `msg`, `sid`, `rev`, `classtype`, `priority` |

Một số ràng buộc khi viết rule:

- Trong `content`, byte được viết dạng hex giữa hai dấu gạch đứng, ví dụ `"|0D 0A|"`. Các ký tự `;`, `"`, `\` và `|` phải có `\` đứng trước.
- `nocase`, `offset`, `depth`, `distance` và `within` áp dụng cho `content` đứng ngay trước nó.
- `offset` và `depth` tính từ đầu dữ liệu; `distance` và `within` tính từ chỗ khớp của `content` trước, nên chỉ dùng được từ `content` thứ hai. Không dùng chung hai cách tính này trên một `content`.
- `depth` và `within` không được nhỏ hơn độ dài chuỗi cần tìm.
- `flags:0` nghĩa là gói không có cờ nào, `flags:!0` là có ít nhất một cờ.

## Chỉ mục

Rule được xếp theo giao thức và cổng. Khi có gói tin, `candidates()` trả về những rule có thể khớp theo hai tiêu chí này, giữ nguyên thứ tự lúc nạp. Rule dùng `any`, khoảng cổng hoặc phủ định nằm trong danh sách chung của giao thức và luôn được xem xét. Trong [ca kiểm thử 06](../../TEST/BT3/case06_indexer/README.md), chỉ mục giảm số lượt xét rule từ 64 xuống 20.

## Báo cáo nạp rule

`load_rule_set` trả về báo cáo gồm số rule theo từng kết luận, các từ khóa chưa hỗ trợ và kết quả của từng rule. `main.py` ghi báo cáo này vào file `--rule-report` và in tóm tắt ra màn hình.

[Về trang chính](../../README.md)
