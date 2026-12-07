# Rules - Nạp, phân tích và lập chỉ mục rule

Module này đọc các file `.rules`, chuyển từng rule hợp lệ thành đối tượng `Rule` và nạp vào kho có chỉ mục theo giao thức và port. Module này hoàn toàn độc lập với gói tin; việc so khớp thực tế nằm ở [Detection](../detection/README.md).

```text
file .rules -> Loader -> Parser & Validator -> Repository
```

## Các file và cách gọi

| File | Vai trò |
| --- | --- |
| `loader.py` | Đọc file `.rules`, bỏ qua file bị tắt, lọc dòng trống/comment và nối rule nhiều dòng |
| `parser.py` | Tách header và phần tùy chọn, phân loại `valid` / `invalid` / `unsupported` |
| `header.py` | Phân tích 7 phần header: hành động, giao thức, IP, port, chiều |
| `options.py` | Phân tích phần tùy chọn trong ngoặc đơn và kiểm tra ràng buộc từng keyword |
| `model.py` | Định nghĩa `Rule`, `AddressSet`, `PortSet`, `ContentOption`, `FlagsOption`, `DsizeOption`, `FlowOption` |
| `repository.py` | `RuleRepository`: chỉ mục rule theo giao thức/port để lọc nhanh rule ứng viên |
| `rule_set.py` | Nối Loader -> Parser -> Repository và tạo báo cáo nạp rule |

```python
from src.config import Config
from src.rules.rule_set import load_rule_set

rule_set = load_rule_set(Config(rule_files=["rules/local.rules"]))
print(rule_set.report["summary"])
candidates = rule_set.repository.candidates("TCP", 40000, 80)
```

## Rule Loader (`loader.py`)

- Đọc các file trong `config.rule_files` (cùng `--rules`) theo đúng thứ tự cấu hình.
- Bỏ qua các file khớp tên hoặc đường dẫn trong `disabled_rule_files`.
- Bỏ dòng trống và mọi dòng bắt đầu bằng `#` (kể cả khi dòng `#` nằm xen giữa một rule đang nối nhiều dòng bằng `\`).
- Tự nối các dòng kết thúc bằng dấu `\` thành một dòng rule hoàn chỉnh.
- File rule không tồn tại hoặc không đọc được sẽ dừng sớm với mã lỗi `2`; rule sai cú pháp bên trong file chỉ được ghi nhận vào báo cáo, không làm dừng quá trình nạp.

## Rule Parser & Validator (`parser.py`)

| Kết luận | Ý nghĩa | Đưa vào kho so khớp? |
| --- | --- | --- |
| `valid` | Đúng cú pháp và mọi thành phần đều nằm trong phạm vi hỗ trợ | Có |
| `invalid` | Sai cú pháp, sai giá trị/ràng buộc, thiếu `msg`/`sid`, trùng `sid` hoặc dùng biến chưa khai báo | Không |
| `unsupported` | Đúng cú pháp nhưng dùng keyword/action/protocol ngoài phạm vi | Không (bỏ cả rule) |
| `disabled` | Rule nằm trong `disabled_sids` | Không |

**Lý do bỏ cả rule khi gặp keyword `unsupported`:** Nếu chỉ bỏ riêng keyword lạ rồi vẫn giữ lại các điều kiện còn lại, rule có thể khớp rộng hơn ý định ban đầu (ví dụ bỏ `pcre` chỉ còn `content:"GET"` sẽ khớp mọi gói GET).

### Phạm vi cú pháp hỗ trợ

| Nhóm | Thành phần |
| --- | --- |
| Header | Action `alert`; protocol `tcp`, `udp`, `ip`; địa chỉ `any`/`ANY`, IPv4, CIDR; port `any`/`ANY`, port đơn, khoảng `a:b`, `:b`, `a:`; chiều `->`, `<>` |
| Biểu thức header | Biến `$TEN` (khai báo trong `rule_variables`), danh sách `[a, b]` (cho phép có khoảng trắng sau dấu phẩy) và phủ định `!a` |
| Thông tin rule | `msg` (bắt buộc, không được rỗng), `sid` (bắt buộc, số nguyên >= 1), `rev` |
| Nội dung | `content` (hỗ trợ hex `\|00 FF\|` và phủ định `!`), `nocase`, `offset`, `depth`, `distance`, `within` |
| Gói tin & flow | `flags`, `dsize`, `flow` (`to_server`, `to_client`, `established`, `not_established`) |
| Phân loại | `classtype`, `priority` |

### Quy tắc kiểm tra chi tiết

- Trong `content`, các ký tự `;`, `\`, `"` và `:` muốn viết nguyên văn cần có `\` đứng trước; phần byte hex đặt trong cặp `|...|`.
- Các modifier (`nocase`, `offset`, `depth`, `distance`, `within`) phải đứng sau một `content`. Riêng `distance` và `within` chỉ được dùng từ `content` thứ hai trở đi (vì tính tương đối theo `content` đứng trước).
- Không dùng chung `offset`/`depth` với `distance`/`within` trên cùng một `content`.
- `depth` và `within` phải từ `max(1, độ dài pattern)` đến `65535`; `offset` và `distance` nhận khoảng `-65535..65535`.
- `flags:0` (gói không có cờ nào) chỉ đi một mình hoặc với phủ định `flags:!0` (gói có ít nhất một cờ); không kết hợp với `+` hay `*`.
- Tùy chọn cuối cùng trong ngoặc đơn có thể bỏ dấu `;` ở cuối.

## Rule Repository & Báo cáo nạp rule

- `RuleRepository` nhóm các rule theo giao thức (`tcp`, `udp`, `ip`) và lập chỉ mục theo port đơn lẻ của đích (hoặc nguồn nếu đích không phải danh sách port đơn lẻ). Rule dùng `any`, khoảng port hoặc phủ định nằm ở danh sách chung của nhóm giao thức.
- Khi gọi `candidates(protocol, src_port, dst_port)`, kho lấy rule thuộc giao thức tương ứng + nhóm `ip`, lọc nhanh theo port nguồn/đích (xử lý tự nhiên cho cả chiều `<>`) và trả về theo đúng thứ tự lúc nạp.
- `load_rule_set` tổng hợp toàn bộ thống kê (`files`, `summary`, `unsupported_keywords`, `rules`) để ghi vào file `--rule-report`; `main.py` in tóm tắt cùng tối đa 20 cảnh báo đầu ra `stderr`.

[Quay lại kiến trúc chung](../../README.md)
