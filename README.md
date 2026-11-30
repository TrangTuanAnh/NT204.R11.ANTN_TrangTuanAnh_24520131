# Hệ thống IDS - Capture, Parser, Decoder, Preprocessor, Flow Tracker, Core Engine, Alert & Report

- Chương trình Python thu thập gói tin từ **card mạng đang hoạt động** hoặc **file PCAP** (hoặc đọc **event có sẵn** từ file JSON Lines), phân tích IPv4, TCP/UDP, HTTP/1.x, DNS, SMTP, giải mã dữ liệu ứng dụng, kiểm tra và chuẩn hóa event, gom các gói thành **flow hai chiều**, rồi so khớp với **rule Snort** để sinh **Detection Event**. Kết quả được ghi thành **JSON Lines - mỗi dòng một JSON**: một file event (mỗi gói một dòng), một file tổng kết flow (mỗi flow một dòng) và một file Detection Event (mỗi lần rule khớp một dòng).
- Từ Bài tập 4, Detection Event được chuyển thành **cảnh báo**: phân mức nghiêm trọng, lọc, gom các lần khớp lặp lại, lưu vào **SQLite** hoặc JSON Lines. Chương trình [report.py](report.py) đọc kho cảnh báo và xuất **báo cáo** chữ cùng JSON theo khoảng thời gian.

```mermaid
flowchart LR
    live[Card mạng] --> capture
    pcap[File PCAP] --> capture
    capture --> parser
    parser --> decoder
    events[File event JSON Lines] --> decoder
    decoder --> preprocessor
    preprocessor --> flow[flow tracker]
    rulefiles[File .rules] --> rules[rules]
    flow --> detection
    rules --> detection
    flow --> out1[("Event: output/ids.jsonl")]
    flow --> out2[("Flow: output/flows.jsonl")]
    detection --> out3[("Detection Event: output/detections.jsonl")]
    detection --> alert[alert]
    saved[File Detection Event] --> alert
    alert --> store[("Kho cảnh báo: output/alerts.db")]
    store --> report[report.py]
    report --> out4[("Báo cáo: chữ và JSON")]
```

Hình dưới ghi thêm kiểu dữ liệu đi qua từng bước và nơi nạp rule; bảng giải thích từng bước nằm ở [mục 5](#đường-đi-của-một-gói-tin).

![Luồng dữ liệu của hệ thống IDS: nguồn vào, các bước xử lý, kho rule, cảnh báo, báo cáo và các file kết quả](images/README/he-thong.svg)

| Bài tập | Nội dung | Module | Kiểm thử |
| --- | --- | --- | --- |
| 1 | Packet Capture & Parser | [capture](src/capture/README.md), [parser](src/parser/README.md), [output](src/output/README.md) | 12 ca bắt buộc trong [TEST/BT1](TEST/BT1/README.md); bắt gói thật trên Wi-Fi trong [TEST/extra](TEST/extra/README.md) |
| 2 | Decoder, Preprocessor & Flow/Connection Tracker | [decoder](src/decoder/README.md), [preprocessor](src/preprocessor/README.md), [flow](src/flow/README.md), [pipeline](src/pipeline.py), [config](src/config.py) | 14 ca bắt buộc T01–T14 trong [TEST/BT2](TEST/BT2/README.md) |
| 3 | Core Engine và Snort rule matching | [rules](src/rules/README.md), [detection](src/detection/README.md), [bộ rule Snort](rules/README.md) | 14 ca bắt buộc trong [TEST/BT3](TEST/BT3/README.md); bộ rule Snort và kiểm thử từng module trong [TEST/extra](TEST/extra/README.md) |
| 4 | Alert & Report | [alert](src/alert/README.md), [report](src/report/README.md), [report.py](report.py) | 14 ca bắt buộc TC01–TC14 trong [TEST/BT4](TEST/BT4/README.md); kiểm thử trên traffic lớn và từng module trong [TEST/extra](TEST/extra/README.md) |

Ví dụ: với một gói HTTP GET có URI `/search?q=%27%20OR%201%3D1`, chương trình cho biết IP/port, method, header như Bài tập 1, đồng thời giải mã URI thành `/search?q=' OR 1=1`, chuẩn hóa tên header, gắn gói vào đúng flow và cập nhật thống kê của flow đó. Nếu có rule tìm chuỗi `' OR 1=1`, chương trình sinh một Detection Event cho biết rule nào khớp, trên flow nào và chuỗi nằm ở đâu.

## 1. Các chức năng hiện tại

### Bài tập 1 - Packet Capture & Parser

| Yêu cầu trong đề | Chức năng đã triển khai |
| --- | --- |
| Live capture | Liệt kê và chọn interface; bắt từng gói, giữ timestamp và chuyển ngay sang parser. Có giới hạn số gói/thời gian và dừng bằng Ctrl+C. |
| Import PCAP | Đọc lần lượt các gói trong file PCAP, giữ timestamp đã lưu và dùng **cùng parser với live capture**. |
| Phân tích IPv4 | Lấy IP nguồn/đích, phiên bản, TTL, protocol, tổng độ dài và thông tin phân mảnh. |
| Phân tích TCP/UDP | TCP: port, sequence, acknowledgment, flags, window và độ dài payload. UDP: port, độ dài datagram và payload. |
| Phân tích HTTP/1.x | Request: method, URI, version, headers, body. Response: version, status code, reason, headers, body. |
| Phân tích DNS | Transaction ID, query/response, response code, tên miền và loại truy vấn; tên, loại và dữ liệu của các answer. |
| Phân tích SMTP | Lệnh `HELO`, `EHLO`, `MAIL FROM`, `RCPT TO`; mã và nội dung phản hồi như `250 OK`. Từ Bài tập 2 có thêm nội dung thư gửi sau lệnh `DATA`. |
| Nhận diện ứng dụng ngoài port chuẩn | Nhận diện HTTP và lệnh SMTP theo payload. Ca HTTP GET sử dụng port **8088**. DNS vẫn dựa vào port 53; phản hồi SMTP và nội dung thư dùng port 25/587 làm tín hiệu bổ trợ. |
| Output chuẩn hóa và logging | Tạo dictionary có cấu trúc thống nhất, ghi ra file JSON Lines và flush sau mỗi event. |
| Xử lý dữ liệu lỗi | Ghi trạng thái/lỗi theo từng gói; có kiểm thử giao thức lạ, header sai/thiếu, payload rỗng/không decode được và dữ liệu thiếu. Giới hạn còn lại được nêu ở mục 6. |

### Bài tập 2 - Decoder, Preprocessor & Flow/Connection Tracker

| Yêu cầu trong đề | Chức năng đã triển khai |
| --- | --- |
| Xử lý lỗi an toàn | Mỗi bước tự bắt lỗi của mình; gói/event lỗi vẫn được ghi kèm trạng thái và lý do, chương trình chạy tiếp gói sau. Khi nguồn lỗi hoặc người dùng nhấn Ctrl+C, các flow còn mở vẫn được ghi ra. |
| Cấu hình được | Thời gian chờ TCP/UDP, giới hạn kích thước, số flow tối đa và chính sách bỏ event đặt trong file JSON (`--config`), xem [mục Cấu hình](#cấu-hình). |
| Decoder: HTTP URL/percent decoding, form | Giải mã `%XX` trong URI, tham số và body `application/x-www-form-urlencoded`, chỉ **một lượt**; URI gốc giữ nguyên. Ví dụ `%27%20OR%201%3D1` → `' OR 1=1`. |
| Decoder: HTML entity | Đổi `&lt;script&gt;` → `<script>` (và các thực thể khác) trong nội dung dạng chữ của HTTP và phần text/html của thư; JSON, form, dữ liệu nhị phân giữ nguyên. |
| Decoder: SMTP/MIME Base64, Quoted-Printable | Parser nhận diện nội dung thư sau lệnh `DATA`; decoder giải mã từng phần MIME theo header `Content-Transfer-Encoding`, giải mã Subject dạng `=?utf-8?b?...?=`, lưu body/trường đã giải mã cùng `decode_status` của thư và của từng phần. |
| Decoder: ASCII và UTF-8 | Đọc chữ theo `charset` khai báo (mặc định UTF-8, bao gồm ASCII); byte không hợp lệ được thay bằng `�`, ghi lỗi kèm vị trí, không crash. |
| Preprocessor: Validation | Kiểm tra trường bắt buộc, port 0–65535, các trường số của IP/TCP/UDP, timestamp, giao thức; gắn `valid` / `partial` / `invalid`. |
| Preprocessor: Normalization | Chuẩn hóa tên giao thức, IP, tên miền, tên header HTTP, timestamp (số giây Unix) và URI ở mức an toàn (`uri_normalized`). |
| Preprocessor: Missing/unsupported data | Trường thiếu được điền `null` / `[]` / `{}` nhất quán; dữ liệu chưa hỗ trợ được đánh dấu, hoặc bỏ hẳn nếu cấu hình yêu cầu. |
| Preprocessor: Metadata | Thêm `preprocess_status`, `processing_action` và `reason`. |
| Flow: nhận diện flow và chiều gói | Khóa 5-tuple hai chiều (A→B và B→A cùng một flow), `flow_id` ổn định, `direction` theo bên gửi gói đầu tiên. |
| Flow: TCP connection tracking | Trạng thái `NEW` → `HANDSHAKE` → `ESTABLISHED` → `CLOSING` → `CLOSED`, hoặc `RESET`; dựa vào cờ SYN, ACK, FIN, RST, xử lý cả gói không có payload. |
| Flow: UDP và idle timeout | UDP gom theo 5-tuple hai chiều trong thời gian chờ; flow TCP/UDP hết hạn được ghi ra và xóa khỏi bảng flow đang hoạt động, kể cả khi bắt live mà mạng im lặng. |
| Flow: thống kê | `flow_id`, `protocol`, `application_protocol`, endpoint A/B, `start_time`, `last_seen`, `duration`, số gói/byte tổng và theo từng chiều, `SYN_count`, `ACK_count`, `FIN_count`, `RST_count`, `state`. |

### Bài tập 3 - Core Engine và Snort rule matching

| Yêu cầu trong đề | Chức năng đã triển khai |
| --- | --- |
| Rule Loader | Đọc một hoặc nhiều file `.rules`, bỏ dòng trống và comment, ghép rule viết trên nhiều dòng; bật/tắt file và từng rule bằng cấu hình; một rule sai chỉ sinh cảnh báo. |
| Rule Parser & Validator | Tách header và tùy chọn thành một đối tượng `Rule` thống nhất; phân loại `valid` / `invalid` / `unsupported` kèm lý do. |
| Rule ngoài phạm vi | Rule có keyword, hành động hoặc giao thức ngoài phạm vi được báo `unsupported` và bị bỏ hẳn, không làm dừng chương trình. |
| Rule Repository / Indexer | Lưu rule hợp lệ, có chỉ mục theo giao thức và port nên không duyệt toàn bộ rule cho mỗi gói. |
| Rule Matching Engine: Header | So khớp giao thức, IP nguồn/đích (`any`, IPv4, CIDR), port (`any`, port đơn, khoảng) và chiều `->`, `<>`. |
| Rule Matching Engine: Flow | `to_server`, `to_client`, `established`, `not_established` theo thông tin của Flow Tracker. |
| Rule Matching Engine: Content | `content`, `nocase`, `offset`, `depth`, `distance`, `within`, trên byte gốc của gói và dữ liệu ứng dụng đã giải mã. |
| Rule Matching Engine: Packet/TCP | `flags` (gồm `+`, `*`, `!`, `0`, cờ bỏ qua) và `dsize` (bằng, `>`, `<`, khoảng). |
| Rule Evaluation Engine | Lấy các rule cần xét, cho phép nhiều rule cùng khớp một gói, đếm số event đã đánh giá, số rule phải xét, số lần khớp và số rule bị loại ở từng bước. |
| Detection Event Generator | Tạo bản ghi thống nhất khi rule khớp, ghi ra file riêng; phần so khớp không in cảnh báo. |

### Bài tập 4 - Alert & Report

| Yêu cầu trong đề | Chức năng đã triển khai |
| --- | --- |
| Alert Manager | Kiểm tra trường của Detection Event; thiếu hoặc sai trường bắt buộc thì từ chối kèm lý do, thiếu trường phụ thì tạo cảnh báo `partial`; không dừng chương trình. Tạo Alert Object thống nhất với `alert_id` tăng dần, không trùng giữa các lần chạy. |
| Severity | Đổi `priority` thành `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` theo bảng trong cấu hình; rule không có priority thì tra priority mặc định của `classtype` (bảng của Snort), rồi mới dùng mức mặc định. |
| Filtering | Loại theo mức tối thiểu, `sid`, IP hoặc dải CIDR nguồn/đích, giao thức; tất cả đặt trong cấu hình. |
| Aggregation | Gom theo `sid` + `src_ip` + `dst_ip` trong cửa sổ thời gian cấu hình được; giữ `first_seen`, `last_seen`, `count`; ngoài cửa sổ thì tạo cảnh báo mới. |
| Repository & Output | Lưu bền vững bằng SQLite (mặc định) hoặc JSON Lines; truy vấn theo thời gian, mức, `sid`, IP nguồn/đích; in cảnh báo một dòng ra màn hình hoặc file. |
| Truy vấn và thống kê | Chọn khoảng `--from`/`--to`; tổng số cảnh báo và tổng `count`, phân bố mức, Top-N rule, classtype, IP nguồn, IP đích, giao thức, giao thức ứng dụng, số cảnh báo theo giờ hoặc phút. Không có dữ liệu thì trả báo cáo rỗng hợp lệ. |
| Report Output | Báo cáo chữ và JSON dựng từ cùng một bộ số liệu, ghi rõ khoảng thời gian và múi giờ. |

## 2. Cài đặt và chạy thử

- Yêu cầu **Python 3.10 trở lên**. Thư viện chính là Scapy; pytest dùng cho kiểm thử. Các lệnh dưới đây chạy bằng PowerShell tại thư mục gốc repository, nơi có `main.py`.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### Chạy với PCAP kiểm thử có sẵn

- Không cần bắt lưu lượng thật để thử. Ví dụ với phiên TCP đầy đủ của ca T13:

```powershell
python main.py --pcap TEST/BT2/t13_flow_statistics/input.pcap --output output/demo_events.jsonl --flow-output output/demo_flows.jsonl
Get-Content output/demo_flows.jsonl | ConvertFrom-Json
```

Kết quả: `output/demo_events.jsonl` có 10 dòng (mỗi gói một event, có `flow_state` sau từng gói), `output/demo_flows.jsonl` có 1 dòng tổng kết flow: 10 gói, 767 byte, 2 SYN, 9 ACK, 2 FIN, `state` là `CLOSED`, `end_reason` là `tcp_closed`.

Xem phần giải mã của ca T01 (URI có percent-encoding):

```powershell
python main.py --pcap TEST/BT2/t01_http_url_decode/input.pcap --output output/t01_demo.jsonl --flow-output output/t01_demo_flows.jsonl
Get-Content output/t01_demo.jsonl | ForEach-Object { ($_ | ConvertFrom-Json).decoded.uri }
```

Kết quả cần thấy: `/search?q=' OR 1=1&lang=vi+en&next=%27` và `/login`.

### Chạy với file event JSON Lines

Dùng `--events` để đưa event có sẵn (mỗi dòng một event cùng cấu trúc với event của parser) qua Decoder, Preprocessor và Flow Tracker, ví dụ event thiếu hoặc sai trường:

```powershell
python main.py --events TEST/BT2/t14_malformed_event/input.jsonl --output output/t14_demo.jsonl --flow-output output/t14_demo_flows.jsonl
```

Dòng hỏng (không phải JSON, sai kiểu dữ liệu...) không làm dừng chương trình; mỗi dòng vẫn có một event kèm `preprocess_status` và `reason`.

### Bắt gói trực tiếp từ card mạng

Trên Windows, cần cài **Npcap** và có quyền bắt gói trên interface được chọn.

```powershell
python main.py --list-interfaces
python main.py --interface "Wi-Fi" --count 100 --timeout 30 --output output/live_demo.jsonl --flow-output output/live_flows.jsonl
```

Thay `Wi-Fi` bằng tên interface trên máy. Lệnh dừng khi bắt đủ 100 gói hoặc hết 30 giây. Có thể nhấn **Ctrl+C** để dừng sớm; kết quả đã ghi vẫn được giữ, các flow còn mở được ghi ra với lý do `interrupted`. Trong lúc bắt, cứ mỗi `live_check_interval` giây chương trình kiểm tra và ghi ra các flow đã hết hạn, kể cả khi mạng im lặng.

### Chạy với rule Snort

Thêm `--rules` để so khớp với một hoặc nhiều file rule. Không có `--rules` (và không có `rule_files` trong cấu hình) thì chương trình chạy như Bài tập 2, không tạo file Detection Event. Ví dụ với ca Directory traversal:

```powershell
python main.py --pcap TEST/BT3/case14_detection_event/input.pcap --rules TEST/BT3/case14_detection_event/input.rules --output output/demo_events.jsonl --flow-output output/demo_flows.jsonl --detection-output output/demo_detections.jsonl --rule-report output/demo_rule_report.json
Get-Content output/demo_detections.jsonl | ForEach-Object { ($_ | ConvertFrom-Json) | Select-Object packet_id, sid, msg, src_ip, dst_ip, flow_id }
```

Kết quả cần thấy: 2 Detection Event của rule `100001` ở gói 4 và gói 5. Gói 5 viết `..%2f` nên không có `../` trong byte gốc, nhưng vẫn được phát hiện nhờ URI đã giải mã.

Khi nạp rule, chương trình in số rule theo từng kết luận và cảnh báo về các rule không dùng được. Chi tiết của từng rule và số liệu đánh giá nằm trong file `--rule-report`.

Bộ rule cộng đồng của Snort nằm ở `rules/community.rules` (nguồn và kết quả nạp ghi trong [rules/README.md](rules/README.md)). **Lưu ý:** cả 568 rule đang bật của bộ này đều có keyword ngoài phạm vi đề bài, nên đều bị bỏ, xem [mục 6](#6-giới-hạn-hiện-tại).

### Cảnh báo và báo cáo (Bài tập 4)

Thêm `--alerts` (hoặc `--alert-store`, `--show-alerts`) để Detection Event được chuyển thành cảnh báo. Không dùng các tham số này thì chương trình chạy như Bài tập 3, không tạo kho cảnh báo.

```powershell
python main.py --pcap TEST/BT3/case14_detection_event/input.pcap --rules TEST/BT3/case14_detection_event/input.rules --output output/demo4_events.jsonl --flow-output output/demo4_flows.jsonl --detection-output output/demo4_detections.jsonl --rule-report output/demo4_rule_report.json --alert-store output/demo4_alerts.db --alert-summary output/demo4_alert_summary.json --show-alerts
python report.py --store output/demo4_alerts.db --text output/demo4_report.txt --json output/demo4_report.json
python report.py --store output/demo4_alerts.db --list --severity CRITICAL --src-ip 10.0.0.5
```

Kết quả cần thấy: chương trình in một cảnh báo mới `A000001 [CRITICAL] ... sid=100001 ...` và dòng tổng kết `nhan 2 detection, tao 1, gom 1` (hai Detection Event cùng khóa được gom làm một). Báo cáo ghi `Total alerts: 1`, `Total events: 2`; lệnh cuối liệt kê cảnh báo đó với `count=2`.

Cũng có thể chạy riêng phần cảnh báo trên file Detection Event đã lưu bằng `--detections`, không cần gói tin hay rule. Ví dụ dữ liệu của ca TC10, rồi lấy báo cáo cho khoảng 09:00–09:59:

```powershell
python main.py --detections TEST/BT4/tc10_query/input.jsonl --config TEST/BT4/tc10_query/config.json --alert-store output/demo4_query.db --alert-summary output/demo4_query_summary.json --show-alerts
python report.py --store output/demo4_query.db --from "2026-11-15 09:00" --to "2026-11-15 09:59"
```

Kết quả cần thấy: 5 cảnh báo được in ra; báo cáo cho khoảng đó có `Total alerts: 3`.

Khi bắt live, thêm `--alerts --show-alerts` để thấy cảnh báo ngay khi rule khớp:

```powershell
python main.py --interface "Wi-Fi" --timeout 60 --rules my.rules --show-alerts
```

Kho cảnh báo được **ghi nối tiếp** qua các lần chạy (mã cảnh báo đánh tiếp). Muốn bắt đầu lại thì xóa file kho, ví dụ `Remove-Item output\demo4_*`.

### Chế độ chỉ phân tích (như Bài tập 1)

Thêm `--parse-only` để chỉ capture và parse, không giải mã, không chuẩn hóa, không theo dõi flow. Event có đúng cấu trúc của Bài tập 1 và không tạo file flow; các ca kiểm thử của Bài tập 1 dùng chế độ này để chạy lại.

```powershell
python main.py --pcap TEST/BT1/http_get/input.pcap --output output/http_get_demo.jsonl --parse-only
```

Luồng xử lý ở chế độ này giữ nguyên như Bài tập 1:

![Luồng xử lý packet từ live interface hoặc file PCAP đến JSON Lines](images/README/image.png)

### Các tham số dòng lệnh

| Tham số | Ý nghĩa |
| --- | --- |
| `--list-interfaces` | Liệt kê interface rồi thoát. |
| `--interface "<tên>"` | Chọn nguồn live capture. |
| `--pcap <đường-dẫn>` | Chọn nguồn file PCAP. |
| `--events <đường-dẫn>` | Chọn nguồn file event JSON Lines (không dùng chung với `--parse-only`). |
| `--output <đường-dẫn>` | File event đầu ra; mặc định `output/ids.jsonl`. Thư mục cha được tạo nếu chưa có. |
| `--flow-output <đường-dẫn>` | File tổng kết flow; mặc định `output/flows.jsonl`. |
| `--rules <file> [<file> ...]` | Một hoặc nhiều file `.rules`, cộng thêm vào `rule_files` trong cấu hình. Không dùng chung với `--parse-only`. |
| `--detection-output <đường-dẫn>` | File Detection Event; mặc định `output/detections.jsonl`. Chỉ được tạo khi có rule. |
| `--rule-report <đường-dẫn>` | File báo cáo nạp rule và số liệu đánh giá; mặc định `output/rule_report.json`. Mỗi lần chạy ghi đè file cũ. |
| `--detections <đường-dẫn>` | Chọn nguồn file Detection Event JSON Lines; chỉ chạy phần cảnh báo. Không dùng chung với `--rules`. |
| `--alerts` | Quản lý cảnh báo từ kết quả so khớp (cần có rule). Bốn tham số dưới đây và `--detections` cũng bật phần này. |
| `--alert-store <đường-dẫn>` | File kho cảnh báo; đuôi `.db`/`.sqlite` là SQLite, `.jsonl` là JSON Lines. Mặc định theo cấu hình (`output/alerts.db`). |
| `--show-alerts` | In mỗi cảnh báo mới ra màn hình. |
| `--alert-log <đường-dẫn>` | Ghi thêm mỗi cảnh báo mới thành một dòng vào file chữ. |
| `--alert-summary <đường-dẫn>` | File thống kê số event nhận vào, tạo mới, gom, bị lọc, bị từ chối; mặc định `output/alert_summary.json`, mỗi lần chạy ghi đè. |
| `--config <đường-dẫn>` | File cấu hình JSON; không truyền thì dùng giá trị mặc định. |
| `--parse-only` | Chỉ capture và parse như Bài tập 1. |
| `--count N` | Số gói live tối đa; mặc định `0` là không giới hạn. |
| `--timeout N` | Thời gian live tối đa tính bằng giây; phải lớn hơn 0. Không truyền thì không giới hạn thời gian. |

Mỗi lần chạy chọn **một** nguồn: `--interface`, `--pcap`, `--events` hoặc `--detections`. `--count` và `--timeout` chỉ áp dụng cho live capture. Đường dẫn tương đối được tính từ thư mục đang chạy lệnh. File kết quả không được trùng file đầu vào hay trùng nhau; chương trình báo lỗi và thoát trước khi tạo file.

Mã thoát: `0` xử lý xong; `2` tham số hoặc cấu hình sai; `1` nguồn dữ liệu hoặc việc ghi file có lỗi; `130` người dùng nhấn Ctrl+C.

**Lưu ý:** chương trình ghi nối tiếp vào file kết quả. Dùng tên file mới cho mỗi lần thử nếu muốn xem riêng kết quả; chạy lại cùng tên sẽ thêm dòng vào cuối file.

### Tham số của report.py

| Tham số | Ý nghĩa |
| --- | --- |
| `--store <đường-dẫn>` | Kho cảnh báo cần đọc; không truyền thì theo cấu hình. |
| `--storage-type sqlite\|jsonl` | Loại kho, khi đuôi file không nói rõ. |
| `--from`, `--to` | Khoảng thời gian, ví dụ `"2026-11-15"`, `"2026-11-15 08:30"`, dạng ISO có múi giờ hoặc số giây. Tính cả hai đầu; `--to` ghi tới ngày hoặc phút thì gồm cả ngày hoặc phút đó. Không ghi múi giờ thì hiểu theo `report_timezone`. |
| `--top-n N`, `--bucket hour\|minute` | Thay `report_top_n` và `report_bucket`. |
| `--text <đường-dẫn>`, `--json <đường-dẫn>` | Ghi thêm báo cáo chữ, JSON ra file (ghi đè). Báo cáo luôn được in ra màn hình. |
| `--list` | Liệt kê cảnh báo thay vì thống kê. |
| `--severity`, `--sid`, `--src-ip`, `--dst-ip` | Chỉ dùng với `--list`: lọc cảnh báo; kết hợp được với `--from`/`--to`. |
| `--config <đường-dẫn>` | File cấu hình JSON. |

Mã thoát: `0` xong (kể cả khi chưa có kho, khi đó báo cáo rỗng và có cảnh báo trên màn hình); `2` tham số hoặc cấu hình sai; `1` không đọc được kho hoặc không ghi được file. `report.py` chỉ đọc kho, không sửa và không tạo kho.

### Cấu hình

File [config/default.json](config/default.json) ghi đủ các tùy chọn với giá trị mặc định. File cấu hình riêng chỉ cần ghi tùy chọn muốn đổi, ví dụ `{"udp_idle_timeout": 5}`. Tên tùy chọn lạ hoặc giá trị sai kiểu bị báo lỗi ngay khi chạy.

| Tùy chọn | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `tcp_idle_timeout` | `120` | Flow TCP không có gói mới sau bấy nhiêu giây thì hết hạn. |
| `udp_idle_timeout` | `30` | Như trên, cho flow UDP. |
| `live_check_interval` | `1` | Khi bắt live: cứ bấy nhiêu giây kiểm tra flow hết hạn một lần, kể cả lúc mạng im lặng. |
| `max_active_flows` | `100000` | Số flow giữ cùng lúc tối đa; đầy thì đóng flow lâu nhất không có gói mới (`table_full`). |
| `max_payload_bytes` | `65536` | Decoder chỉ đọc tối đa bấy nhiêu byte dữ liệu của mỗi gói. |
| `max_mime_parts` | `50` | Số phần tối đa được giải mã trong một thư MIME. |
| `max_event_bytes` | `1048576` | Độ dài tối đa của một dòng khi đọc file event (`--events`). |
| `drop_invalid_events` | `false` | `true`: bỏ hẳn event `invalid` (không ghi ra file); `false`: vẫn ghi kèm lý do. |
| `drop_unsupported_events` | `false` | `true`: bỏ hẳn event chưa hỗ trợ (ICMP, ARP, gói phân mảnh...); `false`: vẫn ghi kèm lý do. |
| `rule_files` | `[]` | Các file `.rules` cần nạp, cộng với `--rules`. Không có file nào thì không chạy bước so khớp rule. |
| `disabled_rule_files` | `[]` | Tắt cả file rule, ghi bằng tên file hoặc đường dẫn. |
| `disabled_sids` | `[]` | Tắt từng rule theo `sid`. Bỏ `sid` khỏi danh sách là bật lại. |
| `rule_variables` | như `snort.conf` | Giá trị các biến dùng trong rule như `$HOME_NET`, `$HTTP_PORTS`; chỉ cần ghi biến muốn đổi, ví dụ `{"rule_variables": {"HOME_NET": "192.168.1.0/24"}}`. |
| `alert_storage_type` | `"sqlite"` | Loại kho cảnh báo: `sqlite` hoặc `jsonl`. |
| `alert_storage_path` | `null` | Đường dẫn kho; `null` thì dùng `output/alerts.db` hoặc `output/alerts.jsonl`. |
| `severity_by_priority` | `1`→`CRITICAL`, `2`→`HIGH`, `3`→`MEDIUM`, `4`→`LOW` | Đổi priority thành mức; chỉ cần ghi mục muốn đổi. |
| `classtype_priority` | bảng của Snort (38 classtype) | Priority mặc định của classtype, dùng cho rule không có priority. |
| `default_severity` | `"LOW"` | Mức khi không suy ra được từ priority hay classtype. |
| `min_severity` | `"LOW"` | Cảnh báo nhẹ hơn mức này không được lưu. |
| `suppressed_sids` | `[]` | Không lưu cảnh báo của các `sid` này. |
| `suppressed_src_ips`, `suppressed_dst_ips` | `[]` | Không lưu cảnh báo có IP nguồn/đích thuộc các địa chỉ hoặc dải CIDR này. |
| `suppressed_protocols` | `[]` | Không lưu cảnh báo của giao thức này (`TCP`, `UDP`, `HTTP`, `DNS`...). |
| `aggregation_enabled` | `true` | `false`: mỗi Detection Event là một cảnh báo. |
| `aggregation_window` | `60` | Cửa sổ gom nhóm, tính bằng giây từ lần khớp đầu tiên của nhóm. |
| `report_top_n` | `5` | Số mục của mỗi bảng Top-N. |
| `report_bucket` | `"hour"` | Chia thời gian trong báo cáo theo `hour` hoặc `minute`. |
| `report_timezone` | `"+00:00"` | Múi giờ khi hiển thị và khi đọc `--from`/`--to`, ví dụ `"+07:00"`. |

## 3. Đọc kết quả đầu ra

### File event

Mỗi event gồm các trường của Bài tập 1, rồi tới các trường do từng bước của Bài tập 2 thêm vào, luôn theo cùng một thứ tự:

| Trường | Do bước nào thêm | Nội dung |
| --- | --- | --- |
| `packet_id`, `timestamp`, `source`, `captured_length` | Parser | Số thứ tự gói, thời điểm (số giây Unix), nguồn `live`/`pcap`, độ dài gói đã thu nhận (byte). |
| `network`, `transport`, `application` | Parser (Preprocessor chuẩn hóa) | Các trường IPv4, TCP/UDP và ứng dụng. Phần ứng dụng có đủ khung trường của giao thức; HTTP có thêm `uri_normalized`. |
| `status`, `errors` | Parser | Trạng thái phân tích và danh sách lỗi của parser. |
| `decoded`, `decode_status`, `decode_errors` | [Decoder](src/decoder/README.md) | Dữ liệu sau khi giải mã, trạng thái và lỗi giải mã. |
| `preprocess_status`, `processing_action`, `reason` | [Preprocessor](src/preprocessor/README.md) | Kết luận kiểm tra, việc làm tiếp với event và lý do. |
| `flow_id`, `direction`, `flow_state` | [Flow Tracker](src/flow/README.md) | Flow chứa gói, chiều gói (`forward`/`backward`), trạng thái TCP sau gói này. |

Dưới đây là **phần trích** event đầu tiên của ca T01, xuống dòng để dễ đọc. File JSON Lines thực tế lưu mỗi event đầy đủ trên một dòng:

```json
{
  "packet_id": 1,
  "timestamp": 1700000000.0,
  "source": "pcap",
  "application": {
    "protocol": "HTTP",
    "message_type": "request",
    "method": "GET",
    "uri": "/search?q=%27%20OR%201%3D1&lang=vi%2Ben&next=%2527",
    "uri_normalized": "/search?q=%27%20OR%201%3D1&lang=vi%2Ben&next=%2527",
    "headers": { "host": "shop.example.test" }
  },
  "status": "ok",
  "decoded": {
    "uri": "/search?q=' OR 1=1&lang=vi+en&next=%27",
    "query": [["q", "' OR 1=1"], ["lang", "vi+en"], ["next", "%27"]]
  },
  "decode_status": "ok",
  "preprocess_status": "valid",
  "processing_action": "process",
  "reason": [],
  "flow_id": "d708470a798cb5d1",
  "direction": "forward",
  "flow_state": "ESTABLISHED"
}
```

Ý nghĩa các trạng thái:

| Trường | Giá trị |
| --- | --- |
| `status` (parser) | `ok`: parser ứng dụng trả được kết quả (không có nghĩa gói an toàn); `unknown`: chưa nhận diện ứng dụng hoặc không có IPv4 (gói TCP bắt tay hợp lệ cũng có thể là `unknown`); `partial`: dữ liệu thiếu hoặc cách đóng gói chưa hỗ trợ; `malformed`: đầu vào không hợp lệ hoặc lỗi khi phân tích. |
| `decode_status` | `ok`, `partial` (có kết quả nhưng gặp lỗi), `error` (không giải mã được phần nào), `not_applicable` (không có gì cần giải mã). |
| `preprocess_status` | `valid`, `partial` (dùng được nhưng thiếu hoặc chưa hỗ trợ), `invalid` (thiếu/sai trường bắt buộc). |
| `processing_action` | `process` (đưa vào Flow Tracker), `skip` (ghi event nhưng không theo dõi flow), `drop` (bỏ hẳn event theo cấu hình). |
| `flow_state` | `NEW`, `HANDSHAKE`, `ESTABLISHED`, `CLOSING`, `CLOSED`, `RESET` với TCP; `null` với UDP và với event không theo dõi flow. |

`packet_id` bắt đầu từ 1 ở mỗi lần chạy, không phải mã duy nhất giữa nhiều lần chạy. Timestamp lấy từ gói live hoặc từ PCAP, không phải thời điểm ghi file.

### File flow

Mỗi dòng là bản tổng kết của một flow, được ghi khi flow kết thúc. Ví dụ flow của ca T13:

```json
{
  "flow_id": "d708470a798cb5d1", "protocol": "TCP", "application_protocol": "HTTP",
  "endpoint_a": { "ip": "192.0.2.10", "port": 40000 },
  "endpoint_b": { "ip": "192.0.2.20", "port": 80 },
  "start_time": 1700000000.0, "last_seen": 1700000000.32, "duration": 0.32,
  "packet_count": 10, "byte_count": 767,
  "forward_packet_count": 6, "forward_byte_count": 479,
  "backward_packet_count": 4, "backward_byte_count": 288,
  "SYN_count": 2, "ACK_count": 9, "FIN_count": 2, "RST_count": 0,
  "state": "CLOSED", "handshake_observed": true, "end_reason": "tcp_closed"
}
```

- `endpoint_a` là bên gửi gói đầu tiên; `forward` là chiều A → B, `backward` là chiều B → A.
- `byte_count` cộng `captured_length` của các gói (độ dài khung bắt được, giống cột Length của Wireshark).
- Với UDP, `state`, `handshake_observed` và bốn bộ đếm cờ TCP là `null`.
- `end_reason` cho biết vì sao flow kết thúc: `tcp_closed`, `tcp_reset`, `idle_timeout`, `new_connection`, `table_full`, `end_of_input`, `capture_stopped`, `interrupted`, `source_error`. Chi tiết trong [README Flow Tracker](src/flow/README.md#khi-nào-flow-kết-thúc).

### File Detection Event

Mỗi dòng ứng với một lần một rule khớp một gói, nên một gói có thể sinh nhiều dòng. File event không thay đổi khi bật rule. Ví dụ của ca 14:

```json
{
  "timestamp": 1700000000.03, "packet_id": 4,
  "sid": 100001, "rev": 1, "msg": "Directory traversal detected",
  "priority": 1, "classtype": "web-application-attack",
  "src_ip": "10.0.0.5", "src_port": 52133, "dst_ip": "192.168.1.20", "dst_port": 80,
  "protocol": "TCP", "application_protocol": "HTTP", "flow_id": "bf720fcad18fbaa7",
  "match": {
    "reversed_direction": false,
    "flow": { "direction": "forward", "state": "ESTABLISHED", "established": true },
    "buffer": "payload",
    "contents": [ { "content": "../", "position": 5, "nocase": false, "negated": false } ]
  },
  "rule_file": "TEST/BT3/case14_detection_event/input.rules", "rule_line": 1
}
```

| Trường | Nội dung |
| --- | --- |
| `timestamp`, `packet_id` | Thời điểm và số thứ tự của gói khớp rule. |
| `sid`, `rev`, `msg`, `priority`, `classtype` | Lấy từ rule; rule không ghi thì là `null`. |
| `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol` | Nguồn và đích thật của gói, kể cả khi rule `<>` khớp theo chiều ngược. Gói không có TCP/UDP có `protocol` là `IP`, port là `null`. |
| `application_protocol`, `flow_id` | Giao thức ứng dụng và flow của gói. Gói không được theo dõi flow có `flow_id` là `null`. |
| `match` | Thông tin khớp: `reversed_direction`; `flow`, `flags`, `dsize` nếu rule có các keyword này; `buffer` (nơi tìm thấy: `payload` hoặc `application`) và `contents` (từng chuỗi cùng vị trí byte) nếu rule có `content`. |
| `rule_file`, `rule_line` | Rule nằm ở file nào, dòng nào. |

### File báo cáo rule

File JSON `--rule-report` gồm:

| Mục | Nội dung |
| --- | --- |
| `summary` | Số file, số dòng comment, dòng trống, số rule theo từng kết luận `valid`, `invalid`, `unsupported`, `disabled`. |
| `unsupported_keywords` | Keyword nào làm bao nhiêu rule bị bỏ. |
| `files`, `rules` | Kết quả từng file và từng rule kèm lý do; rule `valid` có thêm Internal Rule Object. |
| `engine` | Số liệu đánh giá, xem [README Detection](src/detection/README.md#rule-evaluation-engine). |

### Cảnh báo

Mỗi cảnh báo trong kho đại diện cho một hoặc nhiều Detection Event. Ví dụ cảnh báo của lệnh ở mục "Cảnh báo và báo cáo":

```json
{
  "alert_id": "A000001", "status": "valid", "reasons": [],
  "timestamp": "2023-11-14T22:13:20.030000+00:00", "first_seen": 1700000000.03, "last_seen": 1700000000.04, "count": 2,
  "severity": "CRITICAL", "severity_source": "priority", "priority": 1,
  "sid": 100001, "rev": 1, "msg": "Directory traversal detected", "classtype": "web-application-attack",
  "src_ip": "10.0.0.5", "src_port": 52133, "dst_ip": "192.168.1.20", "dst_port": 80,
  "protocol": "TCP", "application_protocol": "HTTP", "flow_id": "bf720fcad18fbaa7"
}
```

| Trường | Nội dung |
| --- | --- |
| `alert_id` | Mã tăng dần trong kho (`A000001`, ...). |
| `status`, `reasons` | `valid`, hoặc `partial` khi Detection Event thiếu trường phụ, kèm lý do. |
| `timestamp`, `first_seen`, `last_seen`, `count` | Thời điểm khớp đầu tiên (ISO 8601, UTC), khoảng thời gian của nhóm và số Detection Event đã gom. |
| `severity`, `severity_source`, `priority` | Mức nghiêm trọng và nguồn của nó (`priority`, `classtype`, `default`). |
| `sid` … `flow_id` | Lấy từ Detection Event; port và `flow_id` là của lần khớp đầu tiên trong nhóm. |

Chi tiết các quy tắc kiểm tra, lọc, gom và lưu: [README Alert](src/alert/README.md).

### Báo cáo

Báo cáo JSON gồm `period` (khoảng thời gian, múi giờ, cảnh báo đầu và cuối), `overview` (`total_alerts`, `total_events`, `partial_alerts`), `severity`, `top_sids`, `top_classtypes`, `top_source_ips`, `top_destination_ips`, `protocols`, `application_protocols` và `timeline`. Mỗi mục thống kê có `alerts` (số cảnh báo) và `events` (tổng `count`). Báo cáo chữ trình bày đúng các số đó:

```text
IDS SECURITY REPORT
Period: all stored alerts, 2023-11-14 22:13:20 -> 2023-11-14 22:13:20 (+00:00)
Total alerts: 1 | Critical: 1 | High: 0 | Medium: 0 | Low: 0
Total events: 2 | Partial alerts: 0
Top SID: 100001 (1) | Top source: 10.0.0.5 (1) | Top destination: 192.168.1.20 (1)
```

Cách chọn khoảng thời gian và xếp hạng: [README Report](src/report/README.md).

## 4. Kiểm thử theo yêu cầu của task

Kết quả các ca bắt buộc của mỗi bài tập nằm trong một thư mục riêng ([TEST/BT1](TEST/BT1/README.md), [TEST/BT2](TEST/BT2/README.md), [TEST/BT3](TEST/BT3/README.md), [TEST/BT4](TEST/BT4/README.md)); mỗi ca một thư mục con gồm đầu vào, giá trị mong đợi, kết quả chương trình ghi ra, kết quả đối chiếu và README riêng. Các kiểm thử ngoài danh sách của đề nằm trong [TEST/extra](TEST/extra/README.md):

- **Bài tập 1 - 12 ca:** TCP handshake, TCP data, UDP, HTTP GET/POST/response, DNS query/response, SMTP command/response, giao thức không hỗ trợ và packet không hợp lệ. Cả 12 ca đều **ĐẠT**.
- **Bài tập 2 - 14 ca T01–T14:** HTTP URL decode, HTML entity, SMTP Base64/QP, invalid bytes, normalization, missing field, TCP handshake, bidirectional flow, TCP close, UDP query/response, concurrent flows, idle timeout, statistics, malformed event. Cả 14 ca đều **ĐẠT**.
- **Bài tập 3 - 14 ca:** nạp file rule, rule sai cú pháp, keyword ngoài phạm vi, parse header, direction, indexer, header không khớp, flow, nocase, offset/depth, distance/within, flags và dsize, nhiều rule cùng khớp, Detection Event. Cả 14 ca đều **ĐẠT**.
- **Bài tập 4 - 14 ca TC01–TC14:** Detection Event hợp lệ, priority sang severity, event thiếu trường, lọc theo severity và SID, hai event khác nhau, lặp trong và ngoài cửa sổ, lưu và đọc lại, truy vấn, thống kê severity, Top-N, thống kê giao thức và thời gian, xuất báo cáo. Cả 14 ca đều **ĐẠT**.
- **Phần mở rộng ([TEST/extra](TEST/extra/README.md)):** bắt gói thật trên card Wi-Fi ([live_capture](TEST/extra/live_capture/README.md)); ca bổ sung chạy với bộ rule cộng đồng của Snort ([snort_community_rules](TEST/extra/snort_community_rules/README.md)); hai bộ traffic lớn khoảng 2.000 gói mỗi bộ với kết quả mong đợi tính độc lập với chương trình ([mixed_traffic](TEST/extra/mixed_traffic/README.md)); cảnh báo và báo cáo trên một bộ traffic lớn đó ([alert_report_traffic](TEST/extra/alert_report_traffic/README.md)); kiểm thử pytest từng module.

Chạy toàn bộ kiểm thử tự động (chạy lại các ca bắt buộc của cả bốn bài, kiểm tra kết quả đã lưu của mọi ca vẫn tái hiện được, và kiểm thử từng module):

```powershell
python -m pytest
```

Chạy riêng từng phần: `python -m pytest TEST/BT2`, `python -m pytest TEST/extra`. Tạo lại kết quả một ca của Bài tập 2, ví dụ T07: `python TEST/BT2/run_cases.py --case T07 --overwrite`; của Bài tập 3, ví dụ ca 07: `python TEST/BT3/run_cases.py --case 07 --overwrite`; của Bài tập 4, ví dụ TC07: `python TEST/BT4/run_cases.py --case TC07 --overwrite`. Bố cục thư mục kiểm thử và cách dùng script xem [TEST/README.md](TEST/README.md).

Có thể chạy lại từng ca bằng `main.py` theo lệnh ghi trong README của ca đó, ví dụ ca idle timeout dùng cấu hình riêng:

```powershell
python main.py --pcap TEST/BT2/t12_flow_idle_timeout/input.pcap --config TEST/BT2/t12_flow_idle_timeout/config.json --output output/t12_events.jsonl --flow-output output/t12_flows.jsonl
```

## 5. Tổ chức mã nguồn

Hai nguồn gói tin (live, PCAP) dùng chung hàm `process_packet` trong `main.py` để đánh số gói rồi đưa vào [pipeline](src/pipeline.py). Pipeline chạy lần lượt **parser → decoder → preprocessor → flow tracker → so khớp rule**; nguồn file event bỏ qua bước parser. `main.py` ghi event vào file event, tổng kết flow vào file flow và Detection Event vào file riêng; khi bật cảnh báo, mỗi Detection Event còn được đưa sang [Alert Manager](src/alert/manager.py). Pipeline chỉ phát Detection Event, không biết gì về cảnh báo.

```text
main.py                     Nhận tham số, chọn nguồn, nối các module, ghi kết quả
report.py                   Báo cáo và truy vấn kho cảnh báo
config/default.json         Cấu hình mẫu, bằng giá trị mặc định
pytest.ini                  Cấu hình chạy pytest
src/
  config.py                 Đọc và kiểm tra cấu hình
  pipeline.py               Nối parser → decoder → preprocessor → flow tracker → so khớp rule, cô lập lỗi từng bước
  capture/                  Liệt kê interface, bắt live, đọc PCAP, đọc file event
  parser/                   Phân tích giao thức và tạo event
  decoder/                  Giải mã URI/form, thực thể HTML, thư MIME, bảng mã
  preprocessor/             Kiểm tra, chuẩn hóa event, gắn trạng thái xử lý
  flow/                     Gom flow hai chiều, trạng thái TCP, thời gian chờ, thống kê
  rules/                    Đọc file rule, phân tích và phân loại rule, lưu rule có chỉ mục
  detection/                Đánh giá event theo rule, so khớp, tạo Detection Event
  alert/                    Kiểm tra Detection Event, phân mức, lọc, gom, lưu và in cảnh báo
  report/                   Đọc khoảng thời gian, thống kê, xuất báo cáo chữ
  output/                   Ghi JSON Lines
rules/                      File rule: bộ rule cộng đồng của Snort (khác với mã trong src/rules/)
TEST/
  BT1/ BT2/ BT3/ BT4/       Kết quả và bài kiểm thử các ca bắt buộc của từng bài tập
  extra/                    Kiểm thử mở rộng: bắt gói thật, bộ rule Snort, traffic lớn, kiểm thử từng module
  support/                  Mã dùng chung của các bài kiểm thử
requirements.txt            Thư viện cần cài
images/                     Hình minh họa dùng trong README
data/                       Nơi đặt PCAP đầu vào của người dùng
output/                     Nơi lưu kết quả chạy
```

Mỗi thư mục trong `src/` có README riêng giải thích cách hoạt động của module.

### Dữ liệu vào/ra của từng module

**Các module không trao đổi với nhau qua file.** Chúng chạy trong cùng một tiến trình và truyền **cùng một `dict` event trong bộ nhớ** bằng lời gọi hàm, do [pipeline](src/pipeline.py) nối lại. Mỗi bước thêm trường của mình vào event rồi chuyển cho bước sau. Chỉ có hai đầu của luồng làm việc với file: nguồn vào (file PCAP, file event nếu dùng `--events`, file Detection Event nếu dùng `--detections`, file rule nếu dùng `--rules`) và các file kết quả do `main.py` ghi. Riêng báo cáo là chương trình riêng ([report.py](report.py)), chỉ đọc kho cảnh báo đã lưu.

| Module | Đầu vào | Đầu ra |
| --- | --- | --- |
| [capture](src/capture/README.md) | Card mạng, file PCAP hoặc file event JSON Lines | Card/PCAP: từng cặp `(gói Scapy, timestamp)`. File event: từng `dict` event (dòng hỏng thành event `malformed`). |
| [parser](src/parser/README.md) | Gói Scapy, `packet_id`, `timestamp`, `source` | `dict` event gồm `network`, `transport`, `application`, `status`, `errors`; hàm `extract_payload` trả thêm byte payload gốc. |
| [decoder](src/decoder/README.md) | Event của parser, byte payload (`None` nếu event đọc từ file), cấu hình | Cùng event, thêm `decoded`, `decode_status`, `decode_errors`; các trường của parser giữ nguyên. |
| [preprocessor](src/preprocessor/README.md) | Event đã qua decoder, cấu hình | Cùng event đã chuẩn hóa và điền đủ trường, thêm `preprocess_status`, `processing_action`, `reason`. |
| [flow](src/flow/README.md) | Event có `processing_action` là `process` | Gắn `flow_id`, `direction`, `flow_state` vào event; trả danh sách bản tổng kết của các flow vừa kết thúc; giữ thông tin flow của gói vừa xử lý cho bước so khớp rule. |
| [rules](src/rules/README.md) | File `.rules`, cấu hình | Kho rule có chỉ mục và báo cáo kết quả nạp từng rule. |
| [detection](src/detection/README.md) | Event đã chuẩn hóa, thông tin flow, byte payload (`None` nếu event đọc từ file), kho rule | Các Detection Event; không sửa event. |
| [pipeline](src/pipeline.py) | Gói Scapy (kèm số thứ tự, timestamp, nguồn) hoặc event | `(event hoặc None, danh sách flow kết thúc)`; `None` khi event bị bỏ theo cấu hình (`drop`). Detection Event lấy riêng bằng `take_detections()`. |
| [alert](src/alert/README.md) | Detection Event (`dict`), cấu hình | Alert Object được thêm hoặc cập nhật trong kho cảnh báo; thống kê số event theo từng kết quả. |
| [report](src/report/README.md) | Danh sách Alert Object đọc từ kho theo khoảng thời gian | Một `dict` số liệu, ghi thành JSON và dựng thành báo cáo chữ. |
| [output](src/output/README.md) | Một `dict` | Một dòng JSON trong file kết quả. |

```text
gói Scapy → parser → decoder → preprocessor → flow tracker → so khớp rule
              │         │            │              │              │
         event gốc  + decoded  + preprocess_status  + flow_id,     Detection Event
                               + processing_action    direction,   (bản ghi riêng,
                               + reason               flow_state    không thêm vào event)
```

`main.py` nhận kết quả của pipeline và ghi: event vào `--output` (mỗi gói một dòng, ghi ngay), bản tổng kết flow vào `--flow-output` (mỗi flow một dòng, ghi khi flow kết thúc), Detection Event vào `--detection-output` (mỗi lần rule khớp một dòng, ghi ngay). Event có `processing_action` là `skip` vẫn được ghi nhưng không vào flow tracker; `drop` thì không được ghi.

### Đường đi của một gói tin

Bảng dưới đi theo một gói từ lúc vào máy đến lúc thành dòng trong file, cho biết dữ liệu mỗi bước trả ra có kiểu gì và nằm ở hàm nào trong code.

| # | Bước | Dữ liệu ra | Chỗ trong code |
| --- | --- | --- | --- |
| 0 | Gói vào máy | Các byte của frame mạng. Với card mạng, Npcap chuyển cho Scapy; với file thì đọc từ file PCAP. | `sniff` trong [capture/live.py](src/capture/live.py), `iter_pcap` trong [capture/pcap.py](src/capture/pcap.py) |
| 1 | Capture | Tuple `(Packet của Scapy, timestamp kiểu float)`, từng gói một và không lưu lại. Nguồn `--events` trả thẳng `dict` event. | `capture_live`, `iter_pcap`, `iter_events` trong [src/capture/](src/capture/README.md) |
| 2 | Đánh số gói | `main.py` thêm `packet_id` kiểu `int` rồi gọi pipeline. | `process_packet` bên trong `_run_pipeline` ở [main.py](main.py) |
| 3 | Parser | Một `dict` event gồm `packet_id`, `timestamp`, `source`, `captured_length`, `network`, `transport`, `application`, `status`, `errors`. Payload thô là `bytes`, đi cạnh event chứ không nằm trong event. | `parse_packet`, `extract_payload` trong [parser/packet.py](src/parser/packet.py) |
| 4 | Decoder | Không trả gì mà sửa thẳng event, thêm `decoded` (dict), `decode_status` (chuỗi), `decode_errors` (list). | `decode_event` trong [decoder/event.py](src/decoder/event.py); khung của `decoded` là `empty_decoded` |
| 5 | Preprocessor | Sửa thẳng event, thêm `preprocess_status`, `processing_action` (`process`, `skip` hoặc `drop`) và `reason` (list). | `preprocess_event` trong [preprocessor/event.py](src/preprocessor/event.py) |
| 6 | Flow tracker | Gắn `flow_id`, `direction`, `flow_state` vào event. Trả `list[dict]` tổng kết các flow vừa kết thúc. Thông tin flow của gói này (dict) được giữ lại cho bước so khớp rule. | `FlowTracker.track` trong [flow/tracker.py](src/flow/tracker.py); `Flow.summary` và `Flow.context` trong [flow/model.py](src/flow/model.py) |
| 7 | So khớp rule | `list[(Rule, MatchResult)]` gồm mỗi rule khớp, rồi đổi thành Detection Event (dict). | `RuleEvaluator.evaluate` trong [detection/evaluator.py](src/detection/evaluator.py), `match_rule` trong [detection/matcher.py](src/detection/matcher.py), `build_detection_event` trong [detection/generator.py](src/detection/generator.py) |
| 8 | Kết quả pipeline | `(event hoặc None, danh sách flow kết thúc)`; Detection Event lấy riêng bằng `take_detections()`. | `Pipeline.process_event`, `Pipeline.take_detections` trong [pipeline.py](src/pipeline.py) |
| 9 | Ghi file | Mỗi `dict` thành một dòng JSON, ghi nối tiếp và flush ngay. | `save` bên trong `_run_pipeline` ở [main.py](main.py); `JsonLinesWriter.write` trong [output/jsonl.py](src/output/jsonl.py) |
| 10 | Cảnh báo (khi bật) | Detection Event thành đối tượng `Alert`, rồi được thêm mới hoặc cộng vào nhóm trong kho SQLite/JSON Lines. | `AlertManager.process` trong [alert/manager.py](src/alert/manager.py); `AlertRepository.add`, `update` trong [alert/repository.py](src/alert/repository.py) |
| 11 | Báo cáo (chạy riêng) | Đọc `list[Alert]` theo khoảng thời gian, tính `dict` số liệu, xuất chữ và JSON. | `query` trong [alert/repository.py](src/alert/repository.py); `build_report` trong [report/statistics.py](src/report/statistics.py); `render_text` trong [report/render.py](src/report/render.py) |

Cùng một `dict` event lớn dần qua các bước:

```text
parser          → packet_id, timestamp, source, captured_length, network, transport, application, status, errors
+ decoder       → decoded, decode_status, decode_errors
+ preprocessor  → preprocess_status, processing_action, reason
+ flow tracker  → flow_id, direction, flow_state
```

Ba điểm cần lưu ý:

- **Payload thô là `bytes` và không được ghi ra file.** Nó chỉ đi từ parser đến bước so khớp rule qua tham số hàm, không nằm trong event. Vì vậy event đọc từ `--events` không có payload thô, và bước so khớp dùng dữ liệu đã giải mã thay thế. Detection Event cũng là một `dict` riêng, không thêm vào event, nên file event giữ nguyên dạng như các bài trước.
- **Rule không đi theo từng gói.** Rule được nạp một lần trước khi có gói nào: dòng trong file thành `RuleLine`, rồi `ParsedRule`, rồi `Rule` ([src/rules/](src/rules/README.md)) và được cất vào `RuleRepository`. Mỗi gói chỉ tra kho này ở bước 7.
- **Tổng kết flow không ra theo từng gói.** Nó ra khi flow kết thúc vì đóng bằng FIN hoặc RST, quá hạn, hoặc hết dữ liệu (`Pipeline.finish`). Event có `processing_action` là `drop` thì không được ghi vào file event.

## 6. Giới hạn hiện tại

- Phân tích từng gói riêng lẻ, chưa ghép TCP stream hoặc tái lắp IPv4 phân mảnh. HTTP hoặc thư trải trên nhiều gói chỉ được đọc và giải mã phần nằm trong từng gói; gói IPv4 phân mảnh không được theo dõi flow.
- Chưa giải mã TLS/HTTPS, chưa giải nén body `gzip`/`deflate`, chưa ghép HTTP `chunked`. DNS/TCP chỉ đọc thông điệp đầu tiên trong gói; lệnh/phản hồi SMTP chỉ đọc dòng đầu.
- DNS vẫn cần port 53; phản hồi SMTP và nội dung thư cần port 25 hoặc 587. Chưa nhận diện mọi giao thức ứng dụng trên mọi port.
- Parser mới đọc IPv4; event IPv6 chỉ có thể đưa vào qua `--events`.
- Trạng thái TCP chỉ dựa vào cờ và chiều gói, không xác minh số sequence/acknowledgment; gói đến ngay sau khi kết nối đã đóng mở một flow mới rất ngắn.
- `flow_id` chỉ dùng để phân biệt flow trong một lần chạy (chạy lại cùng dữ liệu cho cùng ID).
- Chỉ hỗ trợ PCAP, chưa hỗ trợ PCAPNG. Nếu file PCAP bị cắt giữa header hoặc dữ liệu record, chương trình báo lỗi, dừng đọc file và thoát với mã `1`; event đã ghi được giữ và các flow còn mở được ghi ra với lý do `source_error`.
- Rule có **bất kỳ** thành phần nào ngoài phạm vi đề bài đều bị bỏ cả rule. Vì vậy cả 568 rule đang bật của [bộ rule cộng đồng Snort](rules/README.md) đều không được dùng, do đều có `metadata`; nhiều rule còn dùng `http_uri`, `pcre`, `flowbits`. Bộ rule này được nạp và báo cáo đầy đủ nhưng không sinh Detection Event; rule viết trong phạm vi vẫn chạy bình thường.
- So khớp theo từng gói: chuỗi trải trên nhiều gói TCP không được tìm thấy, vì chưa ghép TCP stream.
- `to_server`/`to_client` lấy bên gửi gói đầu tiên làm bên mở kết nối. Với capture bắt giữa chừng, nếu gói đầu tiên là phản hồi của server thì chiều bị đảo. Phiên có đủ bắt tay, hoặc bắt đầu từ gói SYN/ACK, thì đúng.
- UDP không có kết nối nên `flow:established` không khớp, `flow:not_established` luôn khớp.
- Rule chỉ có `classtype` mà không có `priority` thì Detection Event có `priority` là `null`; chương trình không đọc file `classification.config`. Mức của cảnh báo vẫn được suy ra từ bảng `classtype_priority` trong cấu hình.
- Vùng `application` được dựng lại từ các trường đã chuẩn hóa nên tên header viết thường. Event đọc từ file (`--events`) không có byte gốc nên `offset`/`depth` tính trên vùng này, có thể khác với byte thật của gói.
- Cảnh báo chỉ được gom trong một lần chạy: chạy lại cùng dữ liệu vào cùng kho sẽ tạo thêm cảnh báo mới. Event đến muộn hơn cửa sổ gom rất lâu có thể mở nhóm mới.
- Kho JSON Lines ghi thêm một dòng mỗi lần gom nên file lớn theo số Detection Event; khi nhiều cảnh báo nên dùng SQLite. Mỗi kho chỉ nên có một chương trình ghi tại một thời điểm.
- Báo cáo chọn cảnh báo theo `first_seen`, nên nhóm vắt qua biên khoảng thời gian được tính trọn vào khoảng chứa lần khớp đầu. Các cảnh báo trong khoảng được đọc hết vào bộ nhớ.
- `--show-alerts` và `--alert-log` chỉ ghi lúc cảnh báo mới được tạo; số `count` cuối cùng xem bằng `report.py --list`.

## 7. Khai báo sử dụng AI

### AI trong Bài tập 1

- **Công cụ:** OpenAI Codex.
- **Mục đích:** hỗ trợ viết, rà soát mã nguồn; bổ sung mô tả hàm; biên soạn README.
- **Phần mã nguồn có AI hỗ trợ:** `main.py`, `src/capture/interfaces.py`, `src/capture/live.py`, `src/capture/pcap.py`, `src/parser/packet.py`, `src/parser/utils.py` và `src/output/jsonl.py`. Trong lần cập nhật đó, AI hỗ trợ rà soát và bổ sung docstring ở các file trên.

### AI trong Bài tập 2

- **Công cụ:** OpenAI Codex.
- **Mục đích:** hỗ trợ thiết kế, viết và rà soát mã nguồn; viết kiểm thử và script tạo kết quả kiểm thử; biên soạn tài liệu.
- **Phần mã nguồn có AI hỗ trợ:** `main.py`, `src/config.py`, `src/pipeline.py`, `src/capture/events.py`, `src/capture/live.py`, phần bổ sung trong `src/parser/packet.py`, các module `src/decoder/`, `src/preprocessor/`, `src/flow/`, và các file kiểm thử trong `TEST/`.

### AI trong Bài tập 3

- **Công cụ:** Claude Code (sonnet 5.5).
- **Mục đích:**viết mã nguồn của Core Engine; viết kiểm thử; đối chiếu cú pháp rule với Snort manual; tải bộ rule cộng đồng của Snort và thống kê kết quả nạp.
- **Phần mã nguồn có AI hỗ trợ:** các module `src/rules/`, `src/detection/`, phần bổ sung trong `main.py`, `src/config.py`, `config/default.json`, `src/pipeline.py`, `src/flow/`, các file kiểm thử mới trong `TEST/` (kể cả script `TEST/BT3/run_cases.py` và kết quả trong `TEST/BT3/`) và các bộ traffic lớn trong `TEST/extra/mixed_traffic/` (mã sinh traffic, mã đối chiếu và README).

### AI trong Bài tập 4

- **Công cụ:** Claude Code (sonnet 5.5).
- **Mục đích:** lập kế hoạch, thiết kế và viết mã nguồn Alert và Report; viết kiểm thử, script tạo kết quả và tài liệu; lấy bảng priority mặc định của classtype từ mã nguồn Snort 3 (`lua/snort_defaults.lua`); rà soát và sửa lỗi bắt gói trực tiếp với Scapy 2.8.
- **Phần mã nguồn có AI hỗ trợ:** các module `src/alert/`, `src/report/`, chương trình `report.py`, `src/output/paths.py`, phần bổ sung trong `main.py`, `src/config.py`, `config/default.json`, phần sửa trong `src/capture/live.py`; kiểm thử trong `TEST/BT4/` (kể cả script `run_cases.py` và kết quả), `TEST/extra/alert_report_traffic/`, `TEST/extra/modules/alert/`, `TEST/extra/modules/report/`, `TEST/extra/modules/pipeline/test_alert_cli.py`, phần bổ sung trong `TEST/extra/modules/capture/test_live_idle.py`; sơ đồ `images/README/he-thong.svg`.
