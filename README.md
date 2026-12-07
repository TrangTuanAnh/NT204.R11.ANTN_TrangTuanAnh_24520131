# Hệ thống phát hiện xâm nhập mạng (IDS)

Đây là chương trình dòng lệnh viết bằng Python dùng để bắt hoặc đọc lưu lượng mạng, bóc tách các lớp gói tin, giải mã nội dung ứng dụng, theo dõi phiên kết nối TCP/UDP, so khớp rule theo cú pháp Snort, quản lý cảnh báo và xuất báo cáo thống kê.

Hệ thống chạy trực tiếp trên máy người dùng (chưa có web UI hay server tập trung). Dữ liệu event, flow và lần khớp rule được ghi ra từng dòng JSON Lines; cảnh báo có thể lưu bền vững trong SQLite hoặc JSON Lines để truy vấn lại.

## Kiến trúc tổng quan

```mermaid
flowchart LR
    subgraph Sources["Nguồn dữ liệu"]
        live["Card mạng"]
        pcap["File PCAP"]
        events["File event JSON Lines"]
        detections["File Detection Event JSON Lines"]
    end

    live --> capture["Capture"]
    pcap --> capture
    capture --> parser["Parser"]
    events --> decoder["Decoder"]
    parser --> decoder
    decoder --> prep["Preprocessor"]
    prep --> flow["Flow Tracker"]
    rules["File rule Snort"] --> engine["Rule Engine"]
    flow --> engine

    flow --> eventout[("Event JSONL")]
    prep --> eventout
    parser -. parse-only .-> eventout
    flow --> flowout[("Flow JSONL")]
    engine --> detout[("Detection Event JSONL")]
    engine --> alert["Alert Manager"]
    detections --> alert
    alert --> store[("Kho cảnh báo SQLite / JSONL")]
    store --> report["report.py"]
    report --> reportout["Báo cáo chữ / JSON"]
```

- `main.py` điều phối luồng chạy chính: đọc nguồn vào, nạp rule (nếu có) trước khi chạy pipeline.
- Nguồn `--events` đi thẳng từ Decoder (bỏ qua Capture/Parser); nguồn `--detections` đi thẳng vào Alert Manager để xử lý cảnh báo đã lưu.
- Nếu không truyền rule, chương trình vẫn bóc tách, giải mã, chuẩn hóa và gom flow bình thường, chỉ bỏ qua bước tạo Detection Event.

### Các module chính

| Thành phần | Nhiệm vụ | Tài liệu chi tiết |
| --- | --- | --- |
| Capture | Đọc gói tin từ card mạng, file PCAP hoặc đọc lại file event JSON Lines | [src/capture/README.md](src/capture/README.md) |
| Parser | Phân tích IPv4, TCP/UDP và dữ liệu HTTP, DNS, SMTP ở mức gói | [src/parser/README.md](src/parser/README.md) |
| Decoder | Giải mã URI, query/form HTTP, thực thể HTML, bảng mã và thư SMTP/MIME | [src/decoder/README.md](src/decoder/README.md) |
| Preprocessor | Kiểm tra tính hợp lệ, chuẩn hóa định dạng trường và phân loại `process` / `skip` / `drop` | [src/preprocessor/README.md](src/preprocessor/README.md) |
| Flow Tracker | Gom gói hai chiều thành flow, theo dõi trạng thái TCP, đếm thống kê và đóng flow hết hạn | [src/flow/README.md](src/flow/README.md) |
| Rule Engine | Nạp, phân tích, lập chỉ mục rule Snort và so khớp với event kèm ngữ cảnh flow | [src/rules/README.md](src/rules/README.md), [src/detection/README.md](src/detection/README.md) |
| Alert Manager | Kiểm tra Detection Event, gán mức nghiêm trọng, lọc, gom nhóm và lưu vào kho | [src/alert/README.md](src/alert/README.md) |
| Report | Truy vấn kho cảnh báo theo thời gian/bộ lọc và tổng hợp báo cáo chữ hoặc JSON | [src/report/README.md](src/report/README.md) |
| Output | Ghi dữ liệu ra file JSON Lines và kiểm tra tránh ghi đè nhầm file nguồn | [src/output/README.md](src/output/README.md) |

## Luồng xử lý và các file đầu ra

Một gói tin đi qua pipeline theo thứ tự:

1. **Capture và Parse:** Đọc gói Scapy thành event thô (`network`, `transport`, `application`, `status`, `errors`).
2. **Decode:** Bổ sung trường `decoded`, `decode_status` và `decode_errors` (giữ nguyên dữ liệu gốc của parser).
3. **Preprocess:** Kiểm tra kiểu/giá trị, chuẩn hóa IP, port, cờ TCP, tên miền, URI và gắn `preprocess_status`, `processing_action`, `reason`.
4. **Track flow:** Gắn `flow_id`, `direction`, `flow_state` cho các gói hợp lệ; phát ra bản tổng kết khi flow đóng hoặc hết hạn.
5. **Detect (khi có rule):** Đánh giá các rule ứng viên theo header, flow, flags, dsize, content và tạo Detection Event.
6. **Alert (khi bật `--alerts` hoặc tùy chọn cảnh báo):** Kiểm tra, gán severity, lọc suppression, gom theo cửa sổ thời gian và lưu kho.

### Các file đầu ra

| Kết quả | Đường dẫn mặc định | Ghi chú |
| --- | --- | --- |
| Event | `output/ids.jsonl` | Ghi nối tiếp từng dòng (event bị `drop` không ghi; không kèm byte payload thô) |
| Tổng kết flow | `output/flows.jsonl` | Ghi nối tiếp khi mỗi flow kết thúc |
| Detection Event | `output/detections.jsonl` | Chỉ tạo khi có nạp rule |
| Báo cáo nạp rule | `output/rule_report.json` | Ghi đè mỗi lần chạy, gồm kết quả nạp rule và thống kê engine |
| Kho cảnh báo | `output/alerts.db` | SQLite mặc định (hoặc `output/alerts.jsonl` nếu chọn JSON Lines) |
| Thống kê cảnh báo | `output/alert_summary.json` | Ghi đè mỗi lần chạy: số lượng nhận, tạo mới, gom, lọc và từ chối |

### File Detection Event

Mỗi dòng trong `detections.jsonl` gồm các trường: `timestamp`, `packet_id`, `sid`, `rev`, `msg`, `priority`, `classtype`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `application_protocol`, `flow_id`, `match` (chi tiết vùng tìm thấy và các `content` khớp), `rule_file`, `rule_line`.

## Cài đặt và cách chạy

Yêu cầu Python 3.10 trở lên. Thư viện chính là Scapy (cài qua `requirements.txt`).

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### Chạy `main.py`

Đọc PCAP và chạy pipeline cơ bản:

```powershell
python main.py --pcap path/to/traffic.pcap
```

Chạy kèm rule và bật lưu cảnh báo, sau đó xem báo cáo bằng `report.py`:

```powershell
python main.py --pcap path/to/traffic.pcap --rules path/to/local.rules --alerts
python report.py --store output/alerts.db
```

Đọc lại file event hoặc file Detection Event có sẵn:

```powershell
python main.py --events path/to/events.jsonl
python main.py --detections path/to/detections.jsonl
```

Bắt gói trực tiếp trên Windows (cần Npcap và quyền đọc card mạng):

```powershell
python main.py --list-interfaces
python main.py --interface "Wi-Fi" --count 100 --timeout 30
```

### Tham số của `report.py`

Dùng `report.py` để tổng hợp số liệu hoặc liệt kê danh sách cảnh báo từ kho (chỉ đọc, không sửa kho):

```powershell
python report.py --store output/alerts.db --from "2026-11-15 00:00" --to "2026-11-16 23:59" --text output/report.txt --json output/report.json
python report.py --store output/alerts.db --list --severity CRITICAL --sid 100001
```

Xem đầy đủ tham số dòng lệnh bằng `python main.py --help` và `python report.py --help`.

## Cấu hình

Cấu hình mặc định nằm trong [config/default.json](config/default.json). Khi truyền `--config path/to/config.json`, bạn chỉ cần ghi các khóa muốn thay đổi:

- **Flow & giới hạn đọc:** `tcp_idle_timeout` (`120.0`), `udp_idle_timeout` (`30.0`), `live_check_interval` (`1.0`), `max_active_flows` (`100000`), `max_payload_bytes` (`65536`), `max_mime_parts` (`50`), `max_event_bytes` (`1048576`).
- **Chính sách Preprocessor:** `drop_invalid_events` (`false`), `drop_unsupported_events` (`false`).
- **Nạp rule:** `rule_files`, `disabled_rule_files`, `disabled_sids`, `rule_variables` (`$HOME_NET`, `$HTTP_PORTS`...).
- **Cảnh báo & báo cáo:** `alert_storage_type` (`sqlite`), `alert_storage_path`, `severity_by_priority`, `classtype_priority`, `default_severity`, `min_severity`, `suppressed_sids`, `suppressed_src_ips`, `suppressed_dst_ips`, `suppressed_protocols`, `aggregation_enabled`, `aggregation_window`, `report_top_n`, `report_bucket`, `report_timezone`.

> Lưu ý về bộ rule mẫu: [rules/community.rules](rules/community.rules) là bộ rule cộng đồng của Snort. Cả 568 rule đang bật trong file này đều dùng thêm các keyword ngoài phạm vi bài làm (như `metadata`, `fast_pattern`, `pcre`...) nên khi nạp sẽ được phân loại `unsupported` và bỏ qua. Bạn có thể tự viết rule theo phạm vi hỗ trợ hoặc thử với các file mẫu trong [TEST/BT3](TEST/BT3/README.md).

## Giới hạn hiện tại

- **Không tái lắp luồng:** Chưa ghép TCP stream và chưa lắp lại gói IPv4 phân mảnh; các giao thức trải qua nhiều gói chỉ xét dữ liệu nằm trong từng gói.
- **Giao thức ứng dụng:** Chưa giải mã TLS/HTTPS, chưa giải nén body HTTP `gzip`/`deflate` và chưa ghép HTTP `chunked`. Nhận diện DNS theo port 53 và SMTP theo port 25/587.
- **Nguồn bắt gói & IPv6:** File capture chỉ đọc định dạng PCAP (chưa hỗ trợ PCAPNG). Parser gói tin chỉ đọc IPv4; event IPv6 hiện chỉ hỗ trợ khi nạp qua `--events` hoặc `--detections`.
- **Trạng thái theo phiên chạy:** Bảng flow và cửa sổ gom cảnh báo chỉ tồn tại trong một lần chạy `main.py`, không gom nối qua các lần chạy độc lập.
- **Tập con Snort:** Chỉ hỗ trợ các keyword trong phạm vi bài làm (`content`, `nocase`, `offset`, `depth`, `distance`, `within`, `flags`, `dsize`, `flow`, `msg`, `sid`, `rev`, `classtype`, `priority`).

## Cấu trúc thư mục

```text
main.py                 Chương trình chính chạy capture và pipeline
report.py               Chương trình truy vấn kho cảnh báo và xuất báo cáo
config/default.json     Cấu hình mặc định
rules/                  Bộ rule Snort cộng đồng đi kèm
src/                    Mã nguồn từng module (capture, parser, decoder, preprocessor, flow, rules, detection, alert, report, output)
TEST/                   Bộ ca kiểm thử bắt buộc BT1–BT4 và kiểm thử mở rộng
images/                 Hình ảnh và sơ đồ minh họa
```

Chạy toàn bộ bộ kiểm thử tự động (910 test case):

```powershell
python -m pytest
```
