# Hệ thống phát hiện xâm nhập mạng (IDS)

Đồ án môn NT204.R11.ANTN. Sinh viên: Trang Tuấn Anh, MSSV 24520131.

Hệ thống đọc gói tin từ card mạng hoặc file PCAP, so khớp với rule theo cú pháp Snort và tạo cảnh báo khi có gói khớp. Chương trình viết bằng Python, chạy bằng dòng lệnh, chỉ phát hiện chứ không chặn gói tin.

Báo cáo đầy đủ về phương pháp, kết quả đánh giá và hạn chế nằm ở [BAO_CAO_HE_THONG_IDS.md](BAO_CAO_HE_THONG_IDS.md).

## Cài đặt

Yêu cầu Python 3.10 trở lên.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Bắt gói trực tiếp trên Windows cần cài thêm Npcap và có quyền đọc card mạng.

## Chạy thử

Lệnh dưới đây phân tích một file PCAP có sẵn, trong đó có hai request tấn công directory traversal, rồi in báo cáo:

```powershell
python main.py --pcap TEST/BT3/case14_detection_event/input.pcap --rules TEST/BT3/case14_detection_event/input.rules --show-alerts
python report.py --store output/alerts.db
```

Kết quả là một cảnh báo mức `CRITICAL`, gộp từ hai lần rule khớp.

## Các cách chạy

Mỗi lần chạy `main.py` nhận một nguồn dữ liệu:

| Tham số | Nguồn dữ liệu |
| --- | --- |
| `--pcap FILE` | File PCAP |
| `--interface TEN` | Card mạng; xem danh sách bằng `--list-interfaces` |
| `--events FILE` | Event đã lưu từ lần chạy trước, bỏ qua bước đọc gói tin |
| `--detections FILE` | Kết quả khớp rule đã lưu, chỉ chạy phần cảnh báo |

Bước so khớp chỉ chạy khi có rule, truyền qua `--rules` hoặc khai báo trong cấu hình. Không có rule thì chương trình vẫn phân tích gói tin và thống kê luồng. Thêm `--alerts` để tạo cảnh báo.

```powershell
python main.py --interface "Wi-Fi" --count 100 --timeout 30 --rules my.rules --alerts
python main.py --detections output/detections.jsonl --alert-store output/replay.db
```

`report.py` đọc kho cảnh báo, có thể chọn khoảng thời gian, ghi ra file, hoặc liệt kê từng cảnh báo:

```powershell
python report.py --store output/alerts.db --from "2026-11-15 00:00" --to "2026-11-16 23:59" --text output/report.txt --json output/report.json
python report.py --store output/alerts.db --list --severity CRITICAL --sid 100001
```

Danh sách tham số đầy đủ: `python main.py --help` và `python report.py --help`.

## File kết quả

| File | Nội dung | Khi chạy lại |
| --- | --- | --- |
| `output/ids.jsonl` | Event, mỗi dòng một gói tin | Ghi tiếp vào cuối |
| `output/flows.jsonl` | Tổng kết từng luồng | Ghi tiếp vào cuối |
| `output/detections.jsonl` | Từng lần rule khớp | Ghi tiếp vào cuối |
| `output/rule_report.json` | Kết quả nạp rule và lý do loại | Ghi đè |
| `output/alerts.db` | Kho cảnh báo SQLite | Thêm cảnh báo mới |
| `output/alert_summary.json` | Số lần khớp đã nhận, gộp, lọc, từ chối | Ghi đè |

### File Detection Event

Mỗi dòng trong `detections.jsonl` mô tả một lần rule khớp với một gói tin, gồm ba nhóm trường:

- về rule: `sid`, `rev`, `msg`, `priority`, `classtype`, `rule_file`, `rule_line`;
- về gói tin: `timestamp`, `packet_id`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `application_protocol`, `flow_id`;
- về phần khớp: `match`, cho biết chuỗi nào được tìm thấy, ở vùng dữ liệu nào và vị trí nào.

## Kiến trúc

```mermaid
flowchart TB
    subgraph one["Phân tích gói tin"]
        direction LR
        src["Card mạng,<br>file PCAP"] --> cap["Capture"] --> par["Parser"] --> dec["Decoder"] --> pre["Preprocessor"] --> flo["Flow Tracker"]
    end
    subgraph two["Phát hiện và cảnh báo"]
        direction LR
        rul["File rule"] --> det["Detection"] --> ale["Alert"] --> db["Kho cảnh báo"] --> rep["Report"]
    end
    one --> two
```

[src/pipeline.py](src/pipeline.py) gọi các bước từ Parser đến Detection theo thứ tự. [main.py](main.py) lo phần đọc nguồn, ghi file và chuyển kết quả khớp sang Alert. Mỗi module có tài liệu riêng:

| Module | Nhiệm vụ |
| --- | --- |
| [capture](src/capture/README.md) | Đọc gói tin từ card mạng, file PCAP hoặc file event |
| [parser](src/parser/README.md) | Tách các trường IPv4, TCP, UDP, HTTP, DNS, SMTP |
| [decoder](src/decoder/README.md) | Giải mã URI, form, HTML và thư điện tử |
| [preprocessor](src/preprocessor/README.md) | Kiểm tra và chuẩn hóa event |
| [flow](src/flow/README.md) | Ghép gói tin thành luồng, theo dõi trạng thái TCP |
| [rules](src/rules/README.md) | Đọc và kiểm tra file rule, lập chỉ mục |
| [detection](src/detection/README.md) | So khớp event với rule |
| [alert](src/alert/README.md) | Xếp mức, lọc, gộp và lưu cảnh báo |
| [report](src/report/README.md) | Thống kê kho cảnh báo |
| [output](src/output/README.md) | Ghi file JSON Lines |

Ngoài `src/`, thư mục [rules](rules/README.md) chứa bộ rule cộng đồng của Snort và [TEST](TEST/README.md) chứa dữ liệu cùng mã kiểm thử.

## Cấu hình

Giá trị mặc định nằm trong [config/default.json](config/default.json). Để thay đổi, tạo một file JSON chỉ gồm những khóa cần sửa rồi truyền qua `--config`. Ví dụ, file sau rút ngắn thời gian chờ và bỏ các cảnh báo mức thấp:

```json
{
  "tcp_idle_timeout": 30,
  "min_severity": "MEDIUM"
}
```

Các khóa được chia theo bước xử lý:

| Bước | Khóa |
| --- | --- |
| Giới hạn khi đọc | `max_payload_bytes`, `max_mime_parts`, `max_event_bytes` |
| Kiểm tra event | `drop_invalid_events`, `drop_unsupported_events` |
| Luồng | `tcp_idle_timeout`, `udp_idle_timeout`, `live_check_interval`, `max_active_flows` |
| Rule | `rule_files`, `disabled_rule_files`, `disabled_sids`, `rule_variables` |
| Mức nghiêm trọng | `severity_by_priority`, `classtype_priority`, `default_severity` |
| Lọc cảnh báo | `min_severity`, `suppressed_sids`, `suppressed_src_ips`, `suppressed_dst_ips`, `suppressed_protocols` |
| Gộp và lưu | `aggregation_enabled`, `aggregation_window`, `alert_storage_type`, `alert_storage_path` |
| Báo cáo | `report_top_n`, `report_bucket`, `report_timezone` |

## Giới hạn hiện tại

Hệ thống xét từng gói tin riêng lẻ. Dữ liệu của một luồng TCP không được ghép lại, nên nội dung trải trên nhiều gói có thể không được phát hiện. Gói IPv4 phân mảnh cũng không được ghép.

Các dữ liệu chưa đọc được gồm lưu lượng TLS, body HTTP nén hoặc dùng `chunked`, file PCAPNG và gói IPv6. Riêng IPv6 vẫn xử lý được khi đưa vào qua `--events` hoặc `--detections`.

Rule chỉ được hỗ trợ một phần cú pháp Snort, xem [danh sách](src/rules/README.md#cú-pháp-được-hỗ-trợ). Bộ rule cộng đồng kèm theo dùng các từ khóa ngoài phạm vi này, nên cả 568 rule đang bật đều bị bỏ qua khi nạp. Rule mẫu dùng được nằm trong [TEST/BT3](TEST/BT3/README.md).

Bảng luồng và việc gộp cảnh báo chỉ tồn tại trong một lần chạy.

## Kiểm thử

```powershell
python -m pytest
```

Bộ kiểm thử có 910 bài, chạy khoảng một phút và không cần card mạng. Chi tiết ở [TEST/README.md](TEST/README.md).

## Khai báo sử dụng AI

| Phần | Công cụ | Mục đích | Mã nguồn có AI hỗ trợ |
| --- | --- | --- | --- |
| Bài tập 1 | OpenAI Codex | Viết và rà soát mã nguồn, viết mô tả hàm và tài liệu | `main.py`, `src/capture/`, `src/parser/`, `src/output/jsonl.py` |
| Bài tập 2 | OpenAI Codex | Thiết kế, viết và rà soát mã nguồn, viết kiểm thử và tài liệu | `main.py`, `src/config.py`, `src/pipeline.py`, `src/capture/`, `src/parser/packet.py`, `src/decoder/`, `src/preprocessor/`, `src/flow/`, `TEST/` |
| Bài tập 3 | Claude Code (Sonnet 5.5) | Viết mã nguồn và kiểm thử, đối chiếu cú pháp rule với tài liệu Snort, tải và thống kê bộ rule cộng đồng | `src/rules/`, `src/detection/`, phần bổ sung trong `main.py`, `src/config.py`, `config/default.json`, `src/pipeline.py`, `src/flow/`; `TEST/BT3/`, `TEST/extra/mixed_traffic/` và các kiểm thử liên quan |
| Bài tập 4 | Claude Code (Sonnet 5.5) | Thiết kế, viết mã nguồn và kiểm thử, viết tài liệu, sửa lỗi bắt gói với Scapy 2.8 | `src/alert/`, `src/report/`, `report.py`, `src/output/paths.py`, phần bổ sung trong `main.py`, `src/config.py`, `config/default.json`, `src/capture/live.py`; `TEST/BT4/`, `TEST/extra/alert_report_traffic/` và các kiểm thử liên quan |
| Báo cáo và README | Claude Code (Opus 5.5) | Viết lại nội dung, dựng sơ đồ và file PDF | Không thay đổi mã nguồn |
