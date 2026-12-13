# Xây dựng hệ thống phát hiện xâm nhập mạng dựa trên rule Snort

Môn học: NT204.R11.ANTN - Hệ thống tìm kiếm, phát hiện và ngăn ngừa xâm nhập  
Sinh viên thực hiện: Trang Tuấn Anh - 24520131  
Giảng viên hướng dẫn: ThS. Đỗ Hoàng Hiển  
Ngày hoàn thành: 13/12/2026

## Tóm tắt

Báo cáo trình bày một hệ thống phát hiện xâm nhập mạng (IDS) hoạt động theo dấu hiệu, viết bằng Python. Hệ thống đọc gói tin từ card mạng hoặc file PCAP, phân tích và giải mã nội dung, ghép các gói thành luồng kết nối, so khớp với rule theo cú pháp Snort rồi quản lý cảnh báo. Hệ thống được kiểm thử bằng 54 ca theo yêu cầu đề bài, 775 bài kiểm thử cho từng module và hai bộ lưu lượng tổng hợp khoảng 2.000 gói mỗi bộ. Toàn bộ 910 bài kiểm thử tự động đều đạt. Hệ thống phát hiện được cả những request tấn công đã che giấu bằng mã hóa URI. Hạn chế chính là hệ thống xét từng gói riêng lẻ, chưa ghép lại dữ liệu của luồng TCP, và mới hỗ trợ một phần cú pháp rule của Snort.

## 1. Giới thiệu

### 1.1. Bối cảnh

Hệ thống phát hiện xâm nhập theo dõi lưu lượng mạng để tìm dấu hiệu tấn công và báo cho người quản trị [1]. Một hướng tiếp cận phổ biến là phát hiện theo dấu hiệu: mỗi kiểu tấn công đã biết được mô tả bằng một rule, và hệ thống so từng gói tin với các rule này. Snort là công cụ tiêu biểu của hướng này, với cấu trúc gồm bộ giải mã gói tin, bộ phát hiện và bộ ghi cảnh báo [2].

Việc so khớp trực tiếp trên byte của gói tin không đủ để phát hiện tấn công. Kẻ tấn công có thể viết cùng một nội dung theo nhiều cách để tránh rule, hoặc lợi dụng chỗ hệ thống phát hiện hiểu gói tin khác với máy đích [3]. Vì vậy, hệ thống cần giải mã và chuẩn hóa dữ liệu, đồng thời biết gói tin thuộc kết nối nào, trước khi so khớp.

### 1.2. Mục tiêu và phạm vi

Đồ án xây dựng một IDS hoàn chỉnh ở quy mô nhỏ, từ bước đọc gói tin đến bước lập báo cáo. Hệ thống xử lý IPv4, TCP, UDP và ba giao thức ứng dụng là HTTP/1.x, DNS và SMTP. Rule được đọc từ file theo một phần cú pháp Snort.

Hệ thống chỉ phát hiện và cảnh báo, không chặn gói tin. Chương trình chạy bằng dòng lệnh trên một máy, không có giao diện web.

## 2. Kiến trúc hệ thống

Hệ thống gồm bảy module nối tiếp nhau và một chương trình báo cáo riêng (Hình 1). Nửa đầu của quy trình biến gói tin thành dữ liệu có cấu trúc. Nửa sau so khớp dữ liệu này với rule và quản lý cảnh báo.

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

**Hình 1.** Kiến trúc tổng thể của hệ thống.

Đơn vị dữ liệu trao đổi giữa các module là *event*, một bản ghi mô tả một gói tin. Parser tạo event, các module sau bổ sung dần thông tin vào đó. Bảng 1 tóm tắt nhiệm vụ của từng module.

**Bảng 1.** Nhiệm vụ của các module.

| Module | Nhiệm vụ |
| ------------ | ---------------------------------------------------- |
| Capture | Đọc gói tin từ card mạng hoặc file PCAP |
| Parser | Tách các trường IPv4, TCP, UDP, HTTP, DNS và SMTP |
| Decoder | Giải mã nội dung ứng dụng về dạng chữ đọc được |
| Preprocessor | Kiểm tra giá trị, chuẩn hóa cách biểu diễn |
| Flow Tracker | Ghép gói tin thành luồng, theo dõi trạng thái TCP |
| Detection | So khớp event với rule, ghi nhận từng lần khớp |
| Alert | Xếp mức nghiêm trọng, lọc, gộp và lưu cảnh báo |
| Report | Thống kê cảnh báo theo thời gian, mức độ, rule và địa chỉ |

Ngoài gói tin, hệ thống nhận được hai loại đầu vào trung gian. File event đi thẳng vào Decoder, còn file kết quả so khớp đi thẳng vào Alert. Nhờ đó, từng phần của hệ thống có thể được kiểm thử độc lập mà không phải dựng lại gói tin.

## 3. Phương pháp xử lý

### 3.1. Thu thập và phân tích gói tin

Hệ thống dùng thư viện Scapy để bắt gói tin trực tiếp và đọc file PCAP. Các gói được xử lý lần lượt ngay khi đọc, không nạp toàn bộ file vào bộ nhớ.

Parser nhận diện HTTP và các lệnh SMTP chính dựa trên nội dung, do đó HTTP chạy trên cổng không chuẩn vẫn được đọc đúng. DNS được nhận diện theo cổng 53; phản hồi SMTP và nội dung thư được nhận diện với sự hỗ trợ của cổng 25 và 587.

Khi gặp gói tin hỏng, Parser ghi trạng thái lỗi và lý do vào event của gói đó rồi xử lý gói tiếp theo. Một gói sai định dạng không làm dừng hệ thống.

### 3.2. Giải mã nội dung

Decoder xử lý mã hóa phần trăm (percent-encoding) trong URI và form, thực thể HTML, và hai cách mã hóa Base64, Quoted-Printable trong thư điện tử. Kết quả được lưu riêng, dữ liệu gốc vẫn được giữ để đối chiếu.

Mỗi chuỗi chỉ được giải mã một lần, theo quy định của RFC 3986 [4]. Ví dụ, `%2527` trở thành `%27` và dừng ở đó. Giải mã lặp lại có thể tạo ra một nội dung mà máy đích không bao giờ nhận được.

### 3.3. Kiểm tra và chuẩn hóa

Cùng một thông tin có thể được biểu diễn theo nhiều cách, chẳng hạn `WWW.Example.TEST.` và `www.example.test`. Preprocessor đưa tên giao thức, địa chỉ IP, tên miền, header và thời gian về một dạng thống nhất để các bước sau so sánh được.

Module này cũng kiểm tra tính hợp lệ của từng trường và phân loại event như Bảng 2. Theo cấu hình mặc định, không event nào bị loại khỏi kết quả.

**Bảng 2.** Phân loại event sau bước kiểm tra.

| Nhãn | Điều kiện | Cách xử lý |
| ------- | -------------------------------- | -------------------------------- |
| `process` | Có đủ địa chỉ, cổng, thời gian và thuộc TCP hoặc UDP | Chuyển sang Flow Tracker |
| `skip` | Dữ liệu sai hoặc thuộc loại chưa hỗ trợ theo dõi luồng, như ICMP | Ghi ra file kèm lý do, không ghép vào luồng |
| `drop` | Như `skip`, khi người dùng bật tùy chọn loại bỏ | Không ghi ra file |

### 3.4. Theo dõi luồng kết nối

Một luồng (flow) gồm các gói tin trao đổi giữa hai cặp địa chỉ IP và cổng trên cùng một giao thức. Cả hai chiều được ghép vào một luồng. Bên gửi gói đầu tiên được coi là client.

Đối với TCP, hệ thống suy ra trạng thái kết nối từ các cờ điều khiển (Hình 2). Đây là mô hình rút gọn so với máy trạng thái trong RFC 9293 [5], vì hệ thống chỉ quan sát gói tin chứ không tham gia kết nối.

```mermaid
flowchart LR
    N["NEW"] -->|SYN/ACK| H["HANDSHAKE"] -->|ACK| E["ESTABLISHED"] -->|FIN| C["CLOSING"] -->|"đủ hai FIN<br>và ACK"| D["CLOSED"]
    E -->|RST| R["RESET"]
```

**Hình 2.** Các chuyển trạng thái TCP thường gặp. Cờ RST đưa luồng sang `RESET` từ mọi trạng thái chưa kết thúc.

Nếu việc thu thập bắt đầu khi kết nối đã tồn tại, gói ACK đầu tiên đưa luồng thẳng sang `ESTABLISHED`. Luồng kết thúc khi TCP đóng, khi không có gói mới trong 120 giây với TCP hoặc 30 giây với UDP, hoặc khi hết dữ liệu. Lúc đó hệ thống ghi lại thời gian, số gói, số byte theo từng chiều và lý do kết thúc.

### 3.5. So khớp rule

Rule được nạp và kiểm tra trước khi xử lý gói tin đầu tiên. Bảng 3 liệt kê phần cú pháp Snort [6] mà hệ thống hỗ trợ.

**Bảng 3.** Phạm vi cú pháp rule được hỗ trợ.

| Nhóm | Thành phần |
| -------------------- | -------------------------------------------- |
| Hành động và giao thức | `alert`; `tcp`, `udp`, `ip` |
| Địa chỉ và cổng | `any`, IPv4, CIDR, cổng đơn, khoảng cổng, danh sách, phủ định, biến |
| Chiều | `->`, `<>` |
| Nội dung | `content`, `nocase`, `offset`, `depth`, `distance`, `within` |
| Gói tin và luồng | `flags`, `dsize`, `flow` |
| Thông tin | `msg`, `sid`, `rev`, `classtype`, `priority` |

Rule chứa thành phần ngoài phạm vi này bị loại toàn bộ. Nếu chỉ bỏ qua thành phần lạ, rule còn lại sẽ rộng hơn ý định của người viết. Chẳng hạn, một rule gồm `content:"GET"` và một biểu thức `pcre` sẽ khớp với mọi request GET nếu bỏ phần `pcre`.

Các rule hợp lệ được lập chỉ mục theo giao thức và cổng, nên mỗi gói tin chỉ phải xét một tập nhỏ rule ứng viên. Với mỗi ứng viên, hệ thống kiểm tra lần lượt địa chỉ và cổng, trạng thái luồng, cờ và kích thước gói, cuối cùng là `content`. Việc tìm chuỗi tốn nhiều thời gian nhất nên được đặt sau cùng.

Chuỗi `content` được tìm trên hai vùng dữ liệu: byte gốc của gói tin và nội dung đã giải mã. Rule khớp nếu toàn bộ điều kiện thỏa trên cùng một vùng. Ngược lại, với điều kiện phủ định, rule không khớp khi chuỗi bị cấm xuất hiện ở bất kỳ vùng nào.

### 3.6. Quản lý cảnh báo

Một đợt quét cổng có thể làm cùng một rule khớp hàng trăm lần. Để người quản trị không bị quá tải, hệ thống gộp các lần khớp có cùng rule, địa chỉ nguồn và địa chỉ đích trong cửa sổ 60 giây thành một cảnh báo. Cảnh báo lưu số lần khớp cùng thời điểm đầu và cuối.

Mức nghiêm trọng được xác định từ `priority` của rule, với bốn mức `CRITICAL`, `HIGH`, `MEDIUM` và `LOW`. Nếu rule không khai báo `priority`, hệ thống tra theo `classtype` dựa trên bảng phân loại mặc định của Snort 3. Nếu không có cả hai, cảnh báo nhận mức `LOW`.

Người dùng có thể lọc cảnh báo theo rule, địa chỉ, giao thức hoặc mức tối thiểu. Cảnh báo được lưu trong SQLite theo mặc định, hoặc trong file JSON Lines.

### 3.7. Báo cáo

Chương trình báo cáo đọc kho cảnh báo và không thay đổi dữ liệu trong đó. Kết quả gồm tổng số cảnh báo, phân bố theo mức nghiêm trọng, các rule và địa chỉ xuất hiện nhiều nhất, thống kê theo giao thức và theo thời gian. Báo cáo được xuất ở dạng chữ hoặc JSON.

## 4. Tình huống minh họa

Phần này theo dõi hai gói tin tấn công qua toàn bộ hệ thống. Dữ liệu lấy từ ca kiểm thử 14 của Bài tập 3. Máy `10.0.0.5` kết nối tới web server `192.168.1.20` và gửi hai request nhằm đọc file `/etc/passwd` bằng kỹ thuật duyệt ngược thư mục (directory traversal):

```text
Gói 4:  GET /../../etc/passwd HTTP/1.1
Gói 5:  GET /a/..%2f..%2fetc/passwd HTTP/1.1
```

Gói 5 thay dấu `/` bằng `%2f` để che giấu chuỗi `../`. Rule được sử dụng chỉ tìm đúng chuỗi này:

```text
alert tcp any any -> any 80 (msg:"Directory traversal detected";
    flow:to_server,established; content:"../";
    classtype:web-application-attack; priority:1; sid:100001; rev:1;)
```

Sau bước giải mã, event của gói 5 chứa cả URI gốc và URI đã giải mã. Phần trích dưới đây đã lược bớt các trường không liên quan:

```json
{
  "packet_id": 5,
  "application": {"method": "GET", "uri": "/a/..%2f..%2fetc/passwd"},
  "decoded":     {"uri": "/a/../../etc/passwd"},
  "direction": "forward",
  "flow_state": "ESTABLISHED"
}
```

Flow Tracker đã ghi nhận đủ ba gói bắt tay trước đó, nên cả hai gói đều thỏa điều kiện `flow:to_server,established`. Bảng 4 cho thấy rule khớp với hai gói ở hai vùng dữ liệu khác nhau. Nếu không có bước giải mã, gói 5 sẽ không bị phát hiện.

**Bảng 4.** Vị trí tìm thấy chuỗi `../` trong hai gói tin.

| Gói tin | Vùng dữ liệu | Vị trí (byte) |
| ------------ | ------------------------ | ------------: |
| 4 | Byte gốc | 5 |
| 5 | Nội dung đã giải mã | 7 |

Hai lần khớp có cùng rule, cùng địa chỉ nguồn và đích, và cách nhau 0,01 giây, nên được gộp thành một cảnh báo. Rule có `priority:1`, tương ứng mức `CRITICAL`. Báo cáo cuối cùng ghi nhận một cảnh báo gồm hai lần khớp:

```text
Total alerts: 1 | Critical: 1 | High: 0 | Medium: 0 | Low: 0
Total events: 2 | Partial alerts: 0
Top SID: 100001 (1) | Top source: 10.0.0.5 (1) | Top destination: 192.168.1.20 (1)
```

## 5. Đánh giá

### 5.1. Thiết kế kiểm thử

Việc kiểm thử gồm ba nhóm. Nhóm thứ nhất là 54 ca theo yêu cầu đề bài, gồm 12 ca của Bài tập 1 và 14 ca cho mỗi bài từ 2 đến 4. Nhóm thứ hai gồm 775 bài kiểm thử cho từng module. Nhóm thứ ba dùng hai bộ lưu lượng lớn, trong đó nhiều kết nối diễn ra xen kẽ, để kiểm tra những tình huống mà các ca nhỏ không thể hiện được.

Đáp án của hai bộ lưu lượng lớn được tính từ chính các gói tin lúc sinh dữ liệu, bằng mã nguồn tách biệt với hệ thống. Cách làm này tránh việc lấy kết quả của hệ thống làm đáp án cho chính nó.

### 5.2. Kết quả

Toàn bộ 910 bài kiểm thử tự động đều đạt trong lần chạy ngày 13/12/2026. Kết quả trên hai bộ lưu lượng lớn trùng với đáp án ở mọi phép đối chiếu (Bảng 5).

**Bảng 5.** Kết quả trên hai bộ lưu lượng tổng hợp.

| Bộ dữ liệu | Nội dung | Gói tin | Luồng | Lần khớp |
| ---------------- | ------------------------------ | --------: | -------: | ---------: |
| `office_day` | Web, thư, DNS, SSH của một văn phòng, kèm một số tấn công | 2.130 | 236 | 53 |
| `scan_and_attack` | Quét cổng, SYN flood, dò mật khẩu, tấn công web | 2.013 | 489 | 444 |

Khi đưa bộ `scan_and_attack` qua Alert với cửa sổ gộp 10 giây, 444 lần khớp được gộp thành 236 cảnh báo. Chức năng bắt gói trực tiếp được thử thủ công trên card Wi-Fi và không nằm trong số các bài kiểm thử tự động.

### 5.3. Khả năng dùng rule có sẵn

Đồ án thử nạp bộ rule cộng đồng của Snort, gồm 568 rule đang bật. Hệ thống đọc được toàn bộ file mà không gặp lỗi, nhưng không rule nào sử dụng được vì tất cả đều chứa từ khóa ngoài phạm vi. Các từ khóa gặp nhiều nhất là `metadata` (568 rule), `fast_pattern` (425), `reference` (423), `http_uri` (216), `flowbits` (199) và `pcre` (185).

Ba từ khóa đứng đầu không thêm điều kiện so khớp mới. Khi thử xóa riêng ba từ khóa này khỏi file rồi nạp lại, 43 trên 568 rule trở nên hợp lệ. Như vậy, muốn dùng được phần lớn bộ rule cộng đồng thì hệ thống còn phải hỗ trợ các từ khóa có ảnh hưởng đến việc so khớp, trước hết là `http_uri`, `flowbits` và `pcre`.

## 6. Hạn chế

Hạn chế quan trọng nhất là hệ thống so khớp trên từng gói tin và không ghép lại dữ liệu của luồng TCP. Kẻ tấn công có thể chia chuỗi `../` ra hai gói để tránh bị phát hiện, đây là một kỹ thuật né tránh đã được biết từ lâu [3]. Các gói IPv4 bị phân mảnh cũng chưa được ghép lại.

Về phạm vi dữ liệu, hệ thống chưa đọc được lưu lượng mã hóa như HTTPS, nội dung HTTP nén, gói IPv6 và định dạng PCAPNG.

Trạng thái TCP được suy ra từ cờ mà không kiểm tra số thứ tự. Một gói RST giả mạo có thể làm hệ thống đóng luồng trong khi kết nối thật vẫn tiếp tục. Ngoài ra, nếu việc thu thập bắt đầu giữa kết nối, bên gửi gói đầu tiên có thể là server, khiến chiều của luồng bị xác định ngược.

Việc gộp cảnh báo chỉ có hiệu lực trong một lần chạy. Cuối cùng, hai bộ lưu lượng lớn đều là dữ liệu tổng hợp, nên kết quả ở phần 5 xác nhận hệ thống hoạt động đúng thiết kế nhưng chưa cho biết tỷ lệ báo sai và bỏ sót trên mạng thật.

## 7. Kết luận

Đồ án đã xây dựng được một IDS theo dấu hiệu bao gồm đầy đủ các bước từ thu thập gói tin đến báo cáo. Tình huống minh họa cho thấy việc giải mã trước khi so khớp giúp phát hiện tấn công đã bị che giấu, điều mà so khớp trên byte gốc không làm được.

Hướng phát triển ưu tiên là ghép lại dữ liệu luồng TCP, vì hiện nay chỉ cần chia nhỏ nội dung tấn công ra nhiều gói là tránh được rule. Tiếp theo là mở rộng cú pháp rule để dùng được bộ rule cộng đồng, và đánh giá trên lưu lượng thật để đo tỷ lệ báo sai.

## Tài liệu tham khảo

[1] K. Scarfone và P. Mell, *Guide to Intrusion Detection and Prevention Systems (IDPS)*, NIST Special Publication 800-94, 2007. <https://doi.org/10.6028/NIST.SP.800-94>

[2] M. Roesch, "Snort - Lightweight Intrusion Detection for Networks", *Proceedings of the 13th USENIX Conference on System Administration (LISA '99)*, tr. 229-238, 1999.

[3] T. H. Ptacek và T. N. Newsham, *Insertion, Evasion, and Denial of Service: Eluding Network Intrusion Detection*, Secure Networks, Inc., 1998.

[4] T. Berners-Lee, R. Fielding và L. Masinter, *Uniform Resource Identifier (URI): Generic Syntax*, RFC 3986, mục 2.4, 2005.

[5] W. Eddy, *Transmission Control Protocol (TCP)*, RFC 9293, 2022.

[6] *Snort 3 Rule Writing Guide*. <https://docs.snort.org>

## Phụ lục A. Cài đặt và sử dụng

Hệ thống yêu cầu Python 3.10 trở lên. Bắt gói trực tiếp trên Windows cần cài thêm Npcap.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Các lệnh sau chạy lại tình huống ở phần 4 và in báo cáo:

```powershell
python main.py --pcap TEST/BT3/case14_detection_event/input.pcap `
    --rules TEST/BT3/case14_detection_event/input.rules --show-alerts
python report.py --store output/alerts.db
```

Để bắt gói từ card mạng, dừng sau 100 gói hoặc 30 giây:

```powershell
python main.py --list-interfaces
python main.py --interface "Wi-Fi" --count 100 --timeout 30 `
    --rules my.rules --alerts
```

Chạy toàn bộ kiểm thử bằng `python -m pytest`. Danh sách tham số đầy đủ xem bằng `python main.py --help` và `python report.py --help`.

## Phụ lục B. File kết quả và cấu hình

**Bảng 6.** Các file kết quả trong thư mục `output/`.

| File | Nội dung | Khi chạy lại |
| ------------------ | ------------------------------ | ---------------- |
| `ids.jsonl` | Event, mỗi dòng một gói tin | Ghi tiếp vào cuối |
| `flows.jsonl` | Tổng kết từng luồng | Ghi tiếp vào cuối |
| `detections.jsonl` | Từng lần rule khớp | Ghi tiếp vào cuối |
| `rule_report.json` | Kết quả nạp rule và lý do loại | Ghi đè |
| `alerts.db` | Kho cảnh báo SQLite | Thêm cảnh báo mới |
| `alert_summary.json` | Số lần khớp đã nhận, gộp, lọc, từ chối | Ghi đè |

Giá trị mặc định của cấu hình nằm trong `config/default.json`. Người dùng thay đổi bằng cách tạo một file JSON chỉ chứa các mục cần sửa và truyền qua tham số `--config`.

**Bảng 7.** Các mục cấu hình thường dùng.

| Mục | Mặc định | Ý nghĩa |
| ------------------------ | --------: | ------------------------------------ |
| `tcp_idle_timeout` | 120 giây | Thời gian chờ trước khi đóng luồng TCP |
| `udp_idle_timeout` | 30 giây | Thời gian chờ trước khi đóng luồng UDP |
| `max_active_flows` | 100.000 | Số luồng được theo dõi cùng lúc |
| `max_payload_bytes` | 65.536 | Số byte tối đa được giải mã và so khớp trong mỗi gói |
| `drop_invalid_events` | `false` | Loại bỏ event có dữ liệu sai |
| `drop_unsupported_events` | `false` | Loại bỏ event thuộc loại chưa hỗ trợ |
| `min_severity` | `LOW` | Mức nghiêm trọng thấp nhất được giữ lại |
| `suppressed_sids` | rỗng | Các rule không cần cảnh báo |
| `aggregation_window` | 60 giây | Độ dài cửa sổ gộp cảnh báo |
| `report_top_n` | 5 | Số dòng trong các bảng xếp hạng |
| `report_timezone` | `+00:00` | Múi giờ dùng trong báo cáo |
