# Kiểm thử

Thư mục `TEST` gồm hai phần chính:

- **Các ca bắt buộc (`BT1`, `BT2`, `BT3`, `BT4`):** Mỗi bài tập có một thư mục riêng chứa dữ liệu đầu vào, giá trị mong đợi, kết quả chạy thực tế, kết quả đối chiếu và README cho từng ca.
- **Phần kiểm thử mở rộng (`extra`):** Kiểm thử đơn vị cho từng module trong `src/`, các bộ traffic tổng hợp lớn (~2.000 gói), thử nghiệm với `rules/community.rules` và bắt gói trực tiếp.

```text
TEST/
  README.md
  conftest.py                  Fixture dùng chung cho pytest (hàm dựng event mẫu)
  support/                     Hàm trợ giúp dùng chung cho các script và bài kiểm thử
    paths.py                   Đường dẫn tới các thư mục BT1–BT4 và extra
    builders.py                Hàm dựng gói tin tổng hợp bằng Scapy
    checks.py                  Đọc/ghi JSONL, tra giá trị theo đường dẫn và đối chiếu kết quả
  BT1/                         Bài tập 1: 12 ca bắt buộc (--parse-only)
  BT2/                         Bài tập 2: 14 ca bắt buộc T01–T14
  BT3/                         Bài tập 3: 14 ca bắt buộc (và ca B1 lưu trong extra)
  BT4/                         Bài tập 4: 14 ca bắt buộc TC01–TC14
  extra/                       Kiểm thử mở rộng và 775 unit test theo từng module
```

Xem chi tiết từng bộ tại: [BT1](BT1/README.md) · [BT2](BT2/README.md) · [BT3](BT3/README.md) · [BT4](BT4/README.md) · [extra](extra/README.md).

## Chạy bộ kiểm thử

Từ thư mục gốc repo (tổng cộng 910 test case tự động, đọc dữ liệu offline hoặc mock nên không cần card mạng):

```powershell
python -m pytest                 # chạy toàn bộ 910 test
python -m pytest TEST/BT2        # chỉ chạy các ca bắt buộc của Bài tập 2
python -m pytest TEST/extra      # chỉ chạy kiểm thử mở rộng và unit test module
```

Mỗi bài test trong `BT1`–`BT4` vừa đối chiếu kết quả chạy trực tiếp qua `main.py`/`report.py` với `expected.json`, vừa kiểm tra tính tái hiện so với kết quả mẫu đã lưu.

## Tạo lại dữ liệu mẫu các ca (`run_cases.py`)

Mặc định các script `run_cases.py` không ghi đè kết quả đã lưu; cần truyền thêm `--overwrite` nếu muốn sinh lại:

```powershell
python TEST/BT2/run_cases.py --case T07 --overwrite
python TEST/BT3/run_cases.py --case 07 --overwrite
python TEST/BT3/run_cases.py --case B1 --overwrite
python TEST/BT4/run_cases.py --case TC07 --overwrite
python TEST/extra/alert_report_traffic/run_traffic.py --overwrite
```

Lưu ý: Bộ ca `BT1` giữ nguyên dữ liệu mẫu đã tạo từ đầu nên không có `run_cases.py`.

## Quy ước thêm kiểm thử mới

- Ca bắt buộc cho bài mới: bố trí tương tự `BT2`/`BT3`/`BT4` và dùng chung tiện ích trong `support/`.
- Unit test bổ sung cho module nào đặt vào `TEST/extra/modules/<tên module>/`, đặt tên file không trùng nhau để pytest thu thập đầy đủ.

[Về trang chính](../README.md)
