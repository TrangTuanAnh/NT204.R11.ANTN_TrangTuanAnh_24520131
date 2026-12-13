# Bộ rule cộng đồng của Snort

Thư mục này chứa bộ Community Rules của Snort 2, dùng để kiểm tra khả năng nạp một file rule thật. File được giữ nguyên như bản tải về.

| File | Nội dung |
| --- | --- |
| `community.rules` | Bộ rule |
| `LICENSE` | Giấy phép GNU GPL v2 |
| `AUTHORS` | Danh sách tác giả |

Bộ rule được tải ngày 02/11/2026 từ `https://www.snort.org/downloads/community/community-rules.tar.gz`. Mã SHA-256 để đối chiếu:

```text
community-rules.tar.gz  631d4251af4af8528a83fb43f9255ae6cbbce37b853dbe00dbfc9d86e1f6685f
community.rules         21d3087b048c849f6484f91fff959f2b6ab343a454df8a766616c5f3e777f2f7
```

## Kết quả nạp

File có 4.038 dòng, trong đó 568 rule đang bật. Phần còn lại là comment và các rule đã bị tắt sẵn. Cả 568 rule đều đọc được, nhưng đều bị xếp `unsupported` và không được dùng để so khớp, vì chứa từ khóa ngoài phạm vi của hệ thống:

| Từ khóa | Số rule sử dụng |
| --- | ---: |
| `metadata` | 568 |
| `fast_pattern` | 425 |
| `reference` | 423 |
| `http_uri` | 216 |
| `flowbits` | 199 |
| `pcre` | 185 |

Lý do bỏ cả rule thay vì chỉ bỏ từ khóa được giải thích ở [tài liệu module Rules](../src/rules/README.md#kết-quả-kiểm-tra-rule). Để phát hiện tấn công, cần dùng rule tự viết trong phạm vi hỗ trợ; có mẫu ở [TEST/BT3](../TEST/BT3/README.md).

Lệnh chạy lại và kết quả đã lưu nằm ở [TEST/extra/snort_community_rules](../TEST/extra/snort_community_rules/README.md).

[Về trang chính](../README.md)
