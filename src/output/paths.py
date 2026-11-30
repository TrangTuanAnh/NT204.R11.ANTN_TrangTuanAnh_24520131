"""So sánh đường dẫn, dùng chung cho các chương trình trước khi ghi file kết quả."""

from pathlib import Path


def same_file(first: Path, second: Path) -> bool:
    """Hai đường dẫn có trỏ tới cùng một file không.

    Tính cả trường hợp viết đường dẫn khác nhau, hoặc một file được đặt thêm
    tên thứ hai (hard link) ở chỗ khác.
    """
    if first.resolve() == second.resolve():
        return True
    return first.exists() and second.exists() and first.samefile(second)
