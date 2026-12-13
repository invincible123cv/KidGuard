"""Vietnamese text for the HTML error page only (framework-free). The JSON API keeps its English `detail`; nothing here
changes status codes, error codes or behaviour. Unknown English messages fall back to a generic Vietnamese line per status."""
from __future__ import annotations

import re

_EXACT = {
    "please log in": "Vui lòng đăng nhập.",
    "missing or invalid CSRF token": "Thiếu hoặc sai mã bảo vệ (CSRF). Hãy tải lại trang rồi thử lại.",
    "cross-origin request refused": "Yêu cầu từ trang khác bị từ chối.",
    "read-only account": "Tài khoản chỉ-xem không thể thực hiện thao tác này.",
    "not available for this account": "Không dùng được với tài khoản này.",
    "registration is disabled": "Tính năng đăng ký đang tắt.",
    "an account with this email already exists": "Đã có tài khoản dùng email này.",
    "that login name is already taken": "Tên đăng nhập này đã có người dùng.",
    "this request was already answered": "Yêu cầu này đã được trả lời.",
    "no active computer to send this to": "Chưa có máy tính nào đang hoạt động để gửi lệnh tới.",
    "confirmation does not match the child's name": "Tên bạn nhập không khớp với tên của con.",
    "that code is not correct": "Mã không đúng.",
    "unknown command": "Lệnh không hợp lệ.",
    "too many requests, slow down": "Bạn thao tác quá nhanh, hãy thử lại sau ít phút.",
    "not allowed": "Bạn không có quyền thực hiện thao tác này.",
    "only the parent who owns this device can uninstall it": "Chỉ phụ huynh sở hữu máy này mới gỡ cài đặt được.",
    "this device was removed": "Máy tính này đã được gỡ.",
    "invalid credentials": "Thông tin đăng nhập không đúng.",
    "Not Found": "Không tìm thấy trang này.",
    "Method Not Allowed": "Phương thức không được hỗ trợ.",
}
_FALLBACK = {400: "Yêu cầu không hợp lệ.", 401: "Vui lòng đăng nhập.", 403: "Bạn không có quyền thực hiện thao tác này.",
             404: "Không tìm thấy nội dung này.", 405: "Phương thức không được hỗ trợ.", 409: "Thao tác này xung đột với dữ liệu hiện có.",
             410: "Nội dung này đã hết hạn.", 422: "Dữ liệu không hợp lệ.", 429: "Bạn thao tác quá nhanh, hãy thử lại sau ít phút."}


def error_vi(status: int, detail) -> str:
    if not isinstance(detail, str) or not detail:
        return "Đã xảy ra lỗi. Hãy thử lại sau."
    if any(ord(ch) > 127 for ch in detail):               # already Vietnamese (written by the dashboard routes)
        return detail
    if detail in _EXACT:
        return _EXACT[detail]
    m = re.fullmatch(r"(\w+) needs minutes between (\d+) and (\d+)", detail)
    if m:
        return f"Lệnh này cần số phút từ {m[2]} đến {m[3]}."
    if re.fullmatch(r".+ not found", detail):
        return "Không tìm thấy nội dung này."
    return _FALLBACK.get(status, "Đã xảy ra lỗi. Hãy thử lại sau." if status >= 500 else "Yêu cầu không thể thực hiện.")
