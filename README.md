# Hệ thống DLP nội bộ

Ghi lại và chặn việc mang mã nguồn ra ngoài trên máy tính do công ty cấp. Gồm ba phần: server kèm dashboard, agent chạy trên Windows 11, và extension cho Chrome, Edge.

## Xem thử (không cài gì lên máy)

```
python scripts/dev.py demo
```

Mở https://127.0.0.1:8444, chấp nhận cảnh báo chứng chỉ (chứng chỉ tự ký, chỉ dùng cho bản thử), rồi bấm chọn vai trò. Có 40 máy giả lập đang gửi log. Dừng bằng Ctrl+C.

## Sản phẩm làm được gì

- **Ghi log:** `git push`, chép ra USB, nén và đổi đuôi file, tải file lên web, `scp`, trang web đã mở, và thay đổi hệ thống (phần mềm, service, task, tài khoản, DNS, giờ, Defender, event log).
- **Khóa máy từ xa:** khóa mềm (che màn hình, giữ nguyên công việc) và cô lập mạng. Mất mạng vẫn mở được bằng mã đọc qua điện thoại.
- **Tự khóa** khi điểm rủi ro vượt ngưỡng, kể cả lúc máy bị rút mạng. Mặc định tắt.
- **Chống sửa log:** mỗi event nối chuỗi hash, đầu chuỗi lưu ở kho không xóa được.

Không ghi phím, không chụp màn hình, không đọc nội dung chat hay email. Người dùng nhìn thấy agent ở khay hệ thống.

## Trước khi cài lên máy thật

1. Ký số các exe và MSI, gửi Microsoft xác nhận báo nhầm. **Bản chưa ký bị Defender và Windows Update gỡ bỏ** (`RUNBOOK.md` mục 9).
2. Khai tên tổ chức GitHub/GitLab, domain và số liên hệ thật trong policy.
3. Pháp chế duyệt mục 7.8 của `docs/SPEC.md`.

## Tài liệu

| File | Nội dung |
| --- | --- |
| `RUNBOOK.md` | Cài đặt, mở máy, khôi phục, phát hành bản mới |
| `docs/SPEC.md` | Đặc tả đầy đủ và tiêu chí nghiệm thu |
| `docs/THREAT_MODEL.md` | Chống được gì, chưa chống được gì |
| `docs/DECISIONS.md`, `docs/DEVIATIONS.md` | Quyết định thiết kế, chỗ khác đặc tả |
