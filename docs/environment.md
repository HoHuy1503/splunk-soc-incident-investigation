# Nhật ký môi trường

## Môi trường

- Hệ điều hành: Windows 11.
- Splunk Enterprise: 10.4.0.
- Bộ dữ liệu: Splunk Boss of the SOC (BOTS) v3.
- Nguồn dữ liệu: BOTS v3 chính thức của Splunk: https://github.com/splunk/botsv3
- Ngày kiểm tra: 2026-12-15.

## Kết quả xác nhận dữ liệu

Truy vấn tổng số sự kiện trong index `botsv3` trả về:

| Chỉ số | Kết quả |
|---|---:|
| Tổng số event trong index | 2.083.056 |
| `aws:cloudtrail` | 6.571 |
| `aws:s3:accesslogs` | 1.274 |

Hai sourcetype trên đều có dữ liệu trong index `botsv3`, đủ điều kiện để tiếp tục kiểm kê và đối chiếu trong Buổi 2.

## Lỗi cài đặt và tương thích

- Lỗi cài đặt: chưa ghi nhận.
- Cảnh báo tương thích: chưa ghi nhận.
- Ghi chú: chưa kiểm tra chi tiết tương thích giữa Splunk Enterprise 10.4.0 và các add-on lịch sử đi kèm BOTS v3. Cần ghi bổ sung nếu phát sinh lỗi khi phân tích hoặc dùng add-on.
