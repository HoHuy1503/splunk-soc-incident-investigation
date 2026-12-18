# Data inventory — Splunk Incident Investigation

## Môi trường và phạm vi

- Index: `botsv3`
- Splunk Enterprise: 10.4.0.
- Dataset: Splunk Boss of the SOC (BOTS) v3, bộ dữ liệu mô phỏng.
- Ca được chọn để tiếp tục triage: thay đổi ACL trên bucket `frothlywebcode`.
- Cửa sổ thời gian điều tra (UTC): `2018-08-20T12:15:00Z` đến `2018-08-20T14:30:00Z` (trước sự kiện ~45 phút để bao phủ phiên đăng nhập `12:19:44Z` của `bstoll` và sau lần đóng ACL `13:57:54Z` hơn 30 phút để bao phủ quá trình kiểm tra, khắc phục và tải lại object từ EC2).
- Các truy vấn được lưu tại `queries/01-data-inventory.spl` đến `queries/04-s3-object-access.spl`.
- Các file CSV bằng chứng xuất từ Splunk được lưu tại thư mục `evidence/`.

## Nguồn log và độ bao phủ

| Sourcetype | Số event | Thời gian sớm nhất (UTC) | Thời gian muộn nhất (UTC) | Giá trị gốc (`convert ctime`, UTC+7) |
|---|---:|---|---|---|
| `aws:cloudtrail` | 6.571 | `2018-08-20T09:00:00Z` | `2018-08-20T15:15:20Z` | `16:00:00` – `22:15:20` |
| `aws:s3:accesslogs` | 1.274 | `2018-08-20T09:45:30Z` | `2018-08-20T14:47:54Z` | `16:45:30` – `21:47:54` |

Cả hai sourcetype đều có dữ liệu trong index `botsv3`. Múi giờ hiển thị của Splunk khi xuất log đã được xác nhận là `UTC+7` (`+0700` trong cột `_time` của các file CSV bằng chứng), khớp chính xác chênh lệch +7 giờ giữa `ctime` và `eventTime` UTC. Toàn bộ phân tích từ Buổi 3 trở đi chuẩn hóa về **UTC**.

## Trường dữ liệu quan sát được

### CloudTrail (`aws:cloudtrail`)

Các trường được truy vấn và xác nhận có dữ liệu trong event:

- `eventTime`, `eventSource`, `eventName`
- `userIdentity.arn`, `userIdentity.principalId`, `userIdentity.userName`
- `sourceIPAddress`, `awsRegion`
- `requestParameters.bucketName`
- `requestParameters.AccessControlPolicy.AccessControlList.Grant`
- `errorCode`

Event `PutBucketAcl` có `responseElements: null` và không có `errorCode`; kết quả thành công được đối chiếu trực tiếp qua `requestID` trùng khớp với S3 server access log `REST.PUT.ACL` trả HTTP 200 (`487488D003569438` lúc `13:01:46Z` và `6A18BDBBC85C6E81` lúc `13:57:54Z`).

### S3 server access logs (`aws:s3:accesslogs`)

Bản ghi quan sát được lưu trong `_raw` dạng chuỗi. Các thành phần hiện diện gồm bucket, timestamp trong ngoặc vuông, địa chỉ IP, requester, request ID, operation, object key, HTTP request, HTTP status, error code, byte size, referrer và user agent. Chưa xác nhận các thành phần này được trích xuất thành field Splunk riêng, vì vậy truy vấn lưu bản ghi gốc bằng `_raw`.

## Phát hiện sơ bộ đã xác nhận

- `PutBucketAcl` xuất hiện 2 lần trên bucket `frothlywebcode`.
- Actor: `arn:aws:iam::622676721278:user/bstoll`; principal ID `AIDAJUFKXZ44LV4EN4MGK`; source IP `107.77.212.175`.
- Lần đầu lúc `2018-08-20T13:01:46Z`: ACL chứa nhóm `http://acs.amazonaws.com/groups/global/AllUsers` với quyền `READ` và `WRITE`.
- Lần thứ hai lúc `2018-08-20T13:57:54Z`: ACL không còn grant `AllUsers`.
- Trong khoảng giữa hai lần cập nhật ACL, access logs ghi nhận:
  - `13:02:44Z`, IP `52.66.146.128`, requester `-`: `REST.PUT.OBJECT` tạo `OPEN_BUCKET_PLEASE_FIX.txt`, HTTP 200.
  - `13:03:46Z`, IP `35.182.246.222`, requester `-`: `REST.GET.OBJECT` đọc `OPEN_BUCKET_PLEASE_FIX.txt`, HTTP 200.
  - `13:03:46Z`, cùng IP/requester: `REST.GET.OBJECT` đọc `frothly_html_memcached.tar.gz`, HTTP 200 (`_time` trong Splunk là `2018-08-20T13:03:46Z`, tuy nhiên chuỗi timestamp trong `_raw` ghi `[01/Aug/2018:04:44:02 +0000]` — điểm lệch thời gian của bộ dữ liệu BOTS v3 cần lưu ý khi dựng timeline).
  - `13:04:17Z`, cùng IP/requester: `REST.PUT.OBJECT` ghi đè `frothly_html_memcached.tar.gz` (từ `3.057.116` bytes lên `3.076.532` bytes), HTTP 200.

Requester `-` phù hợp với yêu cầu không xác thực. Các hoạt động này xảy ra trong cửa sổ ACL công khai và được ghi nhận thành công. Phân tích hiện tại xác nhận dữ liệu trong BOTS v3; không đại diện cho sự cố AWS đang diễn ra.

## Danh mục bằng chứng Buổi 1–2 (`evidence/`)

| File | Nội dung |
|---|---|
| `evidence/1797315705_30.csv` | Tổng số event theo sourcetype (`aws:cloudtrail`, `aws:s3:accesslogs`) |
| `evidence/1797316021_31.csv` | Kết quả `queries/01-data-inventory.spl` (số event và `first_seen`/`last_seen`) |
| `evidence/1797316239_32.csv` | Kết quả `queries/02-cloudtrail-s3-actions.spl` (thống kê `eventName` của S3) |
| `evidence/1797316369_33.csv` | Kết quả bảng `queries/03-putbucketacl-detail.spl` (2 event `PutBucketAcl`) |
| `evidence/1797316401_34.csv` | Bản ghi `_raw` JSON đầy đủ của 2 event `PutBucketAcl` |
| `evidence/1797316669_35.csv` | Toàn bộ 158 dòng S3 access logs trên bucket `frothlywebcode` |
| `evidence/1797317409_38.csv` | Kết quả `queries/04-s3-object-access.spl` (`REST.GET.OBJECT` / `REST.PUT.OBJECT`) |

## Giới hạn và việc cần làm tiếp

- BOTS v3 là dữ liệu mô phỏng; không suy rộng kết quả thành sự cố thực tế.
- Ghi nhận 1 event S3 access log (`requestID: E73F4898116AFB6D`) có sự lệch giữa `_time` của Splunk (`2018-08-20T13:03:46Z`) và timestamp trong `_raw` (`01/Aug/2018:04:44:02 +0000`).
- Chưa xác minh nội dung/ý định nghiệp vụ của người dùng `bstoll`, tính nhạy cảm của object hoặc lịch sử phiên bản object.
- S3 access logs chứng minh request và HTTP status được ghi nhận; chúng không cho biết nội dung đã tải xuống được dùng ra sao.
- Bước tiếp theo (Buổi 3): triage sự kiện `PutBucketAcl`, kiểm tra hoạt động liên quan của `bstoll`, đặt hai giả thuyết (quản trị hợp lệ vs. sự cố cần điều tra) và viết ticket nháp.
