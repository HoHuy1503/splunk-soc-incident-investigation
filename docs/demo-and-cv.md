# Kịch bản Demo 2–3 phút & Bullet CV (Buổi 7)

## 1. Kịch bản Demo 2–3 phút khi phỏng vấn

### Nhịp 1 · Mở sự kiện ban đầu (~40 giây)
- **Mở file:** `queries/05-triage-putbucketacl.spl` và `evidence/1797521793_5.csv`
- **Nội dung nói:**
  > “Trong bộ dữ liệu BOTS v3 có 6.571 sự kiện CloudTrail. Sau khi thống kê các thao tác S3, tôi phát hiện chỉ có 2 hành động thay đổi quyền là `PutBucketAcl` trên bucket `frothlywebcode` do user `bstoll` thực hiện mà không dùng MFA. Lần đầu lúc `13:01:46Z`, `bstoll` cấp quyền `READ` và `WRITE` cho nhóm công khai `AllUsers`; 56 phút sau (`13:57:54Z`) mới thu hồi.”

### Nhịp 2 · Chuyển sang nguồn log thứ hai (~45 giây)
- **Mở file:** `queries/04-s3-object-access.spl` và `evidence/1797317409_38.csv`
- **Nội dung nói:**
  > “CloudTrail chỉ cho biết *ai đổi quyền*, nên tôi đối chiếu sang `aws:s3:accesslogs`. Trước hết, tôi xác nhận thay đổi thực sự có hiệu lực nhờ khớp 1-1 `requestID` (`487488D003569438`) với `REST.PUT.ACL` HTTP 200. Quan trọng hơn, trong cửa sổ 56 phút mở quyền, hai IP không xác thực từ ngoài đã truy cập thành công: `52.66.146.128` tạo file `OPEN_BUCKET_PLEASE_FIX.txt`, còn `35.182.246.222` tải rồi **ghi đè** `frothly_html_memcached.tar.gz`, làm dung lượng tăng từ `3.057.116` lên `3.076.532` bytes.”

### Nhịp 3 · Chỉ một dòng đắt giá trong `timeline.csv` (~30 giây)
- **Mở file:** `timeline.csv` (dòng `2018-08-20T13:33:35Z`, `reqID=1426D8563365859D`)
- **Nội dung nói:**
  > “Dòng quyết định mức độ nghiêm trọng nằm ở `13:33:35Z`: một máy chủ EC2 nội bộ (`EC2InstanceRole/i-0cc93bade2b3cba63`) đã tải đúng bản `3.076.532` bytes bị sửa đổi về. Tôi cũng chuẩn hóa toàn bộ 26 mốc về UTC, tách rõ đâu là bằng chứng trực tiếp (`High (Direct)`) và đâu chỉ là tương quan (`Medium (Correlated)`) như lệnh `TerminateInstances`.”

### Nhịp 4 · Giải thích quyết định chuyển L2 & giá trị phát hiện (~35 giây)
- **Mở file:** `report/l2-handoff.md` và `tests/test-cases.md`
- **Nội dung nói:**
  > “Dù `bstoll` đã đóng ACL và upload lại bản có kích thước gốc lúc `14:19:19Z`, tôi vẫn xếp **High (P2)** và chuyển **SOC L2** vì L1 chưa có host telemetry để chắc chắn bản bị sửa đổi chưa thực thi trên EC2 `i-0cc93bade2b3cba63`, cũng như chưa xác minh ý định của `bstoll`. Cuối cùng, tôi đóng gói một truy vấn phát hiện thay đổi quyền S3 (`08-detection-s3-permission-change.spl`) và kiểm thử đạt 6/6 test case trên cả dữ liệu BOTS thật lẫn log tổng hợp tách biệt.”

---

## 2. Câu hỏi phỏng vấn hay gặp & Cách trả lời gọn

1. **“Tại sao không kết luận luôn là `bstoll` bị hack?”**
   - Vì trong BOTS v3 không có hệ thống change ticket để xác minh ý định, và `bstoll` thao tác từ cùng một IP qua S3 Console rồi tự đóng quyền, tự tải file kiểm tra và khôi phục bản gốc. L1 đặt song song 2 giả thuyết (thao tác nhầm vs. tài khoản bị lạm dụng) và đề xuất đối chiếu với chủ tài nguyên.
2. **“Làm sao bạn biết chắc quyền ACL thực sự đã đổi chứ không phải chỉ gửi request?”**
   - Dựa trên 3 bằng chứng độc lập trong S3 access logs: (1) `REST.PUT.ACL` HTTP 200 khớp chính xác `requestID`, (2) kích thước `REST.GET.ACL` tăng `1380` → `1765` → `1380` bytes, và (3) một request `PUT` không xác thực sau khi đóng quyền bị chặn `403 AccessDenied`.
3. **“Tại sao kiểm thử truy vấn phát hiện lại dùng `makeresults`?”**
   - Vì BOTS v3 không có mẫu `PutBucketAcl` thất bại (`AccessDenied`) hoặc thiếu trường (`null`). Dùng `makeresults` chạy trên RAM giúp kiểm chứng các tình huống biên mà **không làm bẩn `index=botsv3`**.

---

## 3. Bullet CV

**English (chuẩn cho CV kỹ thuật / SOC Intern & Fresher):**
> Investigated a simulated AWS S3 permissions incident (`frothlywebcode`) in Splunk Enterprise using CloudTrail and S3 access logs (BOTS v3). Built a reproducible 9-query SPL workflow and a 26-event UTC timeline, validated an S3 permission-change detection query against 6 test cases (BOTS v3 + synthetic edge cases), and documented evidence-based findings and an L2 escalation handoff.

**Tiếng Việt:**
> Điều tra sự cố mô phỏng thay đổi quyền công khai AWS S3 (`frothlywebcode`) trên Splunk Enterprise bằng cách đối chiếu CloudTrail và S3 access logs (BOTS v3). Xây dựng chuỗi 9 truy vấn SPL tái lập được, dựng timeline 26 mốc chuẩn UTC, kiểm thử truy vấn phát hiện đạt 6/6 test case, và hoàn thiện báo cáo điều tra cùng ticket bàn giao SOC L2.
