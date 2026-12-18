# Kế hoạch dự án: Splunk Incident Investigation

**Đề tài mình chọn:** *Điều tra thay đổi quyền truy cập bất thường trên AWS S3 bằng Splunk*. Bạn đóng vai **SOC Analyst L1**: nhận một tín hiệu nghi vấn, xác minh qua log, xác định phạm vi và viết ticket chuyển L2 nếu cần.

Chọn ca S3 vì nó có hai câu hỏi rất rõ để trình bày khi phỏng vấn: **“Ai đã thay đổi quyền?”** và **“Sau thay đổi, có bằng chứng tài nguyên thực sự được truy cập không?”** Hai câu này cần hai loại log. [BOTS v3 của Splunk](https://github.com/splunk/botsv3#data-sourcetypes-included) có cả `aws:cloudtrail` lẫn `aws:s3:accesslogs`, nhưng bạn cần kiểm tra xem chúng có đủ dữ liệu *cho cùng bucket và khoảng thời gian* trước khi chốt ca.

**Phạm vi:** 1 ca, 1 bucket trọng tâm, 2 nguồn log, 1 báo cáo. Làm trên dữ liệu BOTS có sẵn, không cần tài khoản AWS thật hay tái hiện sự cố. **Thời lượng ước tính: 7 buổi, khoảng 12–16 giờ**, chưa tính thời gian xử lý tương thích nếu môi trường gặp lỗi.

## Buổi 1 · Chốt phạm vi và dựng môi trường

- Tạo repo `splunk-soc-incident-investigation` ở máy bạn. Viết trước câu hỏi chính: *Có thay đổi quyền nào đáng ngờ, thay đổi có thành công không, và log có ghi nhận truy cập liên quan sau đó không?*
- Dựng một instance Splunk Enterprise cục bộ, tải BOTS v3 từ nguồn chính thức, kiểm tra checksum và làm theo hướng dẫn nhập dữ liệu. BOTS v3 được phát hành dưới dạng **đã lập chỉ mục**; README liệt kê các phiên bản phần mềm/add-on lịch sử và lưu ý phiên bản khác có thể không tương thích. Ghi lại phiên bản bạn thực sự dùng. [Hướng dẫn BOTS v3](https://github.com/splunk/botsv3#installation)
- **Hoàn thành khi:** tìm được sự kiện trong `index=botsv3` và lưu được ảnh màn hình có số kết quả. Nếu truy vấn không trả gì, kiểm tra index và chọn **All time** trước khi kết luận cài đặt hỏng. [Splunk: cách tìm kiếm theo thời gian](<https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.2/specify-time-ranges/about-searching-with-time?utm_source=chatgpt.com>)

## Buổi 2 · Kiểm kê log và chọn điểm bắt đầu

Dùng truy vấn sau với **All time** để xem nguồn log nào thực sự có dữ liệu và chúng bao phủ thời gian nào:

```spl
index=botsv3 (sourcetype="aws:cloudtrail" OR sourcetype="aws:s3:accesslogs")
| stats count min(_time) AS first_seen max(_time) AS last_seen BY sourcetype
| convert ctime(first_seen) ctime(last_seen)
```

- Đọc vài sự kiện gốc: CloudTrail có danh tính, hành động, tài nguyên và trường lỗi nào? S3 access log có bucket, thao tác, mã trạng thái và định danh request nào? Ghi **tên trường thực tế**; đừng đoán tên từ tutorial.
- Chọn một sự kiện thay đổi quyền có đủ dữ liệu để phân tích, rồi đặt cửa sổ trước/sau sự kiện. Nếu không có access log cho bucket đó, ưu tiên chọn bucket khác. Nếu vẫn thiếu, thu hẹp thành **điều tra thay đổi quyền**, không kết luận về truy cập. CloudTrail ghi hoạt động tài khoản; loại sự kiện được ghi phụ thuộc cấu hình thu thập. [AWS CloudTrail: các loại sự kiện](<https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-events.html?utm_source=chatgpt.com>)
- **Đầu ra:** `docs/data-inventory.md`, mô tả nguồn log, khoảng thời gian, trường dùng để phân tích và phần còn thiếu.

## Buổi 3 · Triage: xác minh sự kiện ban đầu

- Xác định **ai/role nào**, **đã yêu cầu thay đổi gì**, **trên bucket nào**, **lúc nào**, và **yêu cầu thành công hay lỗi**. Lưu cả bản ghi gốc lẫn truy vấn tìm ra nó.
- So sánh với một thay đổi tương tự trong dữ liệu nếu có. Đặt hai giả thuyết: *thay đổi quản trị hợp lệ* và *thay đổi cần điều tra*. Không coi “không tìm thấy ticket” là bằng chứng trái phép nếu bộ dữ liệu vốn không chứa ticket.
- **Đầu ra:** `queries/02-triage.spl` và ticket nháp có mức ưu tiên, lý do và câu hỏi chưa trả lời.

## Buổi 4 · Điều tra phạm vi và dựng timeline

- Tra ngược các hoạt động liên quan của cùng danh tính trong CloudTrail. Sau đó đối chiếu S3 access log theo **bucket, khoảng thời gian và các trường chung thực sự có**. Chuẩn hóa timeline về UTC. Nếu chỉ trùng bucket và thời gian, ghi là **tương quan**, không khẳng định hai log ghi cùng một request.
- Tách ba kết luận: **yêu cầu thay đổi đã xảy ra**, **quyền truy cập thực tế có thay đổi**, và **có truy cập được quan sát**. Ví dụ, một dòng `403` không chứng minh đọc tệp thành công; thiếu log cũng không chứng minh là không ai truy cập.
- **Đầu ra:** `timeline.csv` với các cột `time_utc, source, actor, action, resource, result, evidence_id, confidence`. Mỗi phát hiện chính phải trỏ được về truy vấn và bản ghi làm căn cứ.

## Buổi 5 · Viết truy vấn phát hiện và kiểm thử

- Viết **một** truy vấn rà soát thay đổi quyền S3, trả về đủ thời gian, danh tính, bucket, hành động và kết quả để người trực có thể bắt đầu triage. Mục tiêu là tìm ca **đáng xem xét**, không tự gắn nhãn mọi thay đổi là sự cố.
- Kiểm tra tối thiểu ba tình huống: **ca đã điều tra phải xuất hiện**, **thao tác không liên quan không được xuất hiện**, và **yêu cầu thất bại hoặc thiếu trường phải được phân biệt**. Nếu phải dùng log tổng hợp để kiểm thử, đánh dấu rõ, không trộn vào bằng chứng của ca BOTS.
- **Đầu ra:** `queries/04-detection.spl` và `tests/test-cases.md` gồm *đầu vào, kỳ vọng, kết quả thực tế, đạt/không đạt*. Chỉ ghi số bạn thực sự đo; đừng suy tỷ lệ phát hiện chung từ vài mẫu. Bản đầu chỉ cần truy vấn lưu lại, không cần dựng cảnh báo tự động.

## Buổi 6 · Viết báo cáo và bàn giao L2

- Viết báo cáo **1–2 trang**: tóm tắt, điểm kích hoạt điều tra, phạm vi, phát hiện theo bằng chứng, giới hạn và đề xuất xử lý.
- Viết ticket L2 ngắn: **đã xác nhận gì, chưa xác nhận gì, mức ưu tiên vì sao, cần đội nào kiểm tra tiếp**. Ví dụ, đề xuất đối chiếu lịch thay đổi với chủ tài nguyên hoặc bảo toàn log; không ghi “đã xử lý” nếu bạn chỉ đề xuất trong lab.
- **Đầu ra:** `report/incident-report.md` và `report/l2-handoff.md`. Nếu kết luận cuối là “chưa đủ dữ liệu xác nhận truy cập”, đó vẫn là kết quả tốt nếu bạn chỉ rõ còn thiếu gì.

## Buổi 7 · Hoàn thiện GitHub, demo và CV

Repo tối thiểu nên có: **README** hướng dẫn chạy lại và mô tả kết quả; thư mục **queries/** chứa SPL theo thứ tự điều tra; **timeline.csv**; **tests/**; **report/**; và **evidence/** với vài ảnh đã che dữ liệu nhạy cảm. Dẫn link bộ dữ liệu gốc thay vì đẩy cả gói BOTS lên GitHub. Tự chạy lại từ README để kiểm tra người khác có thể tìm được những bằng chứng chính.

**Demo 2–3 phút:** mở sự kiện ban đầu → chuyển sang nguồn log thứ hai → chỉ một dòng timeline → giải thích quyết định phân loại hoặc chuyển L2. Nếu còn thời gian mới thêm dashboard.

**Bullet CV sau khi hoàn thành:**
> Investigated a simulated AWS S3 permissions incident in Splunk using CloudTrail and S3 access logs. Built a reproducible SPL workflow, validated detection against [N] test cases, and documented findings and an L2 handoff.

**Mốc quan trọng nhất:** cuối buổi 2 phải chốt được *bucket, sự kiện, khoảng thời gian và log có thể đối chiếu*. Sau đó mới viết truy vấn phát hiện hoặc làm dashboard. Như vậy dự án cho thấy cách bạn **điều tra và ra quyết định**, không chỉ cách bạn dùng Splunk.
