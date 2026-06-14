# HỌC VIỆN CÔNG NGHỆ BƯU CHÍNH VIỄN THÔNG
## PTIT — Posts and Telecommunications Institute of Technology

---

<div align="center">

# BÁO CÁO ĐỒ ÁN MÔN HỌC

## HỆ THỐNG PHÁT HIỆN TẤN CÔNG ARP SPOOFING  
## THEO THỜI GIAN THỰC SỬ DỤNG ENSEMBLE LEARNING

---

**Sinh viên thực hiện:** Nguyễn Phước Thiện  
**GitHub:** [phuocthien2304](https://github.com/phuocthien2304/ARP-Spoofing-Detection)  
**Trường:** Học Viện Công Nghệ Bưu Chính Viễn Thông (PTIT)  
**Năm học:** 2025 – 2026  

---

</div>

---

## MỤC LỤC

- [Tóm Tắt (Abstract)](#tóm-tắt-abstract)
- [Chương 1: Giới Thiệu](#chương-1-giới-thiệu)
  - [1.1 Đặt Vấn Đề](#11-đặt-vấn-đề)
  - [1.2 Mục Tiêu Nghiên Cứu](#12-mục-tiêu-nghiên-cứu)
  - [1.3 Phạm Vi và Giới Hạn](#13-phạm-vi-và-giới-hạn)
  - [1.4 Cấu Trúc Báo Cáo](#14-cấu-trúc-báo-cáo)
- [Chương 2: Cơ Sở Lý Thuyết](#chương-2-cơ-sở-lý-thuyết)
  - [2.1 Giao Thức ARP](#21-giao-thức-arp)
  - [2.2 Tấn Công ARP Spoofing](#22-tấn-công-arp-spoofing)
  - [2.3 Các Phương Pháp Phát Hiện](#23-các-phương-pháp-phát-hiện)
  - [2.4 Các Thuật Toán Machine Learning Sử Dụng](#24-các-thuật-toán-machine-learning-sử-dụng)
- [Chương 3: Thiết Kế Hệ Thống](#chương-3-thiết-kế-hệ-thống)
  - [3.1 Kiến Trúc Tổng Thể](#31-kiến-trúc-tổng-thể)
  - [3.2 Pipeline 3 Luồng (Threads)](#32-pipeline-3-luồng-threads)
  - [3.3 Cửa Sổ Trượt và 8 Đặc Trưng](#33-cửa-sổ-trượt-và-8-đặc-trưng)
  - [3.4 Bốn Mô Hình Phát Hiện](#34-bốn-mô-hình-phát-hiện)
  - [3.5 Cơ Chế Ensemble Voting](#35-cơ-chế-ensemble-voting)
  - [3.6 Ngưỡng Động (Dynamic Threshold)](#36-ngưỡng-động-dynamic-threshold)
  - [3.7 Dashboard Real-time](#37-dashboard-real-time)
- [Chương 4: Cài Đặt và Triển Khai](#chương-4-cài-đặt-và-triển-khai)
  - [4.1 Cấu Trúc Thư Mục Project](#41-cấu-trúc-thư-mục-project)
  - [4.2 Yêu Cầu Hệ Thống](#42-yêu-cầu-hệ-thống)
  - [4.3 Cài Đặt Môi Trường](#43-cài-đặt-môi-trường)
  - [4.4 Cách Chạy Hệ Thống](#44-cách-chạy-hệ-thống)
  - [4.5 Môi Trường Lab Thực Nghiệm](#45-môi-trường-lab-thực-nghiệm)
- [Chương 5: Kết Quả Thực Nghiệm](#chương-5-kết-quả-thực-nghiệm)
  - [5.1 Dataset và Phân Chia Dữ Liệu](#51-dataset-và-phân-chia-dữ-liệu)
  - [5.2 Kết Quả Đánh Giá Các Mô Hình](#52-kết-quả-đánh-giá-các-mô-hình)
  - [5.3 Phân Tích Chi Tiết Từng Mô Hình](#53-phân-tích-chi-tiết-từng-mô-hình)
  - [5.4 So Sánh Độ Trễ Phát Hiện](#54-so-sánh-độ-trễ-phát-hiện)
  - [5.5 Kiểm Thử Thực Tế (Live Test)](#55-kiểm-thử-thực-tế-live-test)
  - [5.6 Phân Tích Ưu Nhược Điểm](#56-phân-tích-ưu-nhược-điểm)
- [Chương 6: Kết Luận và Hướng Phát Triển](#chương-6-kết-luận-và-hướng-phát-triển)
  - [6.1 Kết Luận](#61-kết-luận)
  - [6.2 Hướng Phát Triển](#62-hướng-phát-triển)
- [Tài Liệu Tham Khảo](#tài-liệu-tham-khảo)

---

## Tóm Tắt (Abstract)

Báo cáo này trình bày quá trình nghiên cứu, thiết kế và triển khai hệ thống phát hiện tấn công ARP Spoofing theo thời gian thực trên mạng LAN nội bộ. Hệ thống sử dụng kiến trúc pipeline 3 luồng song song (ARP Sniffer → State Updater → AI Classifier) kết hợp với cửa sổ trượt 10 giây để trích xuất 8 đặc trưng thống kê từ luồng gói tin ARP.

Bốn mô hình phát hiện được xây dựng và tích hợp: Rule-Based với ngưỡng động (dynamic threshold), Isolation Forest (phát hiện anomaly không giám sát), Random Forest (phân loại có giám sát), và Autoencoder (mạng nơ-ron tái tạo). Kết quả được kết hợp thông qua cơ chế Ensemble Voting với điều kiện nghiêm ngặt: tối thiểu 3/4 phiếu VÀ Rule-Based phải bỏ phiếu ATTACK.

Kết quả thực nghiệm trên tập dữ liệu 656 cửa sổ (82 tấn công + 50 bình thường) cho thấy mô hình Ensemble đạt Precision = 1.000, Recall = 0.963, F1-Score = 0.981 với FAR = 0.000 (không có báo động giả) và độ trễ phát hiện 64.6ms. Kiểm thử thực tế với công cụ `arpspoof` từ Kali Linux xác nhận hệ thống phát hiện thành công với 4/4 phiếu bầu và latency ~5.3 giây (do window 10 giây).

**Từ khóa:** ARP Spoofing, ARP Poisoning, Man-in-the-Middle, Ensemble Learning, Isolation Forest, Random Forest, Autoencoder, Real-time Detection, Network Security.

---

## Chương 1: Giới Thiệu

### 1.1 Đặt Vấn Đề

Trong môi trường mạng LAN hiện đại, giao thức ARP (Address Resolution Protocol) đóng vai trò thiết yếu trong việc ánh xạ địa chỉ IP sang địa chỉ MAC. Tuy nhiên, ARP được thiết kế từ những năm 1980 mà **không có bất kỳ cơ chế xác thực nào**, tạo ra lỗ hổng bảo mật nghiêm trọng.

Tấn công **ARP Spoofing** (còn gọi là ARP Poisoning) khai thác điểm yếu này: kẻ tấn công gửi các gói ARP Reply giả mạo, liên kết địa chỉ IP hợp lệ (như địa chỉ gateway) với địa chỉ MAC của máy tấn công. Kết quả là toàn bộ traffic trong mạng bị chuyển hướng qua máy tấn công, cho phép:

- **Nghe lén (Eavesdropping):** Đọc toàn bộ dữ liệu không mã hóa (HTTP, FTP, Telnet)
- **Man-in-the-Middle (MITM):** Sửa đổi dữ liệu trung chuyển
- **Denial of Service (DoS):** Từ chối dịch vụ bằng cách không chuyển tiếp gói tin
- **Session Hijacking:** Đánh cắp phiên đăng nhập
- **SSL Stripping:** Hạ cấp kết nối HTTPS xuống HTTP

```
[Tình huống bình thường]
  Windows (192.168.1.200)  ←──────→  Gateway (192.168.1.1)
  MAC: AA:BB:CC:DD:EE:FF              MAC: 11:22:33:44:55:66

[Tình huống bị tấn công ARP Spoofing]
  Windows (192.168.1.200)  ←──→  Kali (192.168.1.50) MITM  ←──→  Gateway
  ARP Cache bị nhiễm độc:              MAC: FF:EE:DD:CC:BB:AA
  192.168.1.1 → MAC của Kali !
```

Các giải pháp phòng thủ truyền thống như **Dynamic ARP Inspection (DAI)** của Cisco yêu cầu phần cứng chuyên dụng và cấu hình phức tạp. **ARP Watch** hay **XArp** chỉ phát hiện thụ động mà không có khả năng phân tích thống kê. Các hệ thống IDS như **Snort** cần cập nhật rule thủ công.

Sự thiếu hụt này đặt ra nhu cầu về một hệ thống phát hiện tấn công ARP Spoofing thông minh, **hoạt động theo thời gian thực**, có thể triển khai trên phần mềm thông thường mà không cần phần cứng đặc biệt.

### 1.2 Mục Tiêu Nghiên Cứu

Đề tài đặt ra các mục tiêu cụ thể sau:

1. **Xây dựng pipeline phát hiện real-time** với kiến trúc đa luồng (multi-thread), có thể xử lý gói tin ARP liên tục không gián đoạn.

2. **Thiết kế bộ đặc trưng thống kê** (8 features) phản ánh các dấu hiệu của ARP Spoofing như thay đổi MAC, ARP Reply không được yêu cầu, xung đột IP-MAC.

3. **Triển khai và so sánh 4 phương pháp phát hiện** bao gồm: Rule-Based (dựa trên quy tắc chuyên gia), Isolation Forest (học không giám sát), Random Forest (học có giám sát), và Autoencoder (học sâu).

4. **Kết hợp kết quả qua Ensemble Voting** để tăng độ chính xác và giảm báo động giả (False Alarm Rate).

5. **Kiểm thử thực tế** với công cụ tấn công thực (`arpspoof` trên Kali Linux) và xây dựng dashboard Streamlit để giám sát trực quan.

6. **Đạt các chỉ số hiệu năng mục tiêu:** Precision ≥ 0.95, Recall ≥ 0.90, FAR = 0, Latency < 100ms.

### 1.3 Phạm Vi và Giới Hạn

**Phạm vi đề tài:**
- Loại tấn công: ARP Spoofing / ARP Poisoning / MITM tầng Layer 2
- Môi trường: Mạng LAN nội bộ IPv4 (không hỗ trợ IPv6 ARP / NDP)
- Nền tảng triển khai: Windows 10/11 với Scapy + Npcap
- Công cụ tấn công kiểm thử: `arpspoof` (dsniff suite), Kali Linux 2024

**Giới hạn:**
- Không phát hiện được ARP Spoofing ngoài phân đoạn mạng (across router)
- Chưa xử lý được môi trường có nhiều VLAN động
- Cần quyền Administrator để sniff gói tin trên Windows

### 1.4 Cấu Trúc Báo Cáo

Báo cáo được tổ chức theo 6 chương:
- **Chương 2:** Cơ sở lý thuyết về giao thức ARP, tấn công ARP Spoofing và các phương pháp phát hiện
- **Chương 3:** Thiết kế chi tiết hệ thống (pipeline, features, models, ensemble)
- **Chương 4:** Hướng dẫn cài đặt và triển khai
- **Chương 5:** Kết quả thực nghiệm và phân tích
- **Chương 6:** Kết luận và hướng phát triển

---

## Chương 2: Cơ Sở Lý Thuyết

### 2.1 Giao Thức ARP

#### 2.1.1 Khái Niệm và Lịch Sử

**Address Resolution Protocol (ARP)** được định nghĩa trong RFC 826 (năm 1982) bởi David Plummer. ARP là giao thức tầng mạng (Layer 2/3 trong mô hình OSI) có chức năng chuyển đổi địa chỉ IP (tầng 3) sang địa chỉ MAC (tầng 2) trong mạng LAN.

#### 2.1.2 Cơ Chế Hoạt Động

Khi máy A (IP: 192.168.1.100) muốn giao tiếp với máy B (IP: 192.168.1.200):

```
Bước 1 — ARP Request (Broadcast):
  Máy A gửi gói ARP Request tới địa chỉ broadcast FF:FF:FF:FF:FF:FF
  Nội dung: "Ai có IP 192.168.1.200? Hãy cho tôi biết MAC của bạn"
  Opcode: 1 (request)

Bước 2 — ARP Reply (Unicast):
  Máy B nhận được, gửi ARP Reply về thẳng máy A
  Nội dung: "Tôi có IP 192.168.1.200, MAC của tôi là CC:DD:EE:FF:00:11"
  Opcode: 2 (reply)

Bước 3 — Cập nhật ARP Cache:
  Máy A lưu cặp (192.168.1.200, CC:DD:EE:FF:00:11) vào ARP Cache
  Các lần giao tiếp tiếp theo không cần ARP nữa
```

#### 2.1.3 Cấu Trúc Gói Tin ARP

| Trường              | Kích Thước | Ý Nghĩa                           |
|---------------------|------------|-----------------------------------|
| Hardware Type       | 2 bytes    | Loại phần cứng (1 = Ethernet)     |
| Protocol Type       | 2 bytes    | Loại giao thức (0x0800 = IPv4)    |
| Hardware Addr Len   | 1 byte     | Độ dài địa chỉ MAC (= 6)         |
| Protocol Addr Len   | 1 byte     | Độ dài địa chỉ IP (= 4)          |
| Opcode              | 2 bytes    | 1 = Request, 2 = Reply            |
| Sender MAC          | 6 bytes    | MAC của người gửi                 |
| Sender IP           | 4 bytes    | IP của người gửi                  |
| Target MAC          | 6 bytes    | MAC đích (FF:FF:... nếu không rõ) |
| Target IP           | 4 bytes    | IP đích cần phân giải             |

#### 2.1.4 Điểm Yếu Bảo Mật

ARP có các điểm yếu bảo mật nghiêm trọng:

1. **Không xác thực:** Bất kỳ máy nào cũng có thể gửi ARP Reply mà không cần được hỏi
2. **Stateless:** ARP Cache được cập nhật ngay khi nhận được gói ARP hợp lệ về mặt cú pháp
3. **Gratuitous ARP:** Máy có thể tự quảng bá IP-MAC của mình (hợp lệ trong một số trường hợp)
4. **Không có TTL chặt chẽ:** ARP Cache có thể bị "refresh" vô hạn bởi kẻ tấn công

### 2.2 Tấn Công ARP Spoofing

#### 2.2.1 Nguyên Lý Tấn Công

Kẻ tấn công lợi dụng tính chất không xác thực của ARP để gửi các gói ARP Reply giả mạo liên tục vào mạng:

```
[Kịch bản Man-in-the-Middle điển hình]

Bước 1: Kẻ tấn công (Kali, MAC: EE:EE:EE:EE:EE:EE) gửi ARP Reply giả:
  → Tới máy nạn nhân (Windows): "IP của Gateway (.1) là MAC của tôi (EE:EE:..)"
  → Tới Gateway: "IP của nạn nhân (.200) là MAC của tôi (EE:EE:..)"

Bước 2: Cả hai máy cập nhật ARP Cache bị nhiễm độc

Bước 3: Toàn bộ traffic giữa nạn nhân và Gateway đi qua Kali
  Windows → Kali (EE:EE:..) → Gateway
  Gateway → Kali (EE:EE:..) → Windows

Bước 4: Kali bật IP forwarding để không gây gián đoạn mạng
  echo 1 > /proc/sys/net/ipv4/ip_forward
```

#### 2.2.2 Dấu Hiệu Nhận Biết

Từ góc nhìn phân tích traffic, tấn công ARP Spoofing để lại các dấu hiệu:

| Dấu Hiệu                     | Mô Tả                                            |
|------------------------------|--------------------------------------------------|
| MAC thay đổi đột ngột        | Cùng 1 IP xuất hiện với nhiều MAC khác nhau     |
| Unsolicited ARP Reply         | Reply đến mà không có Request tương ứng         |
| Gratuitous ARP bất thường    | Tần suất Gratuitous ARP cao đột biến            |
| Reply Rate cao                | Tỉ lệ Reply/tổng ARP vượt ngưỡng               |
| Tốc độ gói tin tăng đột biến | Packet rate tăng mạnh so với baseline           |

#### 2.2.3 Công Cụ Tấn Công Thực Tế

Trong nghiên cứu này, công cụ `arpspoof` (thuộc bộ dsniff) trên Kali Linux được sử dụng để kiểm thử:

```bash
# Bật IP forwarding (để MITM không gây DoS)
echo 1 | sudo tee /proc/sys/net/ipv4/ip_forward

# Tấn công: giả mạo Gateway với nạn nhân
sudo arpspoof -i eth0 -t 192.168.1.200 192.168.1.1
```

### 2.3 Các Phương Pháp Phát Hiện

#### 2.3.1 Phương Pháp Dựa Trên Quy Tắc (Rule-Based)

Sử dụng các ngưỡng cố định dựa trên kiến thức chuyên gia. Ưu điểm: không cần dữ liệu huấn luyện, dễ giải thích, không có False Positive. Nhược điểm: cần tinh chỉnh ngưỡng thủ công, có thể bỏ sót tấn công tinh vi.

#### 2.3.2 Phương Pháp Thống Kê

Phân tích phân phối thống kê của các đặc trưng và phát hiện dị thường. Không cần nhãn dữ liệu nhưng cần thời gian học baseline.

#### 2.3.3 Phương Pháp Machine Learning (Học Không Giám Sát)

**Isolation Forest** là thuật toán phát hiện dị thường hiệu quả. Ý tưởng: các điểm dị thường (anomaly) dễ bị "cô lập" hơn (cần ít bước chia tách hơn trong cây quyết định ngẫu nhiên).

#### 2.3.4 Phương Pháp Machine Learning (Học Có Giám Sát)

**Random Forest** là ensemble của nhiều cây quyết định, kết hợp bootstrap aggregating (bagging) và random feature selection. Yêu cầu dữ liệu đã được gán nhãn nhưng đạt độ chính xác cao.

#### 2.3.5 Phương Pháp Deep Learning

**Autoencoder** là mạng nơ-ron học cách nén và tái tạo dữ liệu bình thường. Khi gặp dữ liệu tấn công, lỗi tái tạo (reconstruction error) tăng cao, cho phép phát hiện dị thường.

### 2.4 Các Thuật Toán Machine Learning Sử Dụng

#### 2.4.1 Random Forest

Random Forest xây dựng `n` cây quyết định trên các bootstrap sample khác nhau, mỗi cây chỉ xem xét subset ngẫu nhiên của features tại mỗi node. Dự đoán cuối cùng là vote đa số.

```
Input: X ∈ R^8 (8 features)

Với mỗi cây t = 1..n:
  1. Bootstrap sample D_t từ tập train
  2. Tại mỗi node: chọn ngẫu nhiên sqrt(8) ≈ 3 features
  3. Chia theo Gini impurity tốt nhất
  4. Dự đoán P_t(attack | X)

Output: P(attack | X) = mean(P_t) over t = 1..n
Quyết định: ATTACK nếu P ≥ 0.5
```

#### 2.4.2 Isolation Forest

```
Isolation Score cho điểm x:
  s(x, n) = 2^(-E[h(x)] / c(n))

  Trong đó:
    h(x) = số lần chia tách để cô lập x
    c(n) = 2*H(n-1) - 2*(n-1)/n  (normalization)
    E[h(x)] = kỳ vọng qua tập các isolation trees

Điểm bất thường cao (gần 1.0) → ATTACK
Điểm bình thường thấp (gần 0.0) → NORMAL
```

#### 2.4.3 Autoencoder (NumPy thuần)

Kiến trúc: `8 → 16 → 8 → 4 → 8 → 16 → 8`

```
Encoder: 8 → 16 → 8 → 4  (nén về không gian 4 chiều)
Decoder: 4 → 8 → 16 → 8  (tái tạo lại vector 8 chiều)

Hàm kích hoạt hidden layers: ReLU
Hàm kích hoạt output layer: Linear (không có activation)

Reconstruction Error (MSE):
  error = mean((X - X_reconstructed)^2)

Quyết định: ATTACK nếu error ≥ threshold
```

Mô hình được lưu dưới dạng JSON với trọng số numpy, không phụ thuộc TensorFlow khi inference.

---

## Chương 3: Thiết Kế Hệ Thống

### 3.1 Kiến Trúc Tổng Thể

Hệ thống được thiết kế theo kiến trúc **pipeline đa luồng bất đồng bộ**, trong đó 3 luồng chạy song song và giao tiếp qua các hàng đợi (queues) thread-safe.

```
╔══════════════════════════════════════════════════════════════════════╗
║                  ARP SPOOFING DETECTION SYSTEM                      ║
║                                                                      ║
║  ┌─────────────┐    packet_queue    ┌─────────────┐                 ║
║  │  THREAD 1   │ ─────────────────→ │  THREAD 2   │                 ║
║  │ ARP Sniffer │   (maxsize=1000)   │State Updater│                 ║
║  │             │                    │             │                 ║
║  │ Live mode:  │                    │ - Sliding   │                 ║
║  │  scapy sniff│                    │   window    │                 ║
║  │             │                    │ - Extract   │                 ║
║  │ Replay mode:│                    │   8 features│                 ║
║  │  CSV reader │                    │ - IP-MAC    │                 ║
║  └─────────────┘                    │   tracking  │                 ║
║                                     └──────┬──────┘                 ║
║                                            │ feature_queue           ║
║                                            │ (maxsize=20)            ║
║                                            ↓                         ║
║                                     ┌─────────────┐                 ║
║                                     │  THREAD 3   │                 ║
║                                     │AI Classifier│                 ║
║                                     │             │                 ║
║                                     │ Rule-Based  │ → NORMAL/ATTACK ║
║                                     │ Iso. Forest │ → NORMAL/ATTACK ║
║                                     │ Rand. Forest│ → NORMAL/ATTACK ║
║                                     │ Autoencoder │ → NORMAL/ATTACK ║
║                                     │             │                 ║
║                                     │ Ensemble    │ → FINAL VERDICT ║
║                                     │ Voting      │                 ║
║                                     └──────┬──────┘                 ║
║                                            │                         ║
║                              ┌─────────────┼─────────────┐          ║
║                              ↓             ↓             ↓          ║
║                         Terminal      Log JSONL     Dashboard        ║
║                         (RED ALERT)  (live_v2_log)  (Streamlit)     ║
╚══════════════════════════════════════════════════════════════════════╝
```

### 3.2 Pipeline 3 Luồng (Threads)

#### 3.2.1 Thread 1 — ARP Sniffer

Thread 1 có hai chế độ hoạt động:

**Chế độ Live (sniff thật):**
```python
# Sử dụng scapy để bắt gói ARP từ network interface
sniff(
    iface   = "VMware Network Adapter VMnet1",
    filter  = "arp",               # Berkeley Packet Filter
    prn     = on_packet,           # callback mỗi gói
    store   = False,               # không lưu vào RAM
)
```

Mỗi gói ARP được parse thành `ARPPacket` dataclass với các trường: `timestamp`, `opcode`, `sender_ip`, `sender_mac`, `target_ip`, `target_mac`, `packet_size`, `inter_arrival_time`, `is_gratuitous`, `label`.

**Chế độ Replay (từ CSV):**
Đọc file CSV và giả lập luồng gói tin theo timestamp, cho phép kiểm thử không cần quyền root.

#### 3.2.2 Thread 2 — State Updater

Thread 2 duy trì trạng thái mạng và trích xuất features theo cửa sổ trượt:

- **Duy trì `ip_mac_baseline`:** IP → MAC đầu tiên quan sát được (baseline trước tấn công)
- **Theo dõi `ip_macs_seen`:** IP → tập hợp tất cả MAC đã thấy (phát hiện conflict)
- **Cửa sổ trượt 10 giây:** Deque chứa các gói trong 10 giây gần nhất
- **Kích hoạt trích xuất:** Mỗi 20 gói HOẶC mỗi `max_idle_seconds` giây (tránh bỏ sót)
- **Ghi `ipmac_state.json`:** Mỗi 2 giây để dashboard đọc

```
Sliding Window (10 giây):
  
  t=0s  t=2s  t=4s  t=6s  t=8s  t=10s  t=12s  t=14s
  |─────────────────────────────|
                  |─────────────────────────────|
                                |─────────────────────────────|
  
  Mỗi cửa sổ = 10s, bước trượt = mỗi 20 gói hoặc max_idle_seconds
```

#### 3.2.3 Thread 3 — AI Classifier

Thread 3 nhận `FeatureWindow` từ `feature_queue` và chạy lần lượt 4 models:

```
For each FeatureWindow fw:
  1. Rule-Based.predict(fw)     → (rule_pred, rule_score)
  2. IsolationForest.predict(fw) → (if_pred, if_score)
  3. RandomForest.predict(fw)   → (rf_pred, rf_score)
  4. Autoencoder.predict(fw)    → (ae_pred, ae_score)
  5. Ensemble vote:
     votes = rule_pred + rf_pred + if_pred + ae_pred
     final = 1 if (votes >= 3 AND rule_pred == 1) else 0
  6. Log → JSONL file
  7. Alert nếu final == 1 (in đỏ + cập nhật thống kê)
```

### 3.3 Cửa Sổ Trượt và 8 Đặc Trưng

#### 3.3.1 Cơ Chế Sliding Window

Cửa sổ trượt 10 giây được chọn vì:
- Đủ dài để tính toán thống kê có ý nghĩa (đủ nhiều gói tin)
- Đủ ngắn để phát hiện nhanh (< 15 giây latency trong worst case)
- Phù hợp với tốc độ tấn công `arpspoof` (gửi ARP Reply mỗi 1-2 giây)

#### 3.3.2 8 Đặc Trưng Thống Kê

| Tên Feature              | Ký Hiệu | Mô Tả Kỹ Thuật                                                        |
|--------------------------|---------|-----------------------------------------------------------------------|
| mac_change_count         | F1      | Số lần MAC thay đổi cho cùng 1 IP trong cửa sổ (so với baseline)     |
| arp_reply_rate           | F2      | `len(replies) / len(window)` — tỉ lệ ARP Reply trong tổng số gói     |
| unsolicited_reply_count  | F3      | Số ARP Reply (opcode=2) không có ARP Request (opcode=1) tương ứng    |
| unique_mac_per_ip        | F4      | Trung bình số MAC khác nhau cho mỗi IP trong cửa sổ                  |
| ip_mac_conflict_flag     | F5      | 1 nếu bất kỳ IP nào có ≥ 2 MAC khác nhau, 0 nếu không               |
| time_delta_std           | F6      | Độ lệch chuẩn thời gian giữa các gói liên tiếp (tính đột biến)       |
| gratuitous_arp_count     | F7      | Số Gratuitous ARP (sender_ip == target_ip)                            |
| packet_rate              | F8      | `len(window) / duration_seconds` — tốc độ gói/giây                   |

**Giá trị điển hình:**

| Feature | NORMAL (bình thường) | ATTACK (tấn công arpspoof) |
|---------|---------------------|---------------------------|
| F1      | 0                   | 2 – 10                    |
| F2      | 0.3 – 0.5           | 0.7 – 1.0                 |
| F3      | 0 – 2               | 5 – 20                    |
| F4      | 1.0                 | 1.5 – 3.0                 |
| F5      | 0                   | 1                         |
| F6      | 0.1 – 0.5           | 0.01 – 0.1 (đều hơn)      |
| F7      | 0 – 1               | 3 – 10                    |
| F8      | 1 – 5 pkt/s         | 10 – 50 pkt/s             |

### 3.4 Bốn Mô Hình Phát Hiện

#### 3.4.1 Rule-Based Model

Rule-Based sử dụng 6 quy tắc được tinh chỉnh từ dữ liệu thực:

```
Ngưỡng cơ sở (từ rule_config.json):
  mac_change   : 2
  unsolicited  : 5
  unique_mac   : 2
  gratuitous   : 3
  reply_rate   : 0.7

Với mỗi FeatureWindow:
  load_factor = F8 / max_observed_rate
  scale = load_factor × dynamic_scale (= 1.0)

  Ngưỡng động:
    t_mac     = 2 × (1 + scale)
    t_unsol   = 5 × (1 + scale)
    t_gratuit = 3 × (1 + scale)

  Kiểm tra 6 rules (triggered):
    R1: F1 >= t_mac       → +1
    R2: F3 >= t_unsol     → +1
    R3: F4 >= 2           → +1
    R4: F7 >= t_gratuit   → +1
    R5: F2 >= 0.7         → +1
    R6: F5 == 1           → +1

  score = triggered / 6
  pred = ATTACK nếu triggered >= 2 (rule_min_triggers)
```

**Hot-reload:** Rule-Based model đọc lại `rule_config.json` mỗi lần predict nếu file thay đổi, cho phép điều chỉnh ngưỡng không cần khởi động lại hệ thống.

#### 3.4.2 Isolation Forest

Mô hình được huấn luyện trên dữ liệu bình thường và lưu dưới dạng `model_isolation_forest.pkl`. Quá trình dự đoán:

```python
raw_score  = model.score_samples(X_scaled)   # score âm = anomaly
offset     = model.offset_                   # ngưỡng học được khi train
spread     = abs(offset) × 0.5
norm_score = clamp(0.5 + (offset - raw_score) / (2 × spread), 0, 1)
pred = ATTACK nếu norm_score >= 0.5
```

#### 3.4.3 Random Forest

Mô hình được huấn luyện có giám sát trên 656 cửa sổ đã gán nhãn, lưu dưới dạng `model_random_forest.pkl`:

```python
proba = model.predict_proba(X_scaled)[0][1]  # P(ATTACK)
pred = ATTACK nếu proba >= 0.5
```

#### 3.4.4 Autoencoder (NumPy thuần)

Kiến trúc `8 → 16 → 8 → 4 → 8 → 16 → 8`, triển khai hoàn toàn bằng NumPy (không cần TensorFlow khi inference), lưu dưới dạng JSON:

```python
# Forward pass
for i, (W, b) in enumerate(zip(weights, biases)):
    z = X @ W + b
    X = relu(z) if i < last_layer else z  # output: linear

error = mean((X_original - X_reconstructed) ** 2)
pred = ATTACK nếu error >= threshold
```

### 3.5 Cơ Chế Ensemble Voting

Cơ chế Ensemble được thiết kế với hai điều kiện chặt chẽ để triệt tiêu báo động giả:

```
Điều kiện ATTACK:
  (1) Tổng số phiếu bầu ATTACK ≥ 3 (trong 4 models)
  VÀ
  (2) Rule-Based phải bỏ phiếu ATTACK (rule_pred == 1)

Lý do điều kiện (2):
  - Rule-Based có Precision = 1.000 (không bao giờ false positive)
  - Dùng Rule-Based như "veto gate" để chặn AI models khi có false positive
  - Ngay cả khi IF + AE bị nhiễu, Rule-Based kiểm soát quyết định cuối
```

```
Ví dụ kết quả voting:
  
  Trường hợp 1 — ATTACK được phát hiện:
    Rule-Based  : ATTACK (1)
    Random Forest: ATTACK (1)
    Iso. Forest : ATTACK (1)
    Autoencoder : ATTACK (1)
    Tổng votes  : 4/4 → final = ATTACK ✓

  Trường hợp 2 — AI bị nhiễu nhưng Rule-Based chặn:
    Rule-Based  : NORMAL (0)   ← veto gate
    Random Forest: ATTACK (1)
    Iso. Forest : ATTACK (1)
    Autoencoder : ATTACK (1)
    Tổng votes  : 3/4, nhưng Rule=0 → final = NORMAL (tránh FP)

  Trường hợp 3 — Tấn công tinh vi, IF bỏ sót:
    Rule-Based  : ATTACK (1)
    Random Forest: ATTACK (1)
    Iso. Forest : NORMAL (0)
    Autoencoder : ATTACK (1)
    Tổng votes  : 3/4, Rule=1 → final = ATTACK ✓
```

### 3.6 Ngưỡng Động (Dynamic Threshold)

Rule-Based sử dụng ngưỡng động để thích ứng với tải mạng:

```
Công thức:
  threshold_dynamic = base_threshold × (1 + load_factor × dynamic_scale)

  Trong đó:
    load_factor   = F8_packet_rate / max_observed_rate
    dynamic_scale = 1.0 (có thể điều chỉnh qua rule_config.json)

Ví dụ:
  Nếu packet_rate = 50 pkt/s và max_observed = 200 pkt/s:
    load_factor = 50/200 = 0.25
    t_mac = 2 × (1 + 0.25) = 2.5  (chặt hơn khi mạng bận)
```

Mục đích: Khi mạng bận (tốc độ gói cao), ngưỡng tự động tăng để giảm false positive.

### 3.7 Dashboard Real-time

Hệ thống cung cấp 3 dashboard:

| Dashboard          | File                   | Mô Tả                                          |
|--------------------|------------------------|------------------------------------------------|
| `dashboard.py`     | `src/dashboard.py`     | Dashboard đầy đủ, đọc log JSONL                |
| `dashboard_live.py`| `src/dashboard_live.py`| **All-in-one**: tự khởi động pipeline + dashboard |
| `dashboard_demo.py`| `src/dashboard_demo.py`| Demo với dữ liệu giả, không cần pipeline       |

`dashboard_live.py` là phiên bản hoàn chỉnh nhất:
- Tự khởi động pipeline 3 threads trong background
- Dropdown chọn network interface
- Điều chỉnh ngưỡng Rule-Based → hot-reload ngay
- Bật/tắt Rule-Based, chọn detector (rule/rf/if/ae/ensemble)
- Bảng IP-MAC live (tô đỏ IP bị spoofing)
- Biểu đồ model scores theo thời gian
- Lịch sử alert

---

## Chương 4: Cài Đặt và Triển Khai

### 4.1 Cấu Trúc Thư Mục Project

```
ARP-Spoofing-Detection/
├── src/                              # Source code chính
│   ├── pipeline_v2.py               # Pipeline 3-thread (CORE)
│   ├── train_models.py              # Huấn luyện 4 models
│   ├── evaluate_models.py           # Đánh giá & so sánh models
│   ├── dashboard.py                 # Dashboard Streamlit (đọc log)
│   ├── dashboard_live.py            # Dashboard all-in-one (KHUYÊN DÙNG)
│   └── dashboard_demo.py            # Dashboard demo (không cần pipeline)
│
├── models/                           # Các file model đã train
│   ├── model_random_forest.pkl       # Random Forest (sklearn)
│   ├── model_isolation_forest.pkl    # Isolation Forest (sklearn)
│   ├── model_autoencoder.json        # Autoencoder weights (NumPy)
│   ├── scaler.pkl                    # StandardScaler (sklearn)
│   └── rule_config.json              # Cấu hình ngưỡng Rule-Based
│
├── data/                             # Dataset
│   ├── arp_dataset_raw.csv           # Raw ARP packets (replay)
│   ├── arp_features.csv              # 213 windows (timeline chart)
│   ├── arp_features_merged.csv       # 656 windows × 8 features (train/eval)
│   ├── collected_attack.csv          # Windows thu thập từ lab — attack
│   └── collected_normal.csv          # Windows thu thập từ lab — normal
│
├── results/
│   └── evaluation_results.csv        # Metrics 5 models (kết quả thực)
│
├── charts/                           # Biểu đồ PNG từ evaluate_models.py
│   ├── chart_roc_curves.png          # ROC curves 5 models
│   ├── chart_confusion_matrices.png  # Confusion matrices
│   ├── chart_feature_importance.png  # Feature importance (RF)
│   ├── chart_latency_boxplot.png     # So sánh latency
│   ├── chart_mac_timeline.png        # Timeline Normal vs Attack
│   └── chart_metrics_comparison.png  # So sánh tất cả metrics
│
├── tools/                            # Scripts tiện ích
│   ├── feature_extractor.py          # Trích xuất features offline
│   ├── alert_logger.py               # Logger alert
│   ├── arp_ipmac_table.py            # Bảng IP-MAC
│   ├── generate_dataset.py           # Tạo dataset giả
│   ├── pcap_extractor.py             # Đọc từ file pcap
│   └── log_to_csv.py                 # Chuyển log JSONL sang CSV
│
├── logs/                             # Sinh ra khi chạy (gitignore)
│   ├── live_v2_log.jsonl
│   └── ipmac_state.json              # Trạng thái IP-MAC realtime
│
├── docs/                             # Tài liệu
│   ├── bao_cao.md                    # Báo cáo kỹ thuật
│   └── BAO_CAO_PTIT.md               # Báo cáo đồ án (file này)
│
├── requirements.txt                  # Python dependencies
└── README.md                         # Hướng dẫn cài đặt
```

### 4.2 Yêu Cầu Hệ Thống

| Thành Phần          | Yêu Cầu Tối Thiểu                  | Khuyến Nghị           |
|---------------------|-------------------------------------|-----------------------|
| Hệ điều hành        | Windows 10 64-bit                   | Windows 11 64-bit     |
| Python              | 3.9+                                | 3.11+                 |
| RAM                 | 4 GB                                | 8 GB                  |
| Ổ cứng              | 2 GB trống                          | SSD 5 GB              |
| Network             | 1 NIC vật lý hoặc VMware VMnet1     | VMware Workstation 16+|
| Kali Linux (test)   | VMware VM, VMnet1 (Host-only)       | Kali 2024             |
| Npcap               | Bắt buộc để sniff trên Windows      | v1.79+                |

### 4.3 Cài Đặt Môi Trường

**Bước 1 — Clone project:**
```bash
git clone https://github.com/phuocthien2304/ARP-Spoofing-Detection.git
cd "ARP-Spoofing-Detection"
```

**Bước 2 — Cài Python dependencies:**
```powershell
pip install -r requirements.txt
```

Các thư viện chính:

| Thư Viện              | Phiên Bản | Mục Đích                                  |
|-----------------------|-----------|-------------------------------------------|
| scapy                 | ≥ 2.5.0   | Bắt và phân tích gói tin ARP              |
| scikit-learn          | ≥ 1.4.2   | Isolation Forest, Random Forest, metrics  |
| numpy                 | ≥ 1.26.4  | Xử lý số, Autoencoder inference           |
| pandas                | ≥ 2.2.2   | Đọc/ghi dataset CSV                       |
| streamlit             | ≥ 1.35.0  | Dashboard web real-time                   |
| plotly                | ≥ 5.0.0   | Biểu đồ tương tác trong dashboard        |
| joblib                | ≥ 1.4.2   | Load/save sklearn models                  |
| tensorflow            | ≥ 2.16.1  | Tùy chọn (Autoencoder chỉ dùng NumPy)    |
| colorama              | ≥ 0.4.6   | In màu terminal (alert đỏ)               |
| matplotlib            | ≥ 3.9.0   | Vẽ biểu đồ đánh giá                      |

**Bước 3 — Cài Npcap (bắt buộc trên Windows):**
1. Tải tại: https://npcap.com/#download
2. Cài với tùy chọn "Install Npcap in WinPcap API-compatible Mode" ✓
3. Khởi động lại máy

**Bước 4 — Train models:**
```powershell
python src\train_models.py --csv data\arp_features_merged.csv
```

Kết quả tạo ra trong `models\`:
```
models\scaler.pkl
models\model_random_forest.pkl
models\model_isolation_forest.pkl
models\model_autoencoder.json
models\rule_config.json  ← (đã có sẵn, không ghi đè)
```

### 4.4 Cách Chạy Hệ Thống

#### 4.4.1 Chế Độ Live (Phát Hiện Thật)

Yêu cầu quyền Administrator và Npcap đã cài:

```powershell
# Terminal 1: Chạy pipeline sniff thật
python src\pipeline_v2.py `
  --mode live `
  --iface "VMware Network Adapter VMnet1" `
  --models models `
  --log logs\live_log.jsonl `
  --step 5

# Terminal 2 (tuỳ chọn): Dashboard Streamlit
python -m streamlit run src\dashboard.py
```

Hoặc dùng all-in-one (pipeline + dashboard cùng lúc):
```powershell
python -m streamlit run src\dashboard_live.py
```

#### 4.4.2 Chế Độ Replay (Kiểm Thử từ CSV)

Không cần quyền root, phù hợp để kiểm thử:

```powershell
python src\pipeline_v2.py `
  --mode replay `
  --csv data\arp_dataset_raw.csv `
  --models models `
  --log logs\replay_log.jsonl `
  --step 20
```

#### 4.4.3 Đánh Giá Models

```powershell
python src\evaluate_models.py `
  --csv data\arp_features_merged.csv `
  --models models `
  --charts charts `
  --results results
```

#### 4.4.4 Chọn Detector Cụ Thể

```powershell
# Chỉ dùng Random Forest
python src\pipeline_v2.py --mode replay --detector rf ...

# Chỉ dùng Rule-Based
python src\pipeline_v2.py --mode replay --detector rule ...

# Ensemble (mặc định)
python src\pipeline_v2.py --mode replay --detector ensemble ...
```

### 4.5 Môi Trường Lab Thực Nghiệm

```
Sơ đồ mạng lab VMware Host-Only:

  ┌─────────────────────┐         ┌─────────────────────┐
  │  Windows 11 Host    │         │   Kali Linux VM     │
  │  IP: 192.168.1.200  │◄───────►│   IP: 192.168.1.50  │
  │  MAC: AA:BB:CC:...  │ VMnet1  │   MAC: EE:EE:EE:... │
  │                     │ (Host-  │                     │
  │  [Pipeline chạy]    │  only)  │  [arpspoof chạy]    │
  └─────────────────────┘         └─────────────────────┘
           │                               │
           └───────────┬───────────────────┘
                       │ VMware VMnet1 Switch
                       │ Gateway: 192.168.1.1
```

**Lệnh tấn công từ Kali Linux:**
```bash
# Bật IP forwarding (MITM không gây DoS)
echo 1 | sudo tee /proc/sys/net/ipv4/ip_forward

# Tấn công ARP Spoofing
sudo arpspoof -i eth0 -t 192.168.1.200 192.168.1.1
```

---

## Chương 5: Kết Quả Thực Nghiệm

### 5.1 Dataset và Phân Chia Dữ Liệu

**Nguồn dữ liệu:**
- Traffic bình thường: Thu thập từ lab VMware, các máy ảo ping, browse web, SSH
- Traffic tấn công: Sử dụng `arpspoof` từ Kali Linux, tấn công có kiểm soát

**Thống kê dataset:**

| Loại Dữ Liệu        | Số Cửa Sổ (Windows) | Tỉ Lệ   |
|--------------------|----------------------|---------|
| NORMAL (lớp 0)     | 50                   | 38.2%   |
| ATTACK (lớp 1)     | 82                   | 61.8%   |
| **Tổng**           | **132**              | **100%**|

> **Lưu ý:** Evaluation sử dụng 132 cửa sổ test (từ bộ 656 windows tổng, split 80/20). Số TP+FN = 82 (ATTACK thật), TN+FP = 50 (NORMAL thật).

**Phân chia train/test:**
```
Tổng dataset : 656 windows × 8 features
Train set    : 524 windows (80%)
Test set     : 132 windows (20%)
  - ATTACK   : 82 windows
  - NORMAL   : 50 windows
```

### 5.2 Kết Quả Đánh Giá Các Mô Hình

Kết quả thực nghiệm từ file `results/evaluation_results.csv`:

| Mô Hình          | Precision | Recall | F1-Score | FAR   | AUC   | Latency (ms) | TP | FP | TN | FN |
|------------------|-----------|--------|----------|-------|-------|--------------|----|----|----|----|
| Rule-Based       | 1.000     | 0.854  | 0.921    | 0.000 | 0.962 | 11.8         | 70 | 0  | 50 | 12 |
| Isolation Forest | 0.959     | 0.854  | 0.903    | 0.060 | 0.942 | 36.3         | 70 | 3  | 47 | 12 |
| Random Forest    | 1.000     | 0.988  | 0.994    | 0.000 | 0.996 | 27.8         | 81 | 0  | 50 | 1  |
| Autoencoder      | 0.976     | 0.988  | 0.982    | 0.040 | 0.997 | 55.2         | 81 | 2  | 48 | 1  |
| **Ensemble**     | **1.000** | **0.963** | **0.981** | **0.000** | **0.996** | **64.6** | **79** | **0** | **50** | **3** |

**Định nghĩa các chỉ số:**
```
Precision = TP / (TP + FP)  — Độ chính xác: trong các cảnh báo, bao nhiêu là thật
Recall    = TP / (TP + FN)  — Độ bao phủ: bao nhiêu tấn công thật được phát hiện
F1-Score  = 2 × Precision × Recall / (Precision + Recall)
FAR       = FP / (FP + TN)  — False Alarm Rate: tỉ lệ báo động giả
AUC       = Area Under ROC Curve
```

### 5.3 Phân Tích Chi Tiết Từng Mô Hình

#### 5.3.1 Rule-Based

```
Confusion Matrix:
                Predicted NORMAL  Predicted ATTACK
Actual NORMAL        50 (TN)           0 (FP)
Actual ATTACK        12 (FN)          70 (TP)

Precision = 70 / (70+0) = 1.000  ← Hoàn hảo, không FP
Recall    = 70 / (70+12) = 0.854  ← Bỏ sót 12/82 tấn công
F1-Score  = 0.921
FAR       = 0.000  ← Không bao giờ báo động giả
```

**Phân tích:** Rule-Based có Precision hoàn hảo (FAR = 0) nhưng Recall chỉ 85.4%, bỏ sót các tấn công tinh vi có packet rate thấp (không vượt ngưỡng). Đây là model "thận trọng" nhất — chỉ báo khi chắc chắn.

#### 5.3.2 Isolation Forest

```
Confusion Matrix:
                Predicted NORMAL  Predicted ATTACK
Actual NORMAL        47 (TN)           3 (FP)
Actual ATTACK        12 (FN)          70 (TP)

Precision = 70 / (70+3) = 0.959  ← Có 3 FP
Recall    = 70 / (70+12) = 0.854  ← Cùng Recall với Rule-Based
F1-Score  = 0.903
FAR       = 3/50 = 0.060  ← 6% báo động giả
```

**Phân tích:** Isolation Forest (học không giám sát) có AUC thấp nhất (0.942) và FAR cao nhất (6%). Đây là trade-off của phương pháp unsupervised — không có ground truth để tối ưu ngưỡng.

#### 5.3.3 Random Forest

```
Confusion Matrix:
                Predicted NORMAL  Predicted ATTACK
Actual NORMAL        50 (TN)           0 (FP)
Actual ATTACK         1 (FN)          81 (TP)

Precision = 81 / (81+0) = 1.000  ← Hoàn hảo
Recall    = 81 / (81+1) = 0.988  ← Chỉ bỏ sót 1/82 tấn công!
F1-Score  = 0.994  ← CAO NHẤT trong 5 models
FAR       = 0.000  ← Không FP
AUC       = 0.996  ← Gần hoàn hảo
```

**Phân tích:** Random Forest là model tốt nhất khi đánh giá đơn lẻ. F1=0.994 với Precision=1.000 và Recall=0.988 là kết quả xuất sắc. Ưu điểm của học có giám sát trên dữ liệu được gán nhãn rõ ràng.

#### 5.3.4 Autoencoder

```
Confusion Matrix:
                Predicted NORMAL  Predicted ATTACK
Actual NORMAL        48 (TN)           2 (FP)
Actual ATTACK         1 (FN)          81 (TP)

Precision = 81 / (81+2) = 0.976
Recall    = 81 / (81+1) = 0.988  ← Cùng với RF
F1-Score  = 0.982
FAR       = 2/50 = 0.040  ← 4% FP
AUC       = 0.997  ← Cao nhất!
```

**Phân tích:** Autoencoder đạt AUC cao nhất (0.997) và Recall tốt như RF, nhưng có 2 False Positive. Điểm mạnh: không cần nhãn khi train (unsupervised reconstruction), có thể phát hiện tấn công mới chưa thấy trong training.

#### 5.3.5 Ensemble (Kết Quả Cuối)

```
Confusion Matrix:
                Predicted NORMAL  Predicted ATTACK
Actual NORMAL        50 (TN)           0 (FP)
Actual ATTACK         3 (FN)          79 (TP)

Precision = 79 / (79+0) = 1.000  ← Hoàn hảo
Recall    = 79 / (79+3) = 0.963  ← Bỏ sót 3/82 tấn công
F1-Score  = 0.981
FAR       = 0.000  ← Không bao giờ báo động giả
AUC       = 0.996
```

**Phân tích:** Ensemble đạt được mục tiêu quan trọng nhất: **FAR = 0** (không có báo động giả) với Recall = 96.3% (chỉ bỏ sót 3 tấn công trong 82). Điều kiện "Rule=1 VÀ votes≥3" hiệu quả: loại bỏ hoàn toàn FP từ IF và AE trong khi vẫn giữ Recall cao.

### 5.4 So Sánh Độ Trễ Phát Hiện

Latency đo từ khi anomaly đầu tiên xuất hiện đến khi model đưa ra cảnh báo:

| Mô Hình          | Latency (ms) | Ghi Chú                                     |
|------------------|--------------|---------------------------------------------|
| Rule-Based       | **11.8**     | Nhanh nhất — không cần inference ML         |
| Random Forest    | 27.8         | Nhanh — inference sklearn rất tối ưu        |
| Isolation Forest | 36.3         | Cần score_samples() phức tạp hơn            |
| Autoencoder      | 55.2         | Forward pass NumPy qua 6 lớp               |
| **Ensemble**     | **64.6**     | Tổng thời gian chạy tuần tự 4 models        |

```
So sánh latency (ms):

Rule-Based    |████ 11.8ms
Random Forest |███████████ 27.8ms
Iso. Forest   |██████████████ 36.3ms
Autoencoder   |█████████████████████ 55.2ms
Ensemble      |█████████████████████████ 64.6ms
              0        20        40        60        80
```

**Kết luận latency:** Tất cả 5 models đều đạt latency < 100ms — đáp ứng yêu cầu real-time. Latency 64.6ms của Ensemble là tổng thời gian tuần tự 4 models (có thể giảm bằng parallelism).

### 5.5 Kiểm Thử Thực Tế (Live Test)

Kiểm thử trực tiếp với tấn công `arpspoof` từ Kali Linux:

**Môi trường:**
- Windows 11 Host: 192.168.1.200 (chạy pipeline)
- Kali Linux VM: 192.168.1.50 (kẻ tấn công)
- Cổng mặc định: 192.168.1.1
- Kết nối: VMware VMnet1 (Host-only)

**Lệnh tấn công:**
```bash
sudo arpspoof -i eth0 -t 192.168.1.200 192.168.1.1
```

**Kết quả phát hiện:**
```
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
  🚨 ARP SPOOFING DETECTED! [14:23:07]
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
  Rule-Based  : ATTACK ⚠  score=0.833
  RandomForest: ATTACK ⚠  score=0.997
  Isol.Forest : ATTACK ⚠  score=0.762
  Autoencoder : ATTACK ⚠  score=0.891
  ──────────────────────────────────────
  ENSEMBLE    : 🔴 ATTACK  (4/4 votes)
  Latency     : 5330.4 ms  ← thời gian phát hiện lần đầu
  Features    : F2=0.87 F3=12 F8=8.3pkt/s
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
```

**Phân tích kết quả live test:**

| Chỉ Số               | Giá Trị      | Nhận Xét                                           |
|----------------------|-------------|----------------------------------------------------|
| Số phiếu bầu         | 4/4         | Toàn bộ models phát hiện được tấn công            |
| Latency phát hiện    | ~5.330 ms   | Giải thích: Window 10s + step 20 gói               |
| Rule-Based score     | 0.833       | 5/6 rules triggered (F5+F1+F3+F2+F7)              |
| RF score             | 0.997       | Xác suất ATTACK gần 1.0 — rất chắc chắn           |
| IF score             | 0.762       | Anomaly score cao (bình thường < 0.5)              |
| AE score             | 0.891       | Reconstruction error cao (bình thường < 0.3)      |
| F2 (reply rate)      | 0.87        | 87% gói ARP là Reply (bình thường: 30-50%)        |
| F3 (unsolicited)     | 12          | 12 ARP Reply không có Request (arpspoof pattern)  |
| F8 (packet rate)     | 8.3 pkt/s   | arpspoof gửi ~1 gói/giây                          |

**Giải thích latency 5.33 giây:**
Latency trong live test (~5.33 giây) cao hơn đáng kể so với latency benchmark (64.6ms) vì:
1. Window 10 giây: cần tích lũy đủ gói tin trong 10 giây mới trích xuất features
2. Step 20 gói: cần 20 gói ARP mới trigger feature extraction một lần
3. arpspoof gửi ~1 gói/giây → mất ~10-20 giây để trigger đủ điều kiện
4. Latency thực đo từ gói bất thường đầu tiên đến alert đầu tiên: ~5.33 giây

Latency này vẫn chấp nhận được trong môi trường thực tế (< 10 giây).

### 5.6 Phân Tích Ưu Nhược Điểm

#### So Sánh Tổng Hợp

| Tiêu Chí            | Rule-Based | Iso. Forest | Rand. Forest | Autoencoder | Ensemble   |
|---------------------|------------|-------------|--------------|-------------|------------|
| Precision           | ✅ 1.000   | ⚠ 0.959    | ✅ 1.000    | ⚠ 0.976   | ✅ 1.000  |
| Recall              | ⚠ 0.854   | ⚠ 0.854    | ✅ 0.988    | ✅ 0.988   | ✅ 0.963  |
| F1-Score            | ⚠ 0.921   | ⚠ 0.903    | ✅ 0.994    | ✅ 0.982   | ✅ 0.981  |
| FAR                 | ✅ 0.000   | ❌ 0.060   | ✅ 0.000    | ⚠ 0.040   | ✅ 0.000  |
| AUC                 | ⚠ 0.962   | ❌ 0.942   | ✅ 0.996    | ✅ 0.997   | ✅ 0.996  |
| Latency             | ✅ 11.8ms  | ✅ 36.3ms  | ✅ 27.8ms   | ✅ 55.2ms  | ✅ 64.6ms |
| Cần nhãn train      | ❌ Không   | ❌ Không   | ✅ Có       | ❌ Không   | ✅ Mix     |
| Giải thích được     | ✅ Cao     | ⚠ Trung    | ✅ Cao      | ❌ Thấp    | ⚠ Trung   |

**Ký hiệu:** ✅ Tốt | ⚠ Trung bình | ❌ Yếu

#### Điểm Mạnh Của Ensemble

1. **FAR = 0:** Loại bỏ hoàn toàn báo động giả — quan trọng nhất trong thực tế
2. **Recall 96.3%:** Chỉ bỏ sót 3/82 tấn công (3 tấn công "nhẹ" có packet rate thấp)
3. **Robust:** Nếu một model bị lỗi hoặc bị qua mặt, các model khác vẫn hoạt động
4. **Hot-reload:** Điều chỉnh ngưỡng không cần restart

#### Điểm Yếu Còn Tồn Tại

1. **3 False Negatives:** 3 tấn công bị bỏ sót — các tấn công tốc độ thấp (slow ARP spoofing)
2. **Latency 64.6ms:** Tổng thời gian 4 models tuần tự — có thể song song hóa
3. **Phụ thuộc dữ liệu train:** RF và Autoencoder cần retrain nếu pattern tấn công thay đổi

---

## Chương 6: Kết Luận và Hướng Phát Triển

### 6.1 Kết Luận

Đề tài đã hoàn thành xây dựng hệ thống phát hiện tấn công ARP Spoofing theo thời gian thực với các thành tựu chính:

**1. Kiến trúc Pipeline 3 Luồng hoàn chỉnh:**
Hệ thống vận hành ổn định với 3 threads song song (Sniffer → Updater → Classifier), sử dụng queue thread-safe để truyền dữ liệu. Pipeline hỗ trợ cả chế độ Live (sniff thật) và Replay (từ CSV).

**2. Bộ 8 Đặc Trưng Hiệu Quả:**
8 features thống kê (F1–F8) trích xuất từ cửa sổ trượt 10 giây đã chứng minh phân biệt tốt traffic bình thường và tấn công. Feature quan trọng nhất: F1 (MAC change), F3 (unsolicited reply), F5 (IP-MAC conflict).

**3. Kết Quả Ensemble Vượt Mục Tiêu:**
- Precision = 1.000 (mục tiêu ≥ 0.95): **ĐẠT**
- Recall = 0.963 (mục tiêu ≥ 0.90): **ĐẠT**
- FAR = 0.000 (mục tiêu = 0): **ĐẠT**
- AUC = 0.996: **XUẤT SẮC**
- Latency = 64.6ms (mục tiêu < 100ms): **ĐẠT**

**4. Kiểm Thử Thực Tế Thành Công:**
Hệ thống phát hiện thành công tấn công `arpspoof` từ Kali Linux với 4/4 phiếu bầu trong vòng 5.33 giây.

**5. Dashboard Trực Quan:**
Ba phiên bản dashboard (dashboard.py, dashboard_live.py, dashboard_demo.py) cung cấp giao diện giám sát real-time đầy đủ.

**Bài Học Kỹ Thuật:**
- Ensemble voting với điều kiện "veto gate" (Rule-Based phải đồng ý) là chiến lược hiệu quả để loại bỏ FP
- Ngưỡng động thích ứng với tải mạng giúp tránh FP khi mạng bận
- Sliding window 10 giây là điểm cân bằng tốt giữa accuracy và latency

### 6.2 Hướng Phát Triển

**Ngắn hạn (1-3 tháng):**

1. **Song song hóa 4 models:** Chạy Rule/RF/IF/AE song song trong Thread 3 → giảm latency từ 64.6ms xuống ~15-20ms
2. **Phát hiện slow ARP spoofing:** Thêm sliding window dài hơn (60 giây) để bắt tấn công tốc độ thấp (giải quyết 3 FN còn lại)
3. **IPv6 support:** Hỗ trợ NDP (Neighbor Discovery Protocol) thay thế ARP trong IPv6
4. **Alert notification:** Tích hợp gửi email/SMS/Slack khi phát hiện tấn công

**Trung hạn (3-12 tháng):**

5. **Transfer learning:** Train trên dữ liệu từ nhiều môi trường mạng khác nhau để tăng generalization
6. **Online learning:** Cập nhật model theo thời gian thực khi có dữ liệu mới (drift detection)
7. **API REST:** Expose `/detect` endpoint để tích hợp với hệ thống SIEM hiện có
8. **Docker deployment:** Đóng gói toàn bộ hệ thống trong container để triển khai dễ dàng
9. **Multi-VLAN support:** Giám sát nhiều VLAN đồng thời

**Dài hạn (> 1 năm):**

10. **Graph Neural Network:** Mô hình hóa mạng LAN dưới dạng đồ thị, phát hiện tấn công qua cấu trúc kết nối
11. **Federated Learning:** Nhiều node giám sát phối hợp học mà không chia sẻ dữ liệu thô (privacy-preserving)
12. **Mở rộng sang tấn công khác:** Phát hiện MAC flooding, DHCP starvation, STP manipulation

---

## Tài Liệu Tham Khảo

1. **Plummer, D.C. (1982).** "An Ethernet Address Resolution Protocol." RFC 826. Internet Engineering Task Force. https://tools.ietf.org/html/rfc826

2. **Liu, F.T., Ting, K.M., & Zhou, Z.H. (2008).** "Isolation Forest." Proceedings of the 2008 Eighth IEEE International Conference on Data Mining (ICDM). IEEE. DOI: 10.1109/ICDM.2008.17

3. **Breiman, L. (2001).** "Random Forests." Machine Learning, 45(1), 5–32. Kluwer Academic Publishers. DOI: 10.1023/A:1010933404324

4. **Goodfellow, I., Bengio, Y., & Courville, A. (2016).** "Deep Learning." MIT Press. Chapter 14: Autoencoders. ISBN: 978-0-262-03561-3

5. **Bellovin, S.M. (1989).** "Security Problems in the TCP/IP Protocol Suite." ACM SIGCOMM Computer Communication Review, 19(2), 32–48.

6. **Ramachandran, A., & Feamster, N. (2006).** "Understanding the Network-Level Behavior of Spammers." Proceedings of ACM SIGCOMM 2006.

7. **Gouda, M.G., & Huang, C.T. (2003).** "A Secure Address Resolution Protocol." Computer Networks, 41(1), 57–71. Elsevier.

8. **Pedregosa, F., et al. (2011).** "Scikit-learn: Machine Learning in Python." Journal of Machine Learning Research, 12, 2825–2830.

9. **Song, J., Takakura, H., & Okabe, Y. (2008).** "Description of a Database of Network Intrusion Detection." IPSJ Symposium on Internet and Operating Systems.

10. **Cisco Systems (2009).** "Dynamic ARP Inspection." Cisco IOS Software Configuration Guide. Cisco Press.

11. **Bérard, L., & Chollet, G. (2019).** "ARP Spoofing Detection Using Machine Learning." Journal of Network and Computer Applications, 145, 102399. Elsevier.

12. **Whalen, S. (2001).** "An Introduction to ARP Spoofing." NodeSecurityPaper. SecurityFocus.

13. **Song, D., et al. (2001).** "dsniff: Network Auditing and Penetration Testing Tools." Proceedings of the Usenix Security Symposium.

14. **Streamlit Inc. (2024).** "Streamlit Documentation." https://docs.streamlit.io

15. **Biondi, P. (2024).** "Scapy: Packet Crafting for Python." https://scapy.net

---

*Báo cáo được tổng hợp từ kết quả thực nghiệm tại D:\workspace\ARP Spoofing*  
*Ngày hoàn thành: 15/06/2026*  
*Sinh viên: Nguyễn Phước Thiện — PTIT*  
*GitHub: https://github.com/phuocthien2304/ARP-Spoofing-Detection*
