# Tài Liệu Hướng Dẫn Toàn Bộ
# Hệ Thống Phát Hiện Tấn Công ARP Spoofing Bằng AI

> Tài liệu này giải thích toàn bộ dự án từ đầu đến cuối cho người chưa biết gì về lĩnh vực này.

---

## MỤC LỤC

1. [Mạng máy tính là gì?](#1-mạng-máy-tính-là-gì)
2. [ARP là gì và hoạt động ra sao?](#2-arp-là-gì-và-hoạt-động-ra-sao)
3. [Tấn công ARP Spoofing là gì?](#3-tấn-công-arp-spoofing-là-gì)
4. [Tại sao cần phát hiện tự động?](#4-tại-sao-cần-phát-hiện-tự-động)
5. [Kiến trúc hệ thống tổng quan](#5-kiến-trúc-hệ-thống-tổng-quan)
6. [Thu thập dữ liệu](#6-thu-thập-dữ-liệu)
7. [8 Đặc trưng (Features)](#7-8-đặc-trưng-features)
8. [4 Models AI](#8-4-models-ai)
9. [Ensemble Voting](#9-ensemble-voting)
10. [Đánh giá hiệu suất](#10-đánh-giá-hiệu-suất)
11. [Dashboard & Giao diện](#11-dashboard--giao-diện)
12. [Môi trường Lab thực tế](#12-môi-trường-lab-thực-tế)
13. [Cấu trúc thư mục project](#13-cấu-trúc-thư-mục-project)
14. [Luồng chạy từng file](#14-luồng-chạy-từng-file)
15. [Câu hỏi thường gặp](#15-câu-hỏi-thường-gặp)

---

## 1. Mạng máy tính là gì?

### 1.1 Khái niệm cơ bản

Khi nhiều máy tính kết nối với nhau để chia sẻ dữ liệu, ta gọi là **mạng máy tính**. Trong một văn phòng hay gia đình, các máy tính thường nối qua **Router** (bộ định tuyến).

```
┌─────────────────────────────────────────────────────────────┐
│                        MẠNG LAN NHÀ/VĂN PHÒNG              │
│                                                             │
│   Máy tính A          Router/Gateway         Máy tính B    │
│  ┌─────────┐         ┌────────────┐         ┌─────────┐    │
│  │  PC-A   │─────────│  ROUTER    │─────────│  PC-B   │    │
│  │192.168. │         │192.168.1.1 │         │192.168. │    │
│  │  1.100  │         └─────┬──────┘         │  1.200  │    │
│  └─────────┘               │                └─────────┘    │
│                            │ Internet                       │
│                       ┌────┴─────┐                         │
│                       │ Internet │                          │
│                       └──────────┘                         │
└─────────────────────────────────────────────────────────────┘
```

### 1.2 Địa chỉ IP là gì?

**IP (Internet Protocol) Address** là địa chỉ logic dùng để định danh mỗi thiết bị trong mạng — giống như **số nhà**.

```
Địa chỉ IP:  192 . 168 . 1 . 100
             ─┬─   ─┬─  ┬   ─┬─
              │     │   │    └── Số thiết bị (0-255)
              │     │   └─────── Số mạng con
              │     └─────────── Nhóm mạng
              └───────────────── Lớp mạng
```

- Có thể thay đổi (DHCP tự cấp mỗi lần kết nối)
- Dùng để gửi dữ liệu đến đúng đích

### 1.3 Địa chỉ MAC là gì?

**MAC (Media Access Control) Address** là địa chỉ vật lý gắn cứng vào card mạng từ khi sản xuất — giống như **số chứng minh nhân dân**.

```
Địa chỉ MAC:  0C : 29 : 37 : DB : EA : E6
              ─┬─   ─┬─   ─┬─   ─┬─   ─┬─   ─┬─
               │     │     │     │     │     └── Số serial
               │     │     │     └─────┴──────── Số model NIC
               └─────┴─────┴────────────────────  Mã hãng sản xuất
                           (OUI - Organizationally Unique Identifier)
```

- Không thay đổi (lý thuyết)
- Chỉ dùng trong mạng LAN nội bộ
- Không đi ra ngoài Router

### 1.4 Sự khác biệt IP vs MAC

```
┌──────────────────────────────────────────────────────────┐
│                    SO SÁNH IP vs MAC                     │
├─────────────────────┬────────────────────────────────────┤
│       IP Address    │          MAC Address               │
├─────────────────────┼────────────────────────────────────┤
│ Địa chỉ logic       │ Địa chỉ vật lý                     │
│ Có thể thay đổi     │ Cố định từ khi sản xuất            │
│ Dùng để định tuyến  │ Dùng để giao tiếp trong LAN        │
│ 32 bit (IPv4)       │ 48 bit (6 bytes)                   │
│ 192.168.1.100       │ 0C:29:37:DB:EA:E6                  │
│ Giống số nhà        │ Giống CMND/CCCD                    │
└─────────────────────┴────────────────────────────────────┘
```

---

## 2. ARP là gì và hoạt động ra sao?

### 2.1 Vấn đề cần giải quyết

Khi Máy A muốn gửi dữ liệu đến Máy B (biết IP), card mạng cần biết **MAC** của Máy B để đóng gói frame. ARP giải quyết bài toán này.

```
Máy A biết: "Tôi cần gửi đến 192.168.1.200"
Máy A không biết: "MAC của 192.168.1.200 là gì?"
→ ARP giúp tìm MAC từ IP
```

### 2.2 Quy trình ARP bình thường

```
BƯỚC 1: ARP REQUEST (Hỏi toàn mạng)
─────────────────────────────────────────────────────────────

Máy A           Switch/Hub          Máy B       Máy C
(192.168.1.100) │                (192.168.1.200) │
     │          │                     │          │
     │──────────┤ Broadcast ──────────┤──────────┤
     │  "Ai có IP 192.168.1.200?      │          │
     │   Cho tôi biết MAC!"           │          │
     │          │  FF:FF:FF:FF:FF:FF  │          │
     │          │  (gửi tất cả)       │          │
     │          │                     │          │


BƯỚC 2: ARP REPLY (Trả lời trực tiếp)
─────────────────────────────────────────────────────────────

Máy A           Switch/Hub          Máy B       Máy C
     │          │                     │          │
     │◄─────────┤─────────────────────┤          │
     │  "Tôi là 192.168.1.200!        │          │
     │   MAC của tôi: BB:CC:DD:11:22" │          │
     │          │  Unicast (chỉ gửi A)│          │
     │          │                     │          │


BƯỚC 3: Máy A lưu vào ARP Cache
─────────────────────────────────────────────────────────────

ARP Cache của Máy A:
┌─────────────────┬───────────────────┬──────────┐
│   IP Address    │    MAC Address    │  Loại    │
├─────────────────┼───────────────────┼──────────┤
│ 192.168.1.1     │ AA:BB:CC:11:22:33 │ dynamic  │  ← Gateway
│ 192.168.1.200   │ BB:CC:DD:11:22:44 │ dynamic  │  ← Máy B
└─────────────────┴───────────────────┴──────────┘
Cache tự xóa sau ~2 phút nếu không dùng
```

### 2.3 Các loại gói ARP

```
┌─────────────────────────────────────────────────────────────┐
│                    CÁC LOẠI GÓI ARP                        │
├─────────────────┬───────────────────────────────────────────┤
│   Loại          │ Mô tả                                     │
├─────────────────┼───────────────────────────────────────────┤
│ ARP Request     │ Hỏi MAC → Broadcast → Opcode=1           │
│ ARP Reply       │ Trả lời MAC → Unicast → Opcode=2         │
│ Gratuitous ARP  │ Reply TỰ PHÁT không cần Request trước    │
│ Unsolicited ARP │ Reply khi không ai hỏi                   │
└─────────────────┴───────────────────────────────────────────┘

Cấu trúc gói ARP:
┌──────────────────────────────────────────────────────────┐
│  Hardware Type (Ethernet=1)    │  Protocol Type (IP=0x0800)│
├──────────────────────────────────────────────────────────┤
│  HW Len (6) │ Proto Len (4)   │  Opcode (1=Req, 2=Rep)   │
├──────────────────────────────────────────────────────────┤
│              Sender MAC Address (6 bytes)                 │
├──────────────────────────────────────────────────────────┤
│              Sender IP Address (4 bytes)                  │
├──────────────────────────────────────────────────────────┤
│              Target MAC Address (6 bytes)                 │
├──────────────────────────────────────────────────────────┤
│              Target IP Address (4 bytes)                  │
└──────────────────────────────────────────────────────────┘
```

### 2.4 Điểm yếu chết người của ARP

```
⚠️  ARP KHÔNG CÓ CƠ CHẾ XÁC THỰC

Bình thường:    Máy A hỏi → Gateway trả lời → A tin
Tấn công:       Kali tự gửi reply GIẢ → A cũng tin luôn!

Lý do: ARP được thiết kế năm 1982, khi Internet còn nhỏ
       và chưa cần bảo mật → "tin tưởng tuyệt đối"
```

---

## 3. Tấn công ARP Spoofing là gì?

### 3.1 Định nghĩa

**ARP Spoofing** (còn gọi ARP Poisoning / ARP Cache Poisoning) là kỹ thuật tấn công mà kẻ xấu gửi ARP Reply **giả mạo** để làm ô nhiễm ARP cache của nạn nhân.

### 3.2 Quy trình tấn công chi tiết

```
TRƯỚC KHI TẤN CÔNG (Bình thường):
───────────────────────────────────────────────────────────────

  Windows PC              Router/Gateway
  192.168.1.100           192.168.1.1
  ┌─────────┐             ┌──────────┐
  │ARP Cache│             │          │
  │1.1→MAC_R│◄───────────►│  ROUTER  │◄──► Internet
  └─────────┘  Traffic OK └──────────┘
  
  Windows gửi traffic đến Router qua MAC_ROUTER ✅


TRONG KHI TẤN CÔNG (Kali bật arpspoof):
───────────────────────────────────────────────────────────────

         Kali Linux (Attacker)
         192.168.1.50
         MAC = MAC_KALI
              │
              │ Gửi liên tục ARP Reply giả:
              │ "192.168.1.1 is at MAC_KALI"
              │
   ┌──────────┼──────────────┐
   ▼          │              ▼
Windows PC    │         Router/Gateway
┌─────────┐   │         ┌──────────┐
│ARP Cache│   │         │          │
│1.1→     │◄──┘         │  ROUTER  │
│MAC_KALI │             │          │
└────┬────┘             └──────────┘
     │
     │ Windows nghĩ Kali là Gateway!
     │ Mọi traffic gửi đến Kali ❌
     ▼
  ┌──────────────────────┐
  │       KALI           │
  │  Đọc được tất cả!    │
  │  (passwords, cookies)│
  │  Forward đến Router  │
  └──────────────────────┘
  
  → Man-In-The-Middle (MITM) thành công


KẾT QUẢ TẤN CÔNG:
───────────────────────────────────────────────────────────────

Windows → Kali → Router → Internet
           ↑
     Kali đọc được:
     - HTTP traffic (username/password)
     - Cookie phiên đăng nhập
     - Nội dung email không mã hóa
     - Thông tin tài khoản ngân hàng (HTTP)
```

### 3.3 Lệnh tấn công trên Kali

```bash
# Bước 1: Bật IP forwarding (Kali làm cầu nối, không drop packet)
echo 1 | sudo tee /proc/sys/net/ipv4/ip_forward

# Bước 2: Giả mạo - nói với Windows rằng Kali là Gateway
sudo arpspoof -i eth0 -t 192.168.1.100 192.168.1.1
#                         ^victim        ^gateway giả mạo

# Kết quả: Windows ARP cache bị đầu độc
# 192.168.1.1 → MAC_KALI (sai!)
```

### 3.4 Ảnh hưởng thực tế

```
┌────────────────────────────────────────────────────────────┐
│              MỨC ĐỘ NGUY HIỂM CỦA ARP SPOOFING           │
├──────────────────┬─────────────────────────────────────────┤
│ Nguy cơ          │ Ví dụ cụ thể                            │
├──────────────────┼─────────────────────────────────────────┤
│ Đánh cắp mật khẩu│ Login HTTP → Kali thấy user/pass       │
│ Chiếm phiên      │ Lấy cookie → đăng nhập thay nạn nhân   │
│ Chỉnh sửa data   │ Thêm malware vào file tải về            │
│ Nghe lén         │ Xem toàn bộ nội dung chat, email        │
│ Từ chối dịch vụ  │ Drop packet → nạn nhân mất mạng         │
└──────────────────┴─────────────────────────────────────────┘
```

---

## 4. Tại sao cần phát hiện tự động?

### 4.1 Hạn chế của cách phát hiện thủ công

```
Cách cũ — Kiểm tra thủ công:
  arp -a → nhìn bằng mắt → phát hiện MAC bất thường?

Vấn đề:
  ✗ Không thể kiểm tra 24/7
  ✗ Khi mạng có 100 máy → không khả thi
  ✗ Tấn công diễn ra trong giây lát → người không kịp phản ứng
  ✗ Cần chuyên gia mới hiểu output
```

### 4.2 Giải pháp: Hệ thống AI tự động

```
Hệ thống này:
  ✓ Chạy 24/7 không nghỉ
  ✓ Phân tích hàng nghìn gói tin/giây
  ✓ Phát hiện trong vòng 10 giây
  ✓ So sánh 4 models AI cùng lúc
  ✓ Tự động ghi log và cảnh báo
  ✓ Không cần chuyên gia trực tiếp
```

---

## 5. Kiến trúc hệ thống tổng quan

### 5.1 Sơ đồ tổng quan

```
┌─────────────────────────────────────────────────────────────────┐
│                  HỆ THỐNG PHÁT HIỆN ARP SPOOFING               │
│                                                                 │
│  ┌─────────────────┐                                            │
│  │   MẠNG LAN      │                                            │
│  │  ARP Packets    │                                            │
│  └────────┬────────┘                                            │
│           │ Scapy sniff                                         │
│           ▼                                                     │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │                  PIPELINE V2 (3 Thread)                 │   │
│  │                                                         │   │
│  │  ┌──────────────┐    ┌──────────────┐  ┌─────────────┐ │   │
│  │  │  THREAD 1    │    │   THREAD 2   │  │  THREAD 3   │ │   │
│  │  │   SNIFFER    │───►│STATE UPDATER │─►│ CLASSIFIER  │ │   │
│  │  │              │    │              │  │             │ │   │
│  │  │ Bắt gói ARP  │    │ Sliding      │  │ 4 Models AI │ │   │
│  │  │ từ card mạng │    │ Window 10s   │  │ Ensemble    │ │   │
│  │  │              │    │ Tính 8       │  │ Vote        │ │   │
│  │  │              │    │ features     │  │ Ghi log     │ │   │
│  │  └──────────────┘    └──────────────┘  └─────────────┘ │   │
│  │        │                   │                  │         │   │
│  │   packet_queue        feature_queue       alert_log     │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                              │                  │
│                              ┌───────────────┤                  │
│                              ▼               ▼                  │
│                    ┌──────────────┐  ┌─────────────┐           │
│                    │  DASHBOARD   │  │   LOG FILE  │           │
│                    │  Streamlit   │  │  .jsonl     │           │
│                    │  Real-time   │  │             │           │
│                    └──────────────┘  └─────────────┘           │
└─────────────────────────────────────────────────────────────────┘
```

### 5.2 Chi tiết từng Thread

```
THREAD 1 — SNIFFER
══════════════════════════════════════════════════════════
Nhiệm vụ: Bắt gói ARP từ card mạng (NIC)
Công cụ:  Scapy + Npcap (Windows)

  Card mạng
      │ Raw packets (tất cả loại)
      ▼
  Filter: chỉ giữ ARP (filter="arp")
      │
      ▼
  Đóng gói thành FeatureWindow object
  {timestamp, src_ip, src_mac, dst_ip, opcode}
      │
      ▼
  packet_queue.put(packet)  ← Đẩy vào hàng đợi


THREAD 2 — STATE UPDATER
══════════════════════════════════════════════════════════
Nhiệm vụ: Gom gói tin theo cửa sổ 10 giây, tính 8 features

  packet_queue.get()  ← Lấy từ hàng đợi
      │
      ▼
  Gom vào window hiện tại (10 giây)
      │
  Khi window đầy (10 giây trôi qua):
      │
      ▼
  Tính 8 features:
  F1=mac_change, F2=reply_rate, F3=unsolicited,
  F4=unique_mac, F5=conflict, F6=time_std,
  F7=gratuitous, F8=packet_rate
      │
      ▼
  feature_queue.put(window)  ← Đẩy sang Thread 3
  Ghi ipmac_state.json (cho Dashboard)


THREAD 3 — CLASSIFIER
══════════════════════════════════════════════════════════
Nhiệm vụ: Phân loại NORMAL/ATTACK bằng 4 models AI

  feature_queue.get()  ← Lấy từ hàng đợi
      │
      ▼
  Chuẩn hóa features (StandardScaler)
      │
      ▼
  Chạy 4 models song song:
  ├── Rule-Based → NORMAL/ATTACK
  ├── Random Forest → NORMAL/ATTACK
  ├── Isolation Forest → NORMAL/ATTACK
  └── Autoencoder → NORMAL/ATTACK
      │
      ▼
  Ensemble Vote (≥3/4 AND Rule=ATTACK)
      │
      ▼
  Nếu ATTACK: In cảnh báo + Ghi log
  Nếu NORMAL: In status + Tiếp tục
```

### 5.3 Cơ chế Queue (Hàng đợi)

```
Tại sao dùng Queue?

  Vấn đề nếu không có Queue:
  ────────────────────────────────────
  Thread 1 sniff nhanh (200 gói/giây)
  Thread 2 xử lý chậm hơn
  → Thread 1 phải CHỜ Thread 2 → Bỏ sót gói tin!

  Giải pháp — Queue như băng chuyền:
  ────────────────────────────────────
  Thread 1 → [gói1][gói2][gói3]...[gói100] → Thread 2
             ← packet_queue (tối đa 1000 gói) →

  Thread 1 cứ việc đẩy vào
  Thread 2 lấy ra và xử lý từ từ
  → Không bỏ sót, không phải chờ nhau
  → Thread-safe (tự động khóa khi đọc/ghi)
```

---

## 6. Thu thập dữ liệu

### 6.1 Nguồn dữ liệu

```
┌─────────────────────────────────────────────────────────────┐
│                    NGUỒN DỮ LIỆU                           │
│                                                             │
│  Môi trường Lab thực tế:                                   │
│  ┌─────────────────┐         ┌─────────────────┐           │
│  │  Windows Host   │         │   Kali Linux    │           │
│  │  192.168.1.200  │◄───────►│   192.168.1.50  │           │
│  │  [Chạy Sniffer] │         │   [arpspoof]    │           │
│  └─────────────────┘         └─────────────────┘           │
│           │                           │                     │
│           ▼                           ▼                     │
│   collected_normal.csv      collected_attack.csv            │
│   (traffic bình thường)     (traffic bị tấn công)          │
│                                                             │
│                    ┌──────┴──────┐                          │
│                    ▼             ▼                          │
│            Merge + Label + Extract features                 │
│                         │                                   │
│                         ▼                                   │
│              arp_features_merged.csv                        │
│              (656 windows × 8 features)                    │
│              label: 0=normal, 1=attack                      │
└─────────────────────────────────────────────────────────────┘
```

### 6.2 Sliding Window — Cửa sổ trượt

```
Timeline gói ARP thực tế:
─────────────────────────────────────────────────────────────
Thời gian: 0s   2s   4s   6s   8s  10s  12s  14s  16s  20s
           │    │    │    │    │    │    │    │    │    │
Gói ARP:  ●●  ●●●  ●   ●●  ●●●  ●   ●●  ●●●  ●    ●●

           ┌────────────────────┐
           │      Window 1      │  t=0 đến t=10s
           │  Đếm, tính feature │  → Classify → NORMAL
           └────────────────────┘

                    ┌────────────────────┐
                    │      Window 2      │  t=10 đến t=20s
                    │  Đếm, tính feature │  → Classify → ATTACK?
                    └────────────────────┘

                             ┌────────────────────┐
                             │      Window 3      │  t=20 đến t=30s
                             └────────────────────┘

Mỗi window: Thu thập TẤT CẢ gói ARP trong 10 giây
            → Tính 8 số thống kê (features)
            → Đưa vào AI phân loại
```

### 6.3 Phân bố dataset

```
Dataset arp_features_merged.csv:
─────────────────────────────────────────

  NORMAL windows: ~328 (50%)   ████████████████████
  ATTACK windows: ~328 (50%)   ████████████████████

  Tổng: 656 windows × 8 features

  Chia train/test:
  ┌─────────────────────────────────────────────┐
  │  Train (80%) = 524 windows                 │
  │  ████████████████████████████████████████  │
  │                                            │
  │  Test  (20%) = 132 windows                 │
  │  ████████████                              │
  └─────────────────────────────────────────────┘
```

---

## 7. 8 Đặc trưng (Features)

### 7.1 Tổng quan 8 features

```
┌────┬──────────────────────┬──────────────────────────┬───────────┬───────────┐
│ #  │ Tên Feature          │ Ý nghĩa                  │ Bình thường│ Tấn công │
├────┼──────────────────────┼──────────────────────────┼───────────┼───────────┤
│ F1 │ mac_change_count     │ Số lần MAC đổi cho 1 IP  │ 0         │ 5-50+     │
│ F2 │ arp_reply_rate       │ Tỉ lệ Reply/Tổng ARP     │ 0.3-0.5   │ 0.7-1.0   │
│ F3 │ unsolicited_reply    │ Reply không có Request   │ 0-1       │ 10-100+   │
│ F4 │ unique_mac_per_ip    │ Số MAC khác nhau/IP      │ 1         │ 2+        │
│ F5 │ ip_mac_conflict_flag │ Có xung đột IP-MAC?      │ 0         │ 1         │
│ F6 │ time_delta_std       │ Độ lệch chuẩn thời gian  │ thấp      │ cao       │
│ F7 │ gratuitous_arp_count │ Số Gratuitous ARP        │ 0-1       │ 10-50+    │
│ F8 │ packet_rate          │ Tốc độ gói/giây          │ 0.1-2     │ 10-200+   │
└────┴──────────────────────┴──────────────────────────┴───────────┴───────────┘
```

### 7.2 Giải thích chi tiết từng feature

#### F1 — mac_change_count

```
Câu hỏi: IP này có từng xuất hiện với MAC khác trước đây không?

Bình thường:
  t=0s:  192.168.1.1 → AA:BB:CC:11:22:33  (Router thật)
  t=5s:  192.168.1.1 → AA:BB:CC:11:22:33  (vẫn Router)
  t=9s:  192.168.1.1 → AA:BB:CC:11:22:33  (vẫn Router)
  mac_change_count = 0 ✓

Tấn công:
  t=0s:  192.168.1.1 → AA:BB:CC:11:22:33  (Router thật)
  t=1s:  192.168.1.1 → 0C:29:37:DB:EA:E6  (Kali!)
  t=2s:  192.168.1.1 → 0C:29:37:DB:EA:E6  (Kali!)
  t=3s:  192.168.1.1 → 0C:29:37:DB:EA:E6  (Kali!)
  mac_change_count = 1 → ATTACK!
```

#### F2 — arp_reply_rate

```
Công thức: reply_count / (request_count + reply_count)

Bình thường (hỏi rồi trả lời):
  [Req][Rep][Req][Rep][Req][Rep]
  reply_rate = 3/6 = 0.5 ✓

Tấn công (Kali flood reply không cần hỏi):
  [Rep][Rep][Rep][Rep][Rep][Rep][Rep][Rep]
  reply_rate = 8/8 = 1.0 ← Bất thường!

Biểu đồ:
  0.0    0.3    0.5    0.7    1.0
  │──────┤──────┤──────┤──────│
         Normal        Suspicious → Attack
```

#### F3 — unsolicited_reply_count

```
Theo dõi: Request nào đã gửi ra? Reply nào đến mà không có Request?

Bình thường:
  Req(id=1) gửi đi → Rep(id=1) nhận về = Matched ✓
  unsolicited_count = 0

Tấn công:
  Kali gửi: Rep "192.168.1.1 is at MAC_KALI"
  Không có Req nào trước đó!
  unsolicited_count += 1
  
  Sau 10 giây: unsolicited_count = 78 ← Rõ ràng là tấn công!
```

#### F4 — unique_mac_per_ip

```
Đếm: Mỗi IP xuất hiện với bao nhiêu MAC khác nhau?

Bình thường:
  192.168.1.1  → {AA:BB:CC:11:22:33}          → unique_mac = 1 ✓
  192.168.1.100→ {DD:EE:FF:44:55:66}          → unique_mac = 1 ✓

Tấn công:
  192.168.1.1  → {AA:BB:CC:11:22:33,          → unique_mac = 2 ← Alert!
                  0C:29:37:DB:EA:E6}
                   Router thật  Kali
```

#### F5 — ip_mac_conflict_flag

```
Hệ thống lưu "bảng tin cậy" từ lần đầu gặp IP:

  Lần đầu gặp 192.168.1.1:
  bảng_tin_cay["192.168.1.1"] = "AA:BB:CC:11:22:33"

  Lần sau:
  Gói ARP: 192.168.1.1 → MAC = "0C:29:37:DB:EA:E6"
  So sánh:  "0C:29:37:DB:EA:E6" ≠ "AA:BB:CC:11:22:33"
  ip_mac_conflict_flag = 1  ← ATTACK!

  0 = không có xung đột (bình thường)
  1 = có xung đột (tấn công!)
```

#### F6 — time_delta_std (Độ lệch chuẩn)

```
Đo sự đều đặn trong thời gian giữa các gói ARP.

Bình thường (gói rải đều):
  Gói 1: t=0.0s
  Gói 2: t=2.1s  → delta = 2.1s
  Gói 3: t=4.3s  → delta = 2.2s
  Gói 4: t=6.2s  → delta = 1.9s
  std([2.1, 2.2, 1.9]) = 0.15  (thấp, đều đặn) ✓

Tấn công (Kali flood xen kẽ traffic thật):
  Gói 1: t=0.000s
  Gói 2: t=0.001s → delta = 0.001s (Kali gửi liên tiếp)
  Gói 3: t=0.002s → delta = 0.001s
  Gói 4: t=2.100s → delta = 2.098s (gói bình thường)
  std([0.001, 0.001, 2.098]) = 1.21  (cao, bất thường!) ✗
```

#### F7 — gratuitous_arp_count

```
Gratuitous ARP: Sender IP = Target IP (tự gửi về chính mình)

Dùng hợp lệ:
  - Máy mới bật → thông báo IP/MAC của mình
  - IP thay đổi → cập nhật cache cho cả mạng
  Tần suất: 0-1 lần khi boot

Dùng để tấn công:
  Kali liên tục gửi:
  Sender: 192.168.1.1, MAC_KALI
  Target: 192.168.1.1, MAC_KALI (chính nó)
  → Cập nhật cache toàn mạng: "gateway = MAC_KALI"
  
  gratuitous_count = 50/10s ← Bất thường!
```

#### F8 — packet_rate

```
Công thức: tổng_gói / 10 giây

Bình thường:
  10 giây: 3-5 gói ARP (thưa thớt)
  packet_rate = 0.5 gói/giây ✓

Tấn công:
  10 giây: Kali gửi 2000 gói
  packet_rate = 200 gói/giây ← Flood!

Dùng thêm để tính ngưỡng động:
  Mạng bận → packet_rate cao
  → Tăng ngưỡng phát hiện
  → Tránh báo nhầm khi mạng có nhiều traffic hợp lệ
```

### 7.3 So sánh trực quan Normal vs Attack

```
Features khi NORMAL:           Features khi ATTACK:
─────────────────────────      ─────────────────────────
F1 mac_change:   0             F1 mac_change:   8
F2 reply_rate:   0.35          F2 reply_rate:   0.85
F3 unsolicited:  0             F3 unsolicited:  78
F4 unique_mac:   1             F4 unique_mac:   2
F5 conflict:     0             F5 conflict:     1
F6 time_std:     0.12          F6 time_std:     2.34
F7 gratuitous:   0             F7 gratuitous:   45
F8 pkt_rate:     0.4           F8 pkt_rate:     200

Radar Chart (0=trung tâm, xa=cao):

NORMAL:                        ATTACK:
    F1                             F1
    /\                             /\
F8 /  \ F2                    F8 /  \ F2
  │  · │                        │●●●●│
F7 \  / F3                    F7 \  / F3
    \/                             \/
    F4-F5-F6                       F4-F5-F6

(nhỏ = bình thường)            (lớn = bất thường)
```

---

## 8. 4 Models AI

### 8.1 Tổng quan

```
┌─────────────────────────────────────────────────────────────────┐
│                      4 MODELS AI                               │
├─────────────────┬────────────────────────────────────────────────┤
│ Model           │ Loại học           │ Train trên         │      │
├─────────────────┼────────────────────┼────────────────────┤      │
│ Rule-Based      │ Luật cứng          │ Không cần train    │      │
│ Isolation Forest│ Unsupervised       │ Chỉ NORMAL data    │      │
│ Random Forest   │ Supervised         │ NORMAL + ATTACK    │      │
│ Autoencoder     │ Unsupervised (NN)  │ Chỉ NORMAL data    │      │
└─────────────────┴────────────────────┴────────────────────┘      │
```

### 8.2 Model 1 — Rule-Based

```
NGUYÊN LÝ: Kiểm tra từng luật, đếm luật vi phạm

6 Luật kiểm tra:
┌───┬─────────────────────────────────────────────────────┐
│ 1 │ mac_change_count > threshold_mac_change ?           │
│ 2 │ arp_reply_rate > threshold_reply_rate ?             │
│ 3 │ unsolicited_reply > threshold_unsolicited ?         │
│ 4 │ unique_mac_per_ip > threshold_unique_mac ?          │
│ 5 │ ip_mac_conflict_flag == 1 ?                         │
│ 6 │ gratuitous_arp_count > threshold_gratuitous ?       │
└───┴─────────────────────────────────────────────────────┘

Tính điểm:
  Mỗi luật vi phạm → score += 1/6
  score = số_luật_vi_phạm / 6

  0/6 = 0.000 → NORMAL
  1/6 = 0.167 → hơi nghi
  3/6 = 0.500 → ATTACK
  6/6 = 1.000 → ATTACK rõ ràng

NGƯỠNG ĐỘNG (điểm đặc biệt của hệ thống):
─────────────────────────────────────────────────────────
Vấn đề: Mạng bận → nhiều gói ARP hợp lệ → báo nhầm

  Ví dụ: reply_rate threshold = 0.4
  Mạng bình thường: reply_rate = 0.5 → vi phạm! (báo nhầm)
  
Giải pháp:
  load_factor = F8_hiện_tại / F8_max_đã_thấy
  threshold = base × (1 + load_factor × dynamic_scale)

  Mạng rảnh (F8=1): threshold = 0.4 × (1 + 0) = 0.4
  Mạng bận (F8=200): threshold = 0.4 × (1 + 1) = 0.8
  → Phải cao hơn mới báo → ít báo nhầm hơn

rule_config.json:
{
  "dynamic_scale": 1.0,
  "base_thresholds": {
    "mac_change": 1,
    "unsolicited": 2,
    "unique_mac": 2,
    "gratuitous": 2,
    "reply_rate": 0.4
  }
}
```

### 8.3 Model 2 — Isolation Forest

```
NGUYÊN LÝ: Điểm bất thường dễ bị "cô lập" hơn điểm bình thường

Ý tưởng trực quan:
─────────────────────────────────────────────────────────
Dữ liệu NORMAL (dày đặc):        Dữ liệu ATTACK (lẻ loi):
●●●●●●●●●●                            ○
●●●●●●●●●●      Cắt ngẫu nhiên →
●●●●●●●●●●      Cần nhiều lần cắt     Chỉ 2-3 lần cắt
●●●●●●●●●●      mới cô lập được       là cô lập được!

Xây dựng cây:
         [F2 < 0.6?]
        /           \
  [F3 < 10?]      [F8 < 5?]       ← ATTACK bị cô lập
   /      \        /      \            ở lá sớm
 ...      ...    ...    ○(attack)
                         depth=3!

Normal data: depth trung bình = 8-10
Attack data: depth trung bình = 2-4

anomaly_score = f(average_depth)
Nếu score > threshold → ATTACK

TRAIN: Chỉ dùng NORMAL data
  → Học "hình dạng" của traffic bình thường
  → Bất kỳ thứ gì khác xa = bất thường

PREDICT:
  → Input: [F1, F2, F3, F4, F5, F6, F7, F8]
  → Output: 1 (normal) hoặc -1 (anomaly = attack)
```

### 8.4 Model 3 — Random Forest

```
BƯỚC 1: Decision Tree (Cây quyết định)
─────────────────────────────────────────────────────────

Một cây quyết định đơn giản:

                    [F5_conflict == 1?]
                   /                  \
                 Yes                   No
               ATTACK              [F2_rate > 0.4?]
                                  /              \
                                Yes               No
                          [F3_unsol > 2?]       NORMAL
                          /            \
                        Yes             No
                      ATTACK          NORMAL


BƯỚC 2: Random Forest = 100 cây
─────────────────────────────────────────────────────────

  Input: [F1=8, F2=0.85, F3=78, F4=2, F5=1, F6=2.3, F7=45, F8=200]

  Tree 1:  → ATTACK
  Tree 2:  → ATTACK
  Tree 3:  → NORMAL  (cây này bị lỗi hoặc threshold khác)
  Tree 4:  → ATTACK
  ...
  Tree 100: → ATTACK

  Vote: 95 ATTACK, 5 NORMAL
  Kết quả: ATTACK (chiếm đa số)
  Score: 0.95 (95% cây vote attack)

Tại sao dùng 100 cây thay vì 1?
  1 cây: Dễ overfit (học thuộc dữ liệu train, test thì sai)
  100 cây mỗi cây dùng subset ngẫu nhiên:
  → Mỗi cây có góc nhìn khác nhau
  → Kết hợp lại chính xác hơn nhiều

Feature Importance (Random Forest tự tính):
  F5_conflict:   ████████████████ 35%  (quan trọng nhất)
  F3_unsolicited:████████████     27%
  F2_reply_rate: ████████         18%
  F4_unique_mac: █████            12%
  ...others...   ███               8%
```

### 8.5 Model 4 — Autoencoder (NumPy)

```
KIẾN TRÚC MẠNG NƠRON:
─────────────────────────────────────────────────────────

Input    Encoder              Bottleneck  Decoder              Output
Layer                                                          Layer
  │                                                              │
[8]─►[16]─►[8]─►──────────[4]──────────►─[8]─►[16]─►[8]
  │    │    │                  │           │    │    │    │
  8    16   8    (nén dần)     4  (nén nhất)   8   16   8
neurons   neurons            neurons         neurons    neurons

Activation: ReLU (ẩn), Sigmoid (output)
Không dùng TensorFlow/PyTorch — tự code bằng NumPy thuần!

NGUYÊN LÝ HOẠT ĐỘNG:
─────────────────────────────────────────────────────────

TRAIN (chỉ dùng NORMAL data):
  Input:  [0.0, 0.35, 0.0, 1.0, 0.0, 0.12, 0.0, 0.4]  (normal)
  Target: [0.0, 0.35, 0.0, 1.0, 0.0, 0.12, 0.0, 0.4]  (chính nó!)
  
  Model học: "Đây là cách nén và tái tạo traffic bình thường"
  
  Sau train: reconstruction_error ≈ 0.001 (rất nhỏ)
  threshold = mean_error + 2 × std_error = 0.05 (ví dụ)

PREDICT với NORMAL:
  Input:  [0.0, 0.35, 0.0, 1.0, 0.0, 0.12, 0.0, 0.4]
  Output: [0.0, 0.34, 0.0, 1.0, 0.0, 0.11, 0.0, 0.4]
  Error = 0.002 < threshold 0.05 → NORMAL ✓

PREDICT với ATTACK:
  Input:  [8.0, 0.85, 78.0, 2.0, 1.0, 2.34, 45.0, 200.0]
  Output: [0.0, 0.35,  0.0, 1.0, 0.0, 0.12,  0.0,   0.4]
  (Model tái tạo về "dạng bình thường" vì chưa thấy attack)
  Error = 3.72 >> threshold 0.05 → ATTACK ✗

TRỰC QUAN:
  
  Reconstruction Error
        │
   3.72 │                                    ★ Attack
        │
        │
   0.05 │─────────────────── threshold ───────────────
        │
   0.002│  ● Normal
        │
        └────────────────────────────────────────────
```

---

## 9. Ensemble Voting

### 9.1 Tại sao cần Ensemble?

```
Mỗi model có điểm mạnh/yếu khác nhau:

┌──────────────────┬──────────────────────────┬──────────────────────────┐
│ Model            │ Mạnh                     │ Yếu                      │
├──────────────────┼──────────────────────────┼──────────────────────────┤
│ Rule-Based       │ Giải thích được, nhanh   │ Cần chỉnh ngưỡng thủ công│
│ Isolation Forest │ Không cần nhãn           │ Có thể bỏ sót attack tinh│
│ Random Forest    │ Chính xác, ổn định       │ Cần data có nhãn         │
│ Autoencoder      │ Phát hiện anomaly tinh   │ Khó tune threshold        │
└──────────────────┴──────────────────────────┴──────────────────────────┘

→ Kết hợp cả 4: bù đắp điểm yếu cho nhau!
```

### 9.2 Luật Ensemble

```
LUẬT ENSEMBLE:
─────────────────────────────────────────────────────────
Điều kiện 1: ≥ 3/4 models vote ATTACK
         VÀ
Điều kiện 2: Rule-Based PHẢI vote ATTACK

Chỉ khi CẢ HAI điều kiện đều đúng → ENSEMBLE: ATTACK


CÁC TRƯỜNG HỢP:

Case 1 — 4/4 votes, Rule=ATTACK:
  Rule=ATTACK  RF=ATTACK  IF=ATTACK  AE=ATTACK
  3/4? ✓ (4/4)   Rule=ATTACK? ✓
  → ENSEMBLE: 🔴 ATTACK (4/4 votes)

Case 2 — 3/4 votes, Rule=ATTACK:
  Rule=ATTACK  RF=ATTACK  IF=NORMAL  AE=ATTACK
  3/4? ✓ (3/4)   Rule=ATTACK? ✓
  → ENSEMBLE: 🔴 ATTACK (3/4 votes)

Case 3 — 3/4 votes nhưng Rule=NORMAL (VETO!):
  Rule=NORMAL  RF=ATTACK  IF=ATTACK  AE=ATTACK
  3/4? ✓ (3/4)   Rule=ATTACK? ✗ (Rule nói NORMAL)
  → ENSEMBLE: 🟢 NORMAL  (Rule veto)

Case 4 — 2/4 votes:
  Rule=ATTACK  RF=ATTACK  IF=NORMAL  AE=NORMAL
  3/4? ✗ (chỉ 2/4)
  → ENSEMBLE: 🟢 NORMAL

Tại sao Rule là "veto"?
  Rule kiểm tra điều kiện rõ ràng nhất:
  MAC conflict, unsolicited reply count
  Nếu Rule không thấy dấu hiệu → nhiều khả năng AI đang FP
```

### 9.3 Sơ đồ quyết định Ensemble

```
                    ┌─────────────────┐
                    │  8 Features     │
                    │  [F1..F8]       │
                    └────────┬────────┘
                             │
              ┌──────────────┼──────────────────┐
              │              │                  │              │
              ▼              ▼                  ▼              ▼
        ┌──────────┐  ┌──────────┐      ┌──────────┐  ┌──────────┐
        │Rule-Based│  │  Random  │      │Isolation │  │Auto-     │
        │          │  │  Forest  │      │  Forest  │  │encoder   │
        └────┬─────┘  └────┬─────┘      └────┬─────┘  └────┬─────┘
             │             │                  │              │
             ▼             ▼                  ▼              ▼
           ATTACK        ATTACK            NORMAL          ATTACK
           (score        (score            (score          (score
           =0.500)       =1.000)           =0.539)         =0.979)
             │             │                  │              │
             └─────────────┼──────────────────┘──────────────┘
                           │
                           ▼
                  ┌─────────────────┐
                  │ ENSEMBLE LOGIC  │
                  │ Votes: 3/4 ✓    │
                  │ Rule=ATTACK ✓   │
                  └────────┬────────┘
                           │
                           ▼
                  🔴 ENSEMBLE: ATTACK
                     (3/4 votes)
```

---

## 10. Đánh giá hiệu suất

### 10.1 Confusion Matrix — Ma trận nhầm lẫn

```
                      GIÁ TRỊ THỰC TẾ
                   ┌──────────┬──────────┐
                   │  NORMAL  │  ATTACK  │
            ┌──────┼──────────┼──────────┤
  DỰ ĐOÁN  │NORMAL│    TN    │    FN    │
            │      │ True Neg │ False Neg│
            │      │ Đúng:    │ Sai:     │
            │      │ Normal   │ Bỏ sót   │
            │      │ là Normal│ Attack!  │
            ├──────┼──────────┼──────────┤
            │ATTACK│    FP    │    TP    │
            │      │ False Pos│ True Pos │
            │      │ Sai:     │ Đúng:    │
            │      │ Báo nhầm │ Phát hiện│
            │      │ Normal!  │ Attack   │
            └──────┴──────────┴──────────┘

TN = True Negative  = Bình thường, dự đoán đúng là bình thường ✓
TP = True Positive  = Tấn công, dự đoán đúng là tấn công ✓
FP = False Positive = Bình thường nhưng dự đoán là tấn công ✗ (báo nhầm)
FN = False Negative = Tấn công nhưng dự đoán là bình thường ✗ (bỏ sót)
```

### 10.2 Các chỉ số đánh giá

```
PRECISION (Độ chính xác):
  Precision = TP / (TP + FP)

  "Trong số LẦN BÁO ĐỘNG, bao nhiêu % là đúng?"

  Precision = 1.0: Không bao giờ báo nhầm (hoàn hảo)
  Precision = 0.5: Cứ 2 lần báo thì 1 lần sai

  Precision thấp → Nhiều False Alarm → Admin mệt mỏi

─────────────────────────────────────────────────────────

RECALL (Độ nhạy):
  Recall = TP / (TP + FN)

  "Trong số TẤN CÔNG THẬT, phát hiện được bao nhiêu %?"

  Recall = 1.0: Không bỏ sót tấn công nào (hoàn hảo)
  Recall = 0.8: Cứ 10 cuộc tấn công thì bỏ sót 2

  Recall thấp → Bỏ sót tấn công → Nguy hiểm!

─────────────────────────────────────────────────────────

F1-SCORE (Cân bằng):
  F1 = 2 × (Precision × Recall) / (Precision + Recall)

  Khi một bên cao, một bên thấp → F1 vẫn thấp
  Chỉ F1 cao khi CẢ HAI đều cao

─────────────────────────────────────────────────────────

FAR — False Alarm Rate (Tỉ lệ báo nhầm):
  FAR = FP / (FP + TN)

  "Trong traffic bình thường, bao nhiêu % bị báo nhầm?"

  FAR = 0.0: Không bao giờ báo nhầm (lý tưởng)
  FAR = 0.1: 10% traffic bình thường bị coi là tấn công

─────────────────────────────────────────────────────────

DETECTION LATENCY (Độ trễ phát hiện):
  Latency = Thời điểm phát hiện − Thời điểm gói đầu tiên đến

  Đơn vị: milliseconds (ms)
  
  Latency = 5000ms: Phát hiện sau 5 giây
  Latency thấp → Phản ứng nhanh → Thiệt hại ít hơn

  Tại sao project này ~5000ms?
  Window 10s → Phát hiện ở giữa window ≈ 5s
```

### 10.3 ROC Curve

```
ROC Curve — So sánh model không phụ thuộc ngưỡng:

  True Positive Rate (Recall)
  1.0 │●●●●●●●●●●●─────────
      │●●●●●●●●●●/
      │●●●●●●●●/
  0.8 │●●●●●●●/          ← RF (AUC=0.99)
      │●●●●●●/
      │●●●●●/            ← AE (AUC=0.97)
  0.6 │●●●●/
      │●●●/              ← IF (AUC=0.92)
      │●●/
  0.4 │●/
      │/   ← đường ngẫu nhiên
  0.2 │  (AUC=0.5)
      │
  0.0 └──────────────────────────────
     0.0  0.2  0.4  0.6  0.8  1.0
              False Positive Rate

AUC (Area Under Curve):
  1.0 = Hoàn hảo
  0.5 = Đoán mò (tung đồng xu)
  > 0.9 = Model tốt
```

### 10.4 6 Biểu đồ được tạo ra

```
python src/evaluate_models.py --csv data/arp_features_merged.csv

Tạo ra:
┌────────────────────────────────────────────────────────────┐
│ charts/                                                    │
│   ├── chart_roc_curves.png          So sánh ROC 4 models  │
│   ├── chart_confusion_matrices.png  Ma trận nhầm lẫn      │
│   ├── chart_feature_importance.png  Feature quan trọng nhất│
│   ├── chart_latency_boxplot.png     Phân phối latency      │
│   ├── chart_mac_timeline.png        Timeline Normal/Attack │
│   └── chart_metrics_comparison.png So sánh P/R/F1/FAR     │
└────────────────────────────────────────────────────────────┘
```

---

## 11. Dashboard & Giao diện

### 11.1 Dashboard Streamlit

```
Chạy:
  Terminal 1: python src/pipeline_v2.py --mode replay ...
  Terminal 2: python -m streamlit run src/dashboard.py

Trình duyệt: http://localhost:8501

┌──────────────────────────────────────────────────────────────┐
│         ARP SPOOFING DETECTION DASHBOARD         🟢 Live     │
├──────────────────────────────────────────────────────────────┤
│                                                              │
│  📊 THỐNG KÊ TỔNG QUAN                                      │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐    │
│  │ Windows  │  │  Alerts  │  │    TP    │  │Precision │    │
│  │   35     │  │    2     │  │    2     │  │  1.000   │    │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘    │
│                                                              │
│  🔴 RECENT ALERTS                                            │
│  ┌────────────────────────────────────────────────────────┐  │
│  │ 10:25:30 │ ATTACK │ RF=1.00 │ AE=1.00 │ 3/4 votes    │  │
│  │ 10:29:27 │ ATTACK │ RF=1.00 │ AE=1.00 │ 3/4 votes    │  │
│  └────────────────────────────────────────────────────────┘  │
│                                                              │
│  🌐 BẢNG IP–MAC LIVE                    🟢 Live             │
│  ┌─────────────────┬───────────────────┬───────────────┐    │
│  │ IP Address      │ MAC Address       │ Status        │    │
│  ├─────────────────┼───────────────────┼───────────────┤    │
│  │ 🔴 192.168.1.1  │ 0c:29:37:db:ea:e6 │ ⚠️ SPOOFED    │    │
│  │ ✅ 192.168.1.100│ dd:ee:ff:11:22:33 │ Normal        │    │
│  └─────────────────┴───────────────────┴───────────────┘    │
└──────────────────────────────────────────────────────────────┘

Tự động refresh mỗi 2 giây
```

### 11.2 Atomic File Write — Ghi file an toàn

```
Vấn đề: Dashboard đọc file TRONG KHI pipeline đang ghi
        → Đọc được file chưa đầy → crash hoặc hiển thị sai

Giải pháp — Atomic Write:
  Bước 1: Ghi vào file TẠM (ipmac_state.tmp)
  Bước 2: os.replace(tmp, target)  ← Atomic! Không thể bị interrupt

  Tại sao os.replace() an toàn?
  → Hệ điều hành đảm bảo: hoặc rename xong hoàn toàn, hoặc không
  → Dashboard không bao giờ đọc được file nửa chừng

Code:
  tmp_path = target_path + ".tmp"
  with open(tmp_path, "w") as f:
      json.dump(data, f)
  os.replace(tmp_path, target_path)  # Atomic rename
```

---

## 12. Môi trường Lab thực tế

### 12.1 Sơ đồ mạng Lab

```
┌────────────────────────────────────────────────────────────┐
│                  MÔI TRƯỜNG LAB (Host-only)                │
│                                                            │
│  ┌─────────────────────────────────────────────────────┐  │
│  │                VMware Workstation                   │  │
│  │                                                     │  │
│  │  ┌──────────────────┐    VMnet1    ┌─────────────┐  │  │
│  │  │  Kali Linux VM   │◄────────────►│ Windows Host│  │  │
│  │  │  192.168.1.50    │  Host-only   │ 192.168.1.200│  │  │
│  │  │  [arpspoof]      │   network    │ [Pipeline]   │  │  │
│  │  └──────────────────┘             └─────────────┘  │  │
│  │                                           │         │  │
│  │                                  VMware   │         │  │
│  │                                  Virtual  │         │  │
│  │                                  Gateway  │         │  │
│  │                               192.168.1.1 │         │  │
│  │                                           │         │  │
│  └───────────────────────────────────────────┘         │  │
│                                                         │  │
│  Windows thật (VMware host) có Internet riêng           │  │
│  → Tấn công trong VMnet1 không ảnh hưởng Internet       │  │
└────────────────────────────────────────────────────────────┘
```

### 12.2 Host-only vs Bridged

```
┌────────────────────────────────────────────────────────────┐
│                  SO SÁNH 2 CHẾ ĐỘ MẠNG                   │
├─────────────────────────┬──────────────────────────────────┤
│    HOST-ONLY (VMnet1)   │       BRIDGED (VMnet0)           │
├─────────────────────────┼──────────────────────────────────┤
│                         │                                  │
│  Windows ←──VMnet1──► Kali  Windows ←──LAN thật──► Kali  │
│              │                            │                │
│         Gateway ảo                   Router thật           │
│         (VMware)                      (192.168.x.1)        │
│                         │                                  │
│ ✅ Mạng riêng biệt      │ ⚠️  Cùng mạng LAN thật          │
│ ✅ Không ảnh hưởng net  │ ⚠️  Có thể ảnh hưởng router     │
│ ✅ An toàn để lab        │ ⚠️  Nguy hiểm hơn               │
│ ✅ Khuyến nghị dùng     │ ❌  Không dùng khi test           │
└─────────────────────────┴──────────────────────────────────┘
```

### 12.3 Quy trình test Live

```
BƯỚC 1: Khởi động Pipeline Windows (Admin)
─────────────────────────────────────────────────────────
python src\pipeline_v2.py --mode live \
  --iface "VMware Network Adapter VMnet1" \
  --models models \
  --log logs\live_log.jsonl \
  --step 5

Kết quả:
[SNIFFER] Đang lắng nghe trên VMware Network Adapter VMnet1...
[W0001] NORMAL  Rule=0.00 RF=0.13 ...


BƯỚC 2: (30 giây sau) Kali tấn công
─────────────────────────────────────────────────────────
Terminal Kali:
  echo 1 | sudo tee /proc/sys/net/ipv4/ip_forward
  sudo arpspoof -i eth0 -t 192.168.1.200 192.168.1.1


BƯỚC 3: Windows phát hiện
─────────────────────────────────────────────────────────
[W0004] NORMAL  Rule=0.00 RF=0.13 ...   ← Trước tấn công
[W0005] NORMAL  Rule=0.00 RF=0.13 ...
                                         ← Kali bắt đầu
🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨
🚨 ARP SPOOFING DETECTED! [16:52:14]
🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨
  Rule-Based  : ATTACK ⚠  score=0.500
  RandomForest: ATTACK ⚠  score=0.820
  Isol.Forest : ATTACK ⚠  score=0.539
  Autoencoder : ATTACK ⚠  score=0.979
  ──────────────────────────────────────
  ENSEMBLE    : 🔴 ATTACK  (4/4 votes)
  Latency     : 5330.3 ms ← thời gian phát hiện lần đầu
  Features    : F2=0.73 F3=0 F8=1.4pkt/s


BƯỚC 4: Dừng tấn công → Windows trở về NORMAL
─────────────────────────────────────────────────────────
Kali: Ctrl+C
  ^CCleaning up and re-arping targets...  ← Kali tự cleanup
  
Windows (sau ~10-15 giây):
[W0009] NORMAL  Rule=0.00 RF=0.13 ...   ← Bình thường lại
```

---

## 13. Cấu trúc thư mục project

```
ARP-Spoofing-Detection/
│
├── src/                          ← CODE CHÍNH
│   ├── pipeline_v2.py            ← Pipeline 3-thread chính
│   ├── train_models.py           ← Train 4 models
│   ├── evaluate_models.py        ← Đánh giá + 6 biểu đồ
│   └── dashboard.py              ← Giao diện Streamlit
│
├── tools/                        ← Scripts tiện ích
│   ├── feature_extractor.py      ← Trích xuất features từ pcap
│   ├── alert_logger.py           ← Ghi log cảnh báo
│   ├── arp_ipmac_table.py        ← Quản lý bảng IP-MAC
│   ├── generate_dataset.py       ← Tạo dataset mẫu
│   ├── pcap_extractor.py         ← Đọc file pcap
│   └── log_to_csv.py             ← Chuyển log → CSV
│
├── models/                       ← MODELS ĐÃ TRAIN
│   ├── model_random_forest.pkl   ← Random Forest (scikit-learn)
│   ├── model_isolation_forest.pkl← Isolation Forest
│   ├── model_autoencoder.json    ← Weights Autoencoder (NumPy)
│   ├── scaler.pkl                ← StandardScaler (chuẩn hóa)
│   └── rule_config.json          ← Ngưỡng Rule-Based
│
├── data/                         ← DỮ LIỆU
│   ├── arp_features_merged.csv   ← 656 windows × 8 features
│   ├── arp_features.csv          ← 213 windows có timestamp
│   ├── collected_normal.csv      ← Traffic bình thường (lab)
│   └── collected_attack.csv      ← Traffic tấn công (lab)
│
├── charts/                       ← 6 BIỂU ĐỒ
│   ├── chart_roc_curves.png
│   ├── chart_confusion_matrices.png
│   ├── chart_feature_importance.png
│   ├── chart_latency_boxplot.png
│   ├── chart_mac_timeline.png
│   └── chart_metrics_comparison.png
│
├── results/
│   └── evaluation_results.csv    ← Metrics 5 models (bảng số)
│
├── logs/                         ← LOG (tự sinh khi chạy)
│   ├── replay_log.jsonl          ← Log replay mode
│   ├── live_log.jsonl            ← Log live mode
│   └── ipmac_state.json          ← Trạng thái IP-MAC (cho Dashboard)
│
├── docs/
│   ├── bao_cao.md                ← Báo cáo đề tài
│   └── huong_dan_toan_bo.md      ← File này
│
├── requirements.txt              ← Thư viện cần cài
└── README.md                     ← Hướng dẫn sử dụng nhanh
```

---

## 14. Luồng chạy từng file

### 14.1 train_models.py

```
python src/train_models.py --csv data/arp_features_merged.csv

LUỒNG XỬ LÝ:
─────────────────────────────────────────────────────────────

  arp_features_merged.csv (656 rows × 9 cols)
         │
         ▼
  Đọc CSV → Tách X (8 features) và y (label)
         │
         ▼
  Train/Test split: 80% train, 20% test
         │
         ├──────────────────────────────────────────────────┐
         ▼                                                  ▼
  StandardScaler                                    Lọc chỉ NORMAL
  fit trên X_train                                  X_train_normal
  → scaler.pkl                                            │
         │                                                  │
         ▼                                                  ▼
  Transform X_train, X_test                    ┌────────────┴────────────┐
  (chuẩn hóa về mean=0, std=1)                ▼                         ▼
         │                              Isolation Forest           Autoencoder
         │                              fit(X_normal)              fit(X_normal)
         ├──────────────────────┐       → iso_forest.pkl           → autoencoder.json
         ▼                      ▼
  Random Forest          Rule-Based
  fit(X_train, y_train)  Tính thống kê
  → rf.pkl               → rule_config.json

  In kết quả train:
  ✅ scaler.pkl
  ✅ model_random_forest.pkl
  ✅ model_isolation_forest.pkl
  ✅ model_autoencoder.json (layers=6, threshold=0.1084)
  ✅ rule_config.json
```

### 14.2 evaluate_models.py

```
python src/evaluate_models.py --csv data/arp_features_merged.csv

LUỒNG XỬ LÝ:
─────────────────────────────────────────────────────────────

  arp_features_merged.csv
         │
         ▼
  Load models (scaler, RF, IF, AE, Rule)
         │
         ▼
  Predict toàn bộ dataset với 4 models
         │
         ├── Tính Precision, Recall, F1, FAR cho từng model
         ├── Tính Detection Latency
         ├── Vẽ ROC Curves           → chart_roc_curves.png
         ├── Vẽ Confusion Matrices   → chart_confusion_matrices.png
         ├── Vẽ Feature Importance   → chart_feature_importance.png
         ├── Vẽ Latency Boxplot      → chart_latency_boxplot.png
         ├── Vẽ MAC Timeline         → chart_mac_timeline.png
         ├── Vẽ Metrics Comparison   → chart_metrics_comparison.png
         └── Xuất bảng số            → results/evaluation_results.csv
```

### 14.3 pipeline_v2.py

```
python src/pipeline_v2.py --mode replay --csv data/arp_dataset_raw.csv ...
python src/pipeline_v2.py --mode live --iface "VMnet1" ...

LUỒNG XỬ LÝ CHI TIẾT:
─────────────────────────────────────────────────────────────

  main()
    │
    ├── Load models từ models/
    │     scaler, RF, IF, AE, Rule
    │
    ├── Khởi tạo Queue:
    │     packet_queue = Queue(1000)
    │     feature_queue = Queue(100)
    │
    ├── Khởi động 3 Thread:
    │     t1 = Thread(target=thread_sniffer)    → start()
    │     t2 = Thread(target=thread_state_updater) → start()
    │     t3 = Thread(target=thread_classifier) → start()
    │
    └── Chờ Ctrl+C → join() 3 threads → In tổng kết


thread_sniffer():
  │
  ├── [live mode]  scapy.sniff(iface, filter="arp", prn=callback)
  ├── [replay mode] đọc CSV từng dòng, sleep để simulate thời gian
  │
  └── Với mỗi gói ARP:
        pkt = FeatureWindow(timestamp, src_ip, src_mac, dst_ip, opcode)
        packet_queue.put(pkt)


thread_state_updater():
  │
  ├── Duy trì cửa sổ 10 giây hiện tại
  ├── Duy trì bảng ip_macs_seen: {ip → set(macs)}
  │
  ├── Vòng lặp:
  │     pkt = packet_queue.get(timeout=1)
  │     Cập nhật ip_macs_seen, last_seen
  │     Thêm pkt vào window hiện tại
  │
  │     Nếu window đã đủ 10s:
  │       Tính 8 features từ window
  │       feature_queue.put(feature_vector)
  │       Bắt đầu window mới
  │
  └── Mỗi 2 giây: Ghi ipmac_state.json → Dashboard đọc


thread_classifier():
  │
  ├── Vòng lặp:
  │     fw = feature_queue.get(timeout=1)
  │
  │     [live mode] Kiểm tra tuổi: if age > 15s → bỏ qua
  │     [replay mode] Bỏ qua kiểm tra tuổi
  │
  │     Chuẩn hóa: X = scaler.transform(fw.features)
  │
  │     Chạy 4 models:
  │       rule_pred  = rule_based.predict(fw.features)
  │       rf_pred    = rf.predict(X)
  │       if_pred    = iso_forest.predict(X)
  │       ae_pred    = autoencoder.predict(X)
  │
  │     Ensemble:
  │       votes = [rule, rf, if, ae].count(ATTACK)
  │       if votes >= 3 AND rule == ATTACK:
  │           ensemble = ATTACK
  │           Ghi log
  │           In cảnh báo đỏ
  │       else:
  │           ensemble = NORMAL
  │           In status xanh
  │
  └── Tính latency:
        [replay] latency = fw.timestamp - first_packet_time
        [live]   latency = time.now() - first_packet_time
```

---

## 15. Câu hỏi thường gặp

### Q: Tại sao Precision=0 trong Live mode?

```
Vấn đề: Pipeline không biết window nào là attack thật

Trong live mode, pipeline không có "ground truth label"
→ Nó mặc định coi tất cả là NORMAL
→ Khi alert fire → so sánh với NORMAL → tính là FP

Thực tế: Hệ thống phát hiện ĐÚNG (Kali đang tấn công)
         Nhưng tracking metric bị sai vì thiếu ground truth

Giải pháp: Dùng evaluate_models.py với CSV có nhãn
           để tính Precision/Recall chính xác
```

### Q: Tại sao phát hiện sau 5-10 giây chứ không phải ngay lập tức?

```
Lý do: Sliding window 10 giây

Hệ thống cần đợi đủ 10 giây để:
1. Thu thập đủ gói ARP để tính thống kê
2. Tính 8 features có ý nghĩa
3. Phân loại

Nếu window ngắn hơn (VD: 1 giây):
→ Ít gói tin → features không ổn định → nhiều FP

Trade-off: Window dài hơn → chính xác hơn nhưng chậm hơn
```

### Q: Tại sao Isolation Forest train chỉ trên NORMAL data?

```
Isolation Forest là thuật toán Unsupervised Anomaly Detection

Ý tưởng: "Học hình dạng của traffic bình thường
           Bất kỳ thứ gì khác xa = bất thường"

Ưu điểm:
✓ Phát hiện được attack CHƯA TỪNG THẤY
✓ Không cần thu thập dữ liệu attack để train
✓ Phù hợp khi attack data khan hiếm

Nhược điểm:
✗ Có thể bỏ sót attack tinh vi (gần giống normal)
✗ Ngưỡng khó tune chính xác
```

### Q: Autoencoder khác Isolation Forest thế nào?

```
Đều là Unsupervised, đều train trên NORMAL:

Isolation Forest:
  - Dùng cây quyết định ngẫu nhiên
  - Đo độ "lẻ loi" của điểm dữ liệu
  - Không học cấu trúc dữ liệu

Autoencoder (Neural Network):
  - Học cách "nén và tái tạo" traffic bình thường
  - Đo lỗi tái tạo (reconstruction error)
  - Học cấu trúc sâu hơn (non-linear patterns)
  - Có thể phát hiện pattern tinh vi hơn IF
```

### Q: Scaler (StandardScaler) làm gì?

```
Vấn đề: 8 features có đơn vị và tầm giá trị khác nhau

  F3 unsolicited: 0 đến 100  (rất lớn)
  F5 conflict:    0 hoặc 1   (rất nhỏ)
  F8 packet_rate: 0 đến 200  (rất lớn)

Nếu không chuẩn hóa:
  Model bị "dominate" bởi F8 (số lớn)
  F5 (0-1) bị bỏ qua → kết quả sai

StandardScaler chuẩn hóa:
  X_scaled = (X - mean) / std

  Sau đó: Tất cả features có mean=0, std=1
  → Model đánh giá đều nhau
  → Chính xác hơn
```

### Q: Npcap là gì? Tại sao cần?

```
Npcap là driver cấp hệ điều hành cho phép đọc raw network packet.

Trên Windows, Python không thể đọc gói tin mạng trực tiếp.
Cần Npcap làm "cầu nối":

  Python/Scapy
      │
      ▼
    Npcap                 ← Driver cấp kernel
      │
      ▼
  Card mạng (NIC)
      │
      ▼
  Raw ARP packets

Không có Npcap:
  Scapy.sniff() → Error: "No such device"
  Pipeline không chạy được Live mode
```

### Q: arpspoof gửi cleanup khi Ctrl+C là gì?

```
Khi Ctrl+C trên Kali:
  ^CCleaning up and re-arping targets...

arpspoof tự động gửi ARP Reply ĐÚng:
  "192.168.1.1 is at MAC_GATEWAY_THẬT"

Mục đích: Khôi phục ARP cache của nạn nhân
          Tránh nạn nhân bị "mồ côi" mạng
          Hành động "lịch sự" của tool

Kết quả: Pipeline Windows thấy thêm vài gói reply
         → Có thể vẫn báo ATTACK thêm 1 window nữa
         → Sau đó trở về NORMAL khi không còn gói giả
```

### Q: Dynamic threshold hoạt động thế nào?

```
VẤN ĐỀ:
  Mạng bình thường có nhiều ARP traffic (F8 cao)
  → Ngưỡng cố định → báo nhầm nhiều

VÍ DỤ:
  Văn phòng 200 máy: 500 ARP/phút (bình thường!)
  Ngưỡng cố định reply_rate=0.4
  → Báo nhầm liên tục → Admin tắt hệ thống

GIẢI PHÁP — Ngưỡng tự điều chỉnh theo tải:

  load_factor = packet_rate_hiện_tại / max_packet_rate_đã_thấy

  Mạng nhàn rỗi (F8=1pkt/s):
    load_factor = 1/200 = 0.005
    threshold_reply = 0.4 × (1 + 0.005) ≈ 0.4  (ngưỡng thấp, nhạy)

  Mạng bận (F8=200pkt/s):
    load_factor = 200/200 = 1.0
    threshold_reply = 0.4 × (1 + 1.0) = 0.8  (ngưỡng cao, ít FP)

KẾT QUẢ:
  Mạng bận: Cần reply_rate > 0.8 mới báo → ít FP
  Mạng rảnh: Chỉ cần > 0.4 là báo → nhạy hơn
```

---

## Tóm tắt toàn bộ project

```
┌─────────────────────────────────────────────────────────────────┐
│                   TỔNG KẾT DỰ ÁN                               │
│                                                                 │
│  VẤN ĐỀ:  ARP không có xác thực → Kali gửi Reply giả          │
│           → Windows bị MITM → Mất dữ liệu                     │
│                                                                 │
│  GIẢI PHÁP: Hệ thống AI 3 thread                               │
│    Thread 1: Scapy sniff ARP packets 24/7                      │
│    Thread 2: Sliding window 10s → 8 features                   │
│    Thread 3: 4 Models → Ensemble vote → Alert                  │
│                                                                 │
│  4 MODELS:                                                      │
│    1. Rule-Based      → 6 luật + ngưỡng động                   │
│    2. Isolation Forest→ Anomaly detection (không giám sát)     │
│    3. Random Forest   → 100 cây (có giám sát)                  │
│    4. Autoencoder     → Neural Network tái tạo (không giám sát)│
│                                                                 │
│  KẾT QUẢ LAB:                                                   │
│    Precision = 1.000 (không báo nhầm)                          │
│    Recall    = 1.000 (không bỏ sót)                            │
│    Latency   ~ 5000ms (phát hiện trong 5 giây)                 │
│    Ensemble  = 4/4 votes khi Kali tấn công                     │
│                                                                 │
│  ĐÁP ỨNG YÊU CẦU ĐỀ:                                          │
│    ✅ Phân tích gói ARP (opcode, IP, MAC)                       │
│    ✅ Bảng IP-MAC theo thời gian                                │
│    ✅ 8 features trích xuất                                     │
│    ✅ Đa luồng 3 thread                                         │
│    ✅ So sánh 4 models                                          │
│    ✅ Precision/Recall/FAR/Latency                              │
│    ✅ Ngưỡng động theo tải mạng                                 │
│    ✅ Lab thực + log + biểu đồ                                  │
└─────────────────────────────────────────────────────────────────┘
```

---

*Tài liệu được tạo tự động từ project ARP Spoofing Detection*
*Ngày: 13/06/2026*
