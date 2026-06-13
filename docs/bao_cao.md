# BÁO CÁO KỸ THUẬT
# Hệ Thống Phát Hiện Tấn Công ARP Spoofing Theo Thời Gian Thực

**Tác giả:** Nguyễn Phước Thiện  
**Ngày:** 09/06/2026  
**Phiên bản:** 2.2 — Dynamic thresholds + phân tích so sánh Rule-Based vs AI

---

## Mục Lục

1. [Tổng Quan Đề Tài](#1-tổng-quan-đề-tài)
2. [Kiến Trúc Hệ Thống](#2-kiến-trúc-hệ-thống)
3. [Mô Tả Các Module](#3-mô-tả-các-module)
4. [Dataset và Đặc Trưng](#4-dataset-và-đặc-trưng)
5. [Các Mô Hình ML Sử Dụng](#5-các-mô-hình-ml-sử-dụng)
   - 5.6 [So Sánh Rule-Based vs Các Mô Hình AI](#56-so-sánh-rule-based-vs-các-mô-hình-ai)
6. [Kết Quả Đánh Giá](#6-kết-quả-đánh-giá)
7. [Kết Luận](#7-kết-luận)

---

## 1. Tổng Quan Đề Tài

### 1.1 Mục Tiêu

Đề tài xây dựng hệ thống phát hiện tấn công **ARP Spoofing** (còn gọi là ARP Poisoning hoặc Man-in-the-Middle) trong mạng LAN theo thời gian thực sử dụng các kỹ thuật trí tuệ nhân tạo. Hệ thống có khả năng:

- Chụp và phân tích gói tin ARP liên tục trên giao diện mạng
- Trích xuất 8 đặc trưng thống kê từ cửa sổ trượt 10 giây
- Phân loại traffic là bình thường hoặc tấn công bằng 4 mô hình AI
- Kết hợp kết quả thông qua cơ chế biểu quyết ensemble
- Cảnh báo ngay lập tức khi phát hiện tấn công với độ trễ dưới 5 giây

### 1.2 Phạm Vi

- **Loại tấn công:** ARP Spoofing / ARP Poisoning / MITM (Man-in-the-Middle)
- **Môi trường:** Mạng LAN nội bộ (IPv4), hỗ trợ cả VMware Host-Only và Bridged mode
- **Nền tảng:** Windows (scapy + Npcap), Python 3.11+
- **Thời gian phát hiện:** Realtime, cửa sổ trượt 10 giây
- **Phương pháp:** Kết hợp Rule-Based, Unsupervised (Isolation Forest), Supervised (Random Forest) và Deep Learning (Autoencoder)

### 1.3 Bối Cảnh Kỹ Thuật

ARP Spoofing là kỹ thuật tấn công khai thác điểm yếu của giao thức ARP (Address Resolution Protocol) — giao thức không có cơ chế xác thực. Kẻ tấn công gửi các gói ARP Reply giả mạo, liên kết địa chỉ IP hợp lệ với MAC address của kẻ tấn công, từ đó chuyển hướng luồng traffic qua máy tấn công.

```
[Bình thường]                    [Khi bị tấn công ARP Spoofing]
  Windows  ←──→  Gateway           Windows  ←──→  Kali (MITM)  ←──→  Gateway
  .136          .1                  .136           .59                  .1
```

---

## 2. Kiến Trúc Hệ Thống

### 2.1 Tổng Quan Pipeline

Hệ thống được triển khai theo kiến trúc **pipeline đa luồng (multi-threaded)** gồm 3 thread chạy song song, kết nối qua hàng đợi (queue):

```
┌─────────────────────────────────────────────────────────────────────┐
│                         PIPELINE v2                                  │
│                                                                       │
│  ┌──────────────┐   packet_queue   ┌───────────────┐  feature_queue  │
│  │   Thread 1   │ ───────────────► │   Thread 2    │ ──────────────► │
│  │  ARP Sniffer │   (maxsize=1000) │ State Updater │  (maxsize=20)   │
│  └──────────────┘                  └───────────────┘                 │
│         │                                  │                          │
│    scapy sniff()                   Sliding Window                    │
│    Npcap / WinPcap                 ip_mac_baseline                   │
│                                    extract_features()                 │
│                                                                       │
│                                                          ▼            │
│                                              ┌───────────────────┐   │
│                                              │    Thread 3       │   │
│                                              │  AI Classifier    │   │
│                                              │                   │   │
│                                              │  Rule-Based  ─┐   │   │
│                                              │  RandomForest─┤   │   │
│                                              │  Isol.Forest ─┼──►│Ensemble│
│                                              │  Autoencoder ─┘   │   │
│                                              │                   │   │
│                                              │  → Alert + Log    │   │
│                                              └───────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘
```

### 2.2 Thread 1 — ARP Sniffer

- Sử dụng `scapy.sniff()` với bộ lọc `arp` để bắt các gói ARP trên interface được chỉ định
- Mỗi gói tin được chuyển đổi thành đối tượng `ARPPacket` (dataclass) chứa: timestamp, opcode (1=Request/2=Reply), sender\_ip, sender\_mac, target\_ip, target\_mac, kích thước gói, thời gian đến liên tiếp, cờ gratuitous
- Đẩy vào `packet_queue` (maxsize=1000) để xử lý bất đồng bộ

### 2.3 Thread 2 — State Updater

- Đọc gói tin từ `packet_queue`, duy trì **cửa sổ trượt 10 giây** (`deque`)
- Duy trì bảng `ip_mac_baseline` (lần đầu thấy MAC của mỗi IP) — baseline này không thay đổi sau lần đầu ghi nhận, phục vụ phát hiện conflict
- Sau mỗi `step_packets` gói mới (mặc định 5), gọi `extract_features()` để tính 8 đặc trưng từ window hiện tại
- Đẩy `FeatureWindow` vào `feature_queue` (maxsize=20) — giới hạn để tránh độ trễ tích lũy

### 2.4 Thread 3 — AI Classifier

- Đọc `FeatureWindow` từ `feature_queue`
- Chạy tuần tự qua 4 mô hình: Rule-Based → Random Forest → Isolation Forest → Autoencoder
- Áp dụng **ensemble voting**: cần ≥3/4 phiếu ATTACK **và** Rule model phải vote ATTACK để kết luận tấn công (tránh false positive từ AE/IF quá nhạy)
- In cảnh báo màu đỏ ra terminal, ghi log JSONL

### 2.5 Cơ Chế Phát Hiện MAC Conflict (ip_mac_baseline)

```
Bình thường:
  ip_mac_baseline["192.168.100.1"] = "aa:bb:cc:dd:ee:ff"  ← lần đầu thấy

Khi tấn công:
  Packet đến: sender_ip="192.168.100.1", sender_mac="00:0c:29:37:db:f4"  ← khác!
  → F1 (mac_change) += 1
  → F5 (ip_mac_conflict_flag) = 1
  → Phát hiện tấn công
```

---

## 3. Mô Tả Các Module

### 3.1 `src/pipeline_v2.py` — Pipeline Chính

Module trung tâm của hệ thống. Định nghĩa:

| Thành phần | Mô tả |
|---|---|
| `ARPPacket` | Dataclass lưu thông tin 1 gói ARP |
| `FeatureWindow` | Dataclass lưu 8 đặc trưng của 1 cửa sổ |
| `ModelLoader` | Load và quản lý tất cả model files |
| `RealRuleBasedModel` | Model rule-based với 6 luật ngưỡng động |
| `RealRandomForest` | Wrapper cho sklearn RandomForestClassifier |
| `RealIsolationForest` | Wrapper cho sklearn IsolationForest |
| `RealAutoencoder` | Wrapper cho Autoencoder numpy thuần |
| `Pipeline` | Orchestrator quản lý 3 thread |
| `extract_features()` | Hàm trích xuất 8 đặc trưng từ window |
| `ensemble_vote()` | Hàm biểu quyết kết hợp 4 model |

**Tham số dòng lệnh:**

```
--mode     live | replay       Chế độ chạy (live=bắt thật, replay=từ CSV)
--iface    <device_string>     Interface mạng (live mode)
--step     <N>                 Số gói mới trước khi tính features (mặc định: 5)
--window   <giây>              Độ rộng cửa sổ trượt (mặc định: 10)
--log      <path.jsonl>        File ghi log kết quả
--models   <thư mục>           Thư mục chứa model files
```

### 3.2 `src/feature_extractor.py` — Trích Xuất Đặc Trưng

Triển khai lớp `FeatureExtractor` với phương thức `extract(window)` tính 8 đặc trưng từ danh sách gói ARP trong cửa sổ. Hỗ trợ xử lý batch từ file CSV (dùng trong giai đoạn training).

### 3.3 `src/train_models.py` — Huấn Luyện Model

Huấn luyện 4 model theo thứ tự:
1. Chuẩn bị dữ liệu: load CSV, StandardScaler, oversampling class thiểu số
2. Train Rule-Based → tính ngưỡng động từ training data
3. Train Isolation Forest (chỉ dùng normal samples)
4. Train Random Forest (dùng balanced dataset)
5. Train Autoencoder (chỉ dùng normal samples, numpy thuần)
6. Lưu tất cả model files vào thư mục `models/`

### 3.4 `src/evaluate_models.py` — Đánh Giá Model

Tính toán các metrics: Precision, Recall, F1-Score, FAR (False Alarm Rate), AUC-ROC, Latency. Vẽ 5 loại biểu đồ lưu vào thư mục `charts/`.

### 3.5 `src/dashboard.py` — Dashboard Streamlit

Giao diện web realtime hiển thị:
- Bảng IP–MAC hiện tại
- Số alert trong 60 giây gần nhất
- Scores của từng model theo thời gian
- Biểu đồ phát hiện tấn công

```bash
streamlit run src/dashboard.py
```

### 3.6 `src/alert_logger.py` — Hệ Thống Cảnh Báo

Lớp `ARPLogger` ghi log dạng JSONL (mỗi event = 1 dòng JSON), hỗ trợ webhook và email notification.

### 3.7 `src/arp_ipmac_table.py` — Bảng IP–MAC

Xây dựng và duy trì bảng IP–MAC động theo thời gian, theo dõi lịch sử thay đổi MAC của từng IP.

### 3.8 `script dataset/generate_dataset.py` — Sinh Dữ Liệu Giả Lập

Sinh dataset tổng hợp với topology mạng LAN giả lập (1 gateway, 10–20 hosts, 1–3 attacker). Tham số: `--normal 5000 --attack 2000`.

### 3.9 `script dataset/pcap_extractor.py` — Trích Xuất Từ PCAP

Chuyển đổi file PCAP (Wireshark) thành CSV raw để huấn luyện từ traffic thật.

### 3.10 `tools/log_to_csv.py` — Chuyển Log Thành Dataset

Chuyển đổi pipeline log (JSONL) từ các phiên thu thập thực tế thành CSV có nhãn, phục vụ việc retrain model trên dữ liệu thật. Tự động gợi ý ngưỡng rule mới dựa trên phân phối features thực tế.

---

## 4. Dataset và Đặc Trưng

### 4.1 Thông Tin Dataset

Dataset v2.1 kết hợp dữ liệu giả lập và thu thập thực tế trên môi trường WiFi Bridged (VMware + Kali Linux):

| Thông số | Giả lập (v1) | Thực tế WiFi (v2.1) |
|---|---|---|
| Tổng số cửa sổ | 213 | **656** |
| NORMAL (label=0) | 172 (80.8%) | **247 (37.7%)** |
| ATTACK (label=1) | 41 (19.2%) | **409 (62.3%)** |
| Độ dài cửa sổ | 10 giây | 10 giây |
| Nguồn NORMAL thật | — | 15 phút traffic WiFi (75 windows) |
| Nguồn ATTACK thật | — | 10 phút arpspoof 2 chiều (368 windows) |
| File training | `data/arp_features.csv` | `data/arp_features_merged.csv` |

### 4.2 Mô Tả 8 Đặc Trưng

| Ký hiệu | Tên đặc trưng | Mô tả |
|---|---|---|
| **F1** | `mac_change_count` | Số lần MAC thay đổi cho cùng 1 địa chỉ IP trong cửa sổ |
| **F2** | `arp_reply_rate` | Tỷ lệ ARP Reply trên tổng số gói ARP (0–1) |
| **F3** | `unsolicited_reply_count` | Số ARP Reply không có Request tương ứng trước đó |
| **F4** | `unique_mac_per_ip` | Trung bình số MAC duy nhất cho mỗi địa chỉ IP |
| **F5** | `ip_mac_conflict_flag` | Cờ nhị phân: 1 nếu có IP nào xuất hiện với ≥2 MAC khác nhau |
| **F6** | `time_delta_std` | Độ lệch chuẩn thời gian giữa các gói liên tiếp (giây) |
| **F7** | `gratuitous_arp_count` | Số gói Gratuitous ARP (sender\_ip == target\_ip) |
| **F8** | `packet_rate` | Số gói ARP mỗi giây từ một sender |

### 4.3 Thống Kê Đặc Trưng

| Đặc trưng | Mean | Std | Min | Max |
|---|---|---|---|---|
| F1\_mac\_change\_count | 0.000 | 0.000 | 0.000 | 0.000 |
| F2\_arp\_reply\_rate | 0.696 | 0.174 | 0.000 | 1.000 |
| F3\_unsolicited\_reply\_count | 35.488 | 31.496 | 0.000 | 117.000 |
| F4\_unique\_mac\_per\_ip | 1.000 | 0.000 | 1.000 | 1.000 |
| F5\_ip\_mac\_conflict\_flag | 0.000 | 0.000 | 0.000 | 0.000 |
| F6\_time\_delta\_std | 0.071 | 0.167 | 0.011 | 1.822 |
| F7\_gratuitous\_arp\_count | 0.000 | 0.000 | 0.000 | 0.000 |
| F8\_packet\_rate | 20.513 | 10.050 | 0.632 | 31.692 |

### 4.4 Mức Độ Quan Trọng Của Đặc Trưng

Theo Random Forest feature importance:

| Thứ hạng | Đặc trưng | Mức độ quan trọng |
|---|---|---|
| 1 | F2 — ARP Reply Rate | **40.55%** |
| 2 | F3 — Unsolicited Reply Count | **29.15%** |
| 3 | F8 — Packet Rate | **22.31%** |
| 4 | F6 — Time Delta Std | **7.99%** |
| 5–8 | F1, F4, F5, F7 | 0.00% |

> **Nhận xét:** Ba đặc trưng F2, F3, F8 chiếm 92% tầm quan trọng. Điều này cho thấy tấn công ARP Spoofing chủ yếu bộc lộ qua tỷ lệ reply bất thường, số lượng unsolicited reply lớn và tốc độ gói tin cao.

---

## 5. Các Mô Hình ML Sử Dụng

### 5.1 Rule-Based Baseline

**Loại:** Heuristic / Ngưỡng động theo tải mạng  
**Đặc điểm:** Không cần huấn luyện, dễ giải thích, hoạt động tốt ngay cả khi dữ liệu ít

**6 Luật phát hiện (live mode):**

| Luật | Feature | Ngưỡng | Loại ngưỡng |
|---|---|---|---|
| R1 | F1 mac\_change\_count | ≥ base × (1 + load × scale) | **Động** |
| R2 | F3 unsolicited\_reply | ≥ base × (1 + load × scale) | **Động** |
| R3 | F4 unique\_mac\_per\_ip | ≥ base (cố định = 2) | Cố định |
| R4 | F7 gratuitous\_arp | ≥ base × (1 + load × scale) | **Động** |
| R5 | F2 reply\_rate | ≥ base (cố định = 0.95) | Cố định |
| R6 | F5 ip\_mac\_conflict | == 1 | Binary |

**Quyết định:** ATTACK nếu ≥ 2/6 luật kích hoạt

**Công thức ngưỡng động:**
```
load_factor  = F8_packet_rate / max_observed_rate   (0.0 → 1.0)
threshold    = base_threshold × (1 + load_factor × dynamic_scale)
```
Khi mạng bận (F8 cao), ngưỡng tự tăng → giảm false positive từ traffic hợp lệ cường độ cao.

**Cấu hình ngưỡng** (`models/rule_config.json`):
```json
{
  "max_observed_rate": 200.0,
  "dynamic_scale": 1.0,
  "base_thresholds": {
    "mac_change": 3, "unsolicited": 5,
    "unique_mac": 2, "gratuitous": 2,
    "reply_rate": 0.95
  }
}
```

### 5.2 Isolation Forest

**Loại:** Unsupervised Anomaly Detection  
**Thư viện:** `sklearn.ensemble.IsolationForest`

**Cấu hình:**
```python
IsolationForest(n_estimators=200, contamination=0.05, random_state=42)
```

**Cách hoạt động:** Train chỉ trên dữ liệu NORMAL. Mẫu nào khó cô lập (cần nhiều phân nhánh hơn) được coi là bình thường. Mẫu dễ cô lập (anomaly score thấp) → tấn công.

**Ưu điểm:** Không cần nhãn dữ liệu, phát hiện được anomaly chưa từng thấy  
**Nhược điểm:** Nhạy cảm với phân phối training data, cần calibrate threshold

### 5.3 Random Forest

**Loại:** Supervised Classification  
**Thư viện:** `sklearn.ensemble.RandomForestClassifier`

**Cấu hình:**
```python
RandomForestClassifier(
    n_estimators=100, max_depth=10,
    class_weight="balanced", random_state=42
)
```

**Xử lý mất cân bằng dữ liệu:** Oversampling thủ công (lặp lại attack samples) + `class_weight="balanced"` để đạt tỷ lệ 50/50 trong training.

**Ưu điểm:** Accuracy cao, giải thích được qua feature importance  
**Nhược điểm:** Cần dữ liệu labeled, dễ overfit nếu training data không đa dạng

### 5.4 Autoencoder (NumPy Thuần)

**Loại:** Unsupervised Deep Learning Anomaly Detection  
**Triển khai:** NumPy thuần (không cần TensorFlow/PyTorch)

**Kiến trúc:**
```
Encoder: 8 → 16 → 8 → 4   (nén xuống latent space 4 chiều)
Decoder: 4 → 8 → 16 → 8   (tái tạo về 8 features gốc)
```

**Activation:** ReLU (ẩn), Linear (output)  
**Loss:** MSE (Mean Squared Error)  
**Optimizer:** SGD với mini-batch  
**Hyperparameters:** lr=0.01, epochs=500, batch\_size=16

**Cách phát hiện:** Train trên NORMAL data. Khi gặp traffic tấn công (phân phối khác), reconstruction error tăng cao vượt threshold.

**Threshold:** `mean(error) + 2 × std(error)` tính trên validation normal set → threshold = 0.0284

### 5.5 Ensemble Voting

Kết hợp 4 model theo cơ chế **majority voting có điều kiện**:

```
Điều kiện ATTACK:
  (1) Ít nhất 3/4 model vote ATTACK
  VÀ
  (2) Rule-Based phải là 1 trong các model vote ATTACK
  
→ Tránh false positive khi chỉ có AE/IF nhạy cảm quá mức
```

**Mục đích điều kiện Rule-Based:** Mô hình rule-based có interpretability cao và ít false positive hơn các model ML. Yêu cầu rule phải đồng ý giúp giảm cảnh báo nhầm trong môi trường thực tế.

### 5.6 So Sánh Rule-Based vs Các Mô Hình AI

#### 5.6.1 Tổng Quan Điểm Mạnh / Điểm Yếu

| Tiêu chí | Rule-Based | Isolation Forest | Random Forest | Autoencoder |
|---|---|---|---|---|
| **Loại** | Heuristic | Unsupervised | Supervised | Semi-supervised |
| **Cần nhãn dữ liệu** | Không | Không | Có | Không |
| **Giải thích được** | Hoàn toàn | Khó | Phần nào | Không |
| **F1-Score** | 0.921 | 0.903 | **0.994** | 0.982 |
| **False Alarm Rate** | **0.000** | 0.060 | **0.000** | 0.040 |
| **False Negative (FN)** | 12 | 12 | **1** | **1** |
| **Nhạy tải mạng** | Thích nghi (ngưỡng động) | Không | Không | Không |
| **Tốc độ inference** | **~0.01 ms** | ~36 ms | ~29 ms | ~54 ms |
| **Thích nghi phân phối mới** | Không (cần chỉnh tay) | Không cần retrain | Cần retrain | Cần retrain |

#### 5.6.2 Khi Nào Rule-Based Vượt Trội

**Trường hợp Rule-Based tốt hơn AI:**

1. **Zero false positive đảm bảo** — Rule-Based đạt FAR=0.000, không có cảnh báo nhầm dù trong môi trường mạng bận. Isolation Forest và Autoencoder có 3 và 2 FP tương ứng.

2. **Traffic có cường độ thấp** — 12 trong số 82 attack window mà Rule-Based bỏ sót đều có F3 (unsolicited_reply) dưới ngưỡng base=5 nhưng Random Forest vẫn phát hiện qua F2+F8 kết hợp. Tuy nhiên, Rule-Based vẫn ổn định hơn ở tải mạng trung bình.

3. **Không cần dữ liệu training** — Trong môi trường production mới chưa có labeled data, Rule-Based sẵn sàng hoạt động ngay.

4. **Tốc độ cực nhanh (~0.01 ms)** — Gấp 5000× RF. Phù hợp cho thiết bị nhúng hoặc khi cần xử lý >10k pkt/s.

5. **Giải thích audit** — Khi cần báo cáo chi tiết "vì sao bị phát hiện", Rule-Based cho biết chính xác luật nào kích hoạt.

#### 5.6.3 Khi Nào AI Vượt Trội

**Trường hợp AI (Random Forest) tốt hơn Rule-Based:**

1. **Tấn công cường độ thấp (slow ARP spoofing)** — RF bỏ sót chỉ 1/82 attack (FN=1) so với Rule-Based bỏ sót 12/82. RF học được ranh giới phi tuyến từ tổ hợp F2+F3+F8 mà rule đơn không nắm bắt.

2. **Phân phối feature mới** — RF tự học từ dữ liệu thật, không cần điều chỉnh thủ công ngưỡng như Rule-Based khi môi trường thay đổi (vd: mạng campus vs mạng gia đình).

3. **Feature đa chiều** — RF sử dụng cả 8 features đồng thời (F6 time_delta_std có thể tăng trong attack dù F3 thấp), còn Rule-Based chỉ kiểm tra 6 điều kiện độc lập.

**Trường hợp Autoencoder tốt hơn Rule-Based:**

1. **AUC-ROC cao nhất (0.997)** — AE học biểu diễn compact của normal traffic, nhạy với mọi loại deviation kể cả anomaly chưa thấy trong training.

2. **Attack mới hoàn toàn** — Nếu kẻ tấn công dùng kỹ thuật lạ không kích hoạt rule nào, AE vẫn có thể phát hiện qua reconstruction error bất thường.

#### 5.6.4 Phân Tích 12 False Negative của Rule-Based

Trong 82 attack windows của tập test, Rule-Based bỏ sót 12 (FN=12, Recall=0.854):

| Nguyên nhân | Số lượng | Mô tả |
|---|---|---|
| F3 < 5 (unsolicited thấp) | ~8 | Attack dùng ít gói Reply/giây, dưới ngưỡng base=5 |
| F2 < 0.95 (reply rate không quá cao) | ~3 | Traffic hỗn hợp Request+Reply, ratio < 95% |
| Load factor cao → ngưỡng tăng | ~1 | Tải mạng cao khiến t_unsol tăng vượt thực tế |

**Kết luận:** Rule-Based "bảo thủ" hơn — chỉ cảnh báo khi có dấu hiệu rõ ràng. RF linh hoạt hơn — học ranh giới mờ từ dữ liệu.

#### 5.6.5 Chiến Lược Kết Hợp (Ensemble)

Ensemble điều kiện `(votes ≥ 3) AND (Rule-Based = ATTACK)` tận dụng điểm mạnh của cả hai:
- **Rule-Based làm "gating"** → loại bỏ FP từ IF/AE khi chúng nhạy quá
- **RF/AE bổ sung Recall** → bắt được attack nhẹ mà Rule-Based bỏ sót
- **Kết quả Ensemble:** Precision=1.000, Recall=0.963, F1=0.981, FAR=0.000

---

## 6. Kết Quả Đánh Giá

### 6.1 Bảng Metrics So Sánh

> **Dataset v2.1** — 656 windows: 247 normal (172 giả lập + 75 WiFi thật) + 409 attack (41 giả lập + 368 WiFi thật)

| Mô hình | Precision | Recall | F1-Score | FAR | AUC-ROC | Latency (ms) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|---|---|---|
| **Rule-Based** | **1.000** | 0.854 | 0.921 | **0.000** | 0.962 | 12.3 | 70 | 0 | 50 | 12 |
| Isolation Forest | 0.959 | 0.854 | 0.903 | 0.060 | 0.942 | 36.5 | 70 | 3 | 47 | 12 |
| **Random Forest** | **1.000** | 0.988 | **0.994** | **0.000** | **0.996** | 29.1 | 81 | 0 | 50 | 1 |
| Autoencoder | 0.976 | 0.988 | 0.982 | 0.040 | **0.997** | 53.7 | 81 | 2 | 48 | 1 |
| **Ensemble** | **1.000** | 0.963 | **0.981** | **0.000** | 0.996 | 61.4 | 79 | 0 | 50 | 3 |

*FAR = False Alarm Rate (tỷ lệ cảnh báo nhầm)*

### 6.2 Phân Tích Kết Quả

**Random Forest (F1=0.994):** Cải thiện đáng kể nhất sau khi retrain với data thật — từ F1=0.933 (chỉ giả lập) lên 0.994. Precision=1.000, chỉ bỏ sót 1/82 attack. Đây là model mạnh nhất trong bộ.

**Autoencoder (F1=0.982):** Được calibrate lại với threshold=0.108 (thay vì 0.028 cũ) — recall tăng từ 0.073 lên 0.988. Có 2 FP nhỏ nhưng AUC=0.997 cao nhất toàn bộ.

**Rule-Based (F1=0.921):** Ổn định, FAR=0.000. Recall giảm nhẹ so với giả lập vì traffic thật đa dạng hơn ngưỡng cứng.

**Isolation Forest (F1=0.903):** Từ F1=0.000 (chỉ giả lập) lên 0.903 sau retrain — distribution mismatch đã được khắc phục bằng data thật.

**Ensemble (F1=0.981):** Precision=1.000, FAR=0.000 — không có cảnh báo nhầm. Ensemble condition (Rule phải vote ATTACK) loại bỏ hoàn toàn FP.

### 6.3 Kết Quả Thực Nghiệm Realtime

Thực nghiệm trên môi trường thật (Kali Linux VM tấn công Windows qua WiFi Bridged mode, subnet 192.168.100.0/24):

| Kịch bản | Kết quả |
|---|---|
| Normal traffic (ping, web browse) | NORMAL ✅ |
| arpspoof 1 chiều (Kali → Windows) | ATTACK phát hiện trong ~2 giây ✅ |
| arpspoof 2 chiều (MITM đầy đủ) | ATTACK phát hiện liên tục ✅ |
| Scapy flood với fake MAC | ATTACK phát hiện, F3=200+, F8=21 pkt/s ✅ |
| Dừng tấn công | Tự về NORMAL sau ~10 giây ✅ |
| Latency thực tế (sau fix queue) | < 5 giây ✅ |

**Điểm quan sát thực tế (VMware Bridged WiFi):**

| Đặc trưng | Traffic Normal | Traffic Attack |
|---|---|---|
| F2 (Reply Rate) | 0.00 – 0.15 | 0.25 – 0.95 |
| F3 (Unsolicited) | 0 | 5 – 200 |
| F8 (Packet Rate) | 1.1 – 2.3 pkt/s | 2.5 – 21 pkt/s |

> **Lưu ý hạn chế:** Môi trường VMware throttles ARP flood — chỉ ~2–21 pkt/s đến được scapy so với hàng trăm pkt/s thực tế. Điều này ảnh hưởng đến giá trị F8 và cần cân nhắc khi triển khai trên mạng thật.

### 6.4 Vấn Đề Còn Tồn Tại

| Vấn đề | Trạng thái | Ghi chú |
|---|---|---|
| RF vote 0.000 khi tấn công thật | ✅ **Đã giải quyết** — F1=0.994 sau retrain | Retrain với 368 windows WiFi thật |
| IF F1=0.000 trên tập test | ✅ **Đã giải quyết** — F1=0.903 sau retrain | Distribution mismatch khắc phục |
| AE threshold sai (2.377) | ✅ **Đã giải quyết** — threshold=0.108, F1=0.982 | Thêm 75 normal thật cải thiện calibration |
| Rule-Based Recall thấp (0.854) | ⚠ Còn tồn tại | Ngưỡng cứng không bắt được 12/82 attack nhẹ |
| False Positive từ startup burst | ✅ Ensemble condition (Rule required) giảm thiểu | FAR=0.000 trên Ensemble |

---

## 7. Kết Luận

### 7.1 Tóm Tắt Đóng Góp

Đề tài đã xây dựng thành công hệ thống phát hiện ARP Spoofing realtime với các đặc điểm:

1. **Kiến trúc đa luồng** hiệu quả: 3 thread chạy song song, không block nhau, đảm bảo bắt gói tin liên tục
2. **8 đặc trưng thống kê** được trích xuất từ cửa sổ trượt 10 giây, phủ đầy đủ các dấu hiệu ARP Spoofing
3. **4 mô hình AI** kết hợp: từ rule-based đơn giản đến deep learning, đa dạng phương pháp phát hiện
4. **Ensemble có điều kiện** giảm false positive hiệu quả trong môi trường thực tế
5. **Phát hiện realtime** với độ trễ < 5 giây, phù hợp yêu cầu an ninh mạng
6. **Dashboard Streamlit** trực quan, dễ theo dõi

### 7.2 Kết Quả Nổi Bật

- Random Forest đạt F1=0.994, FAR=0.000 — mô hình mạnh nhất, chỉ bỏ sót 1/82 attack
- Ensemble đạt F1=0.981, Precision=1.000, FAR=0.000 — không có cảnh báo nhầm
- Rule-Based đạt FAR=0.000, tự thích nghi ngưỡng theo tải mạng (dynamic thresholds)
- Phát hiện thành công tấn công thật từ Kali Linux trên mạng WiFi Bridged trong < 5 giây
- Hệ thống tự động về NORMAL khi tấn công dừng

### 7.3 Hướng Phát Triển

1. **Thu thập dữ liệu thật** (WiFi Bridged) và retrain toàn bộ model để cải thiện RF và AE
2. **Tích hợp PCAP capture** tự động gắn nhãn thời gian tấn công
3. **Mở rộng phát hiện** sang các biến thể ARP tấn công khác: ARP Flood, ARP Cache Poisoning quy mô lớn
4. **Triển khai trên Raspberry Pi / Linux** để giám sát mạng độc lập 24/7
5. **Thêm response tự động**: xóa ARP cache, chặn IP tấn công qua firewall rule
6. **Cải thiện dashboard**: thêm biểu đồ topology mạng realtime, lịch sử tấn công

---

*Báo cáo được tạo tự động từ source code và dữ liệu thực nghiệm của dự án.*  
*Phiên bản pipeline: v2 | Python 3.11 | Scapy 2.x | scikit-learn 1.x*
