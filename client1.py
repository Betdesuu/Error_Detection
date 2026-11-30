# -*- coding: utf-8 -*-
"""
client1.py — İSTEMCİ 1: IoT SENSÖR DÜĞÜMÜ (GÖNDERİCİ)
=====================================================

Grup üyeleri: Betül Tütüncü (2310205016), ...

Görevi (dokümandaki Bölüm 2-A):
    1. Sensör verisini hazırlar (sıcaklık, nem, hava kalitesi, basınç).
       Fiziksel sensör zorunlu değil: sabit bir örnek veri gönderilir veya kullanıcı değerleri elle girer.
    2. Veriyi belirlenen paket biçimine sokar.
    3. Gruba atanan 3 hata tespit yöntemiyle (2B Eşlik, CRC-16, Hamming) kontrol
       bilgisini hesaplar ve hesaplama adımlarını ekranda gösterir.
    4. Veriyi ve üç kontrol bilgisini TEK pakette, TCP üzerinden Sunucuya gönderir.

Çalıştırma sırası: önce client2.py, sonra server.py, en son bu dosya.
    python client1.py
    python client1.py --host 192.168.1.20      (Sunucu başka bilgisayardaysa)
"""

import argparse
import socket


# #############################################################################
# ORTAK AYARLAR VE YARDIMCI FONKSİYONLAR / HATA TESPİT YÖNTEMLERİ
# #############################################################################
# NOT: Aşağıdaki hata tespit fonksiyonları client1.py ve client2.py içinde BİREBİR AYNIDIR.
# Gönderici ile alıcının aynı hesabı yapması şarttır; birinde değişiklik yaparsanız
# diğerinde de aynı değişikliği yapın, yoksa veri bozulmasa bile sonuçlar tutmaz.
#
# Karakter kodlaması hakkında: Sunucu "bit çevirme" yaptığında bir bayt 127'den büyük
# olabilir (örn. 'T' = 0x54 iken en üst bit çevrilince 0xD4 olur). Böyle bir bayt geçerli
# UTF-8 değildir. Bu yüzden "latin-1" kullanıyoruz: latin-1'de 0-255 arasındaki her bayt
# tam bir karaktere karşılık gelir, dönüşüm hiç hata vermez ve bayt değerleri korunur.

# Ayarlar (üç programda da aynı olmalı) -----------------------------------------
ENCODING = "latin-1"     # Metin <-> bayt dönüşümünde kullanılan kodlama (yukarıdaki nota bakın)
SERVER_PORT = 5000       # Sunucunun İstemci 1'i dinlediği port
CLIENT2_PORT = 5001      # İstemci 2'nin Sunucuyu dinlediği port
HOST = "127.0.0.1"       # Aynı bilgisayarda çalışma (localhost). Wireshark'ta "loopback" arayüzü seçilir.


# =============================================================================
# YARDIMCI FONKSİYONLAR
# =============================================================================


def to_bytes(text):
    """Metni bayt dizisine çevirir (latin-1 ile, her karakter = 1 bayt)."""
    return text.encode(ENCODING)


def to_text(data):
    """Bayt dizisini metne çevirir (latin-1 ile, hiçbir zaman hata vermez)."""
    return data.decode(ENCODING)


def byte_to_bits(b):
    """Bir baytı (0-255) 8 karakterlik bit dizisine çevirir. Örn: 84 -> '01010100'."""
    return format(b, "08b")


def show(data):
    """
    Veriyi ekranda güvenle göstermek için kullanılır.
    Yazdırılabilir ASCII karakterler (boşluk ile '~' arası) olduğu gibi gösterilir;
    bit çevirme sonucu oluşmuş görünmez/garip baytlar ise \\xNN şeklinde gösterilir.
    Örn: b'TEMP\\xd4' -> 'TEMP\\xd4'
    """
    if isinstance(data, str):
        data = to_bytes(data)
    out = []
    for b in data:
        if 32 <= b <= 126:
            out.append(chr(b))
        else:
            out.append("\\x%02x" % b)
    return "".join(out)


def parity_bit(bits):
    """
    ÇİFT EŞLİK (even parity) biti hesaplar.
    Bit dizisindeki 1'lerin sayısı çiftse 0, tekse 1 döndürür.
    Böylece "bitler + eşlik biti" içindeki toplam 1 sayısı her zaman çift olur.
    Örn: '01010100' -> üç tane 1 var (tek) -> eşlik biti '1'.
    """
    return str(bits.count("1") % 2)


# =============================================================================
# YÖNTEM 1 — 2B EŞLİK (İKİ BOYUTLU EŞLİK / 2D PARITY)
# =============================================================================
#
# Fikir:
#   Veriyi bir tabloya (matrise) yerleştiririz. Her karakter (8 bit) bir SATIR olur.
#   Böylece n karakterlik veri n satır x 8 sütunluk bir bit matrisi olur.
#
#   - Her satırın sonuna o satırın eşlik biti eklenir  -> n tane SATIR eşlik biti
#   - Her sütunun altına o sütunun eşlik biti eklenir   -> 8 tane SÜTUN eşlik biti
#
#   Kontrol bilgisi şu biçimde gönderilir:  "<satır eşlik bitleri>_<sütun eşlik bitleri>"
#   Örn. 3 karakterlik veri için:           "101_01100101"
#
# Alıcıda:
#   Gelen veriden aynı matris yeniden kurulur, eşlikler yeniden hesaplanır ve
#   gelenlerle karşılaştırılır. Tutmayan satır/sütun varsa veri bozulmuştur.
#
# Neyi yakalar / neyi kaçırır:
#   - Tek bit hatası: hem satır hem sütun eşliği bozulur -> kesin yakalanır.
#   - Karakter ekleme: satır sayısı değişir -> satır eşliği uzunluğu tutmaz -> yakalanır.
#   - 4 bitin bir dikdörtgenin köşelerinde çevrilmesi: her satırda ve her sütunda
#     ikişer bit değişir, eşlikler tutar -> hata KAÇIRILIR. (Raporda açıklanmalı.)


def parity2d_matrix(data):
    """Veriyi bit matrisine çevirir: her bayt bir satır (8 bitlik metin) olur."""
    return [byte_to_bits(b) for b in data]


def parity2d_compute(data):
    """
    Satır ve sütun eşlik bitlerini hesaplar.
    Dönüş: (satir_eslikleri, sutun_eslikleri) — ikisi de '0'/'1' karakterlerinden oluşan metin.
    """
    rows = parity2d_matrix(data)
    # Her satırın eşlik biti: o satırdaki 8 bitin çift eşliği
    row_par = "".join(parity_bit(r) for r in rows)
    # Her sütunun eşlik biti: tüm satırlarda aynı konumdaki (c. sütundaki) bitlerin çift eşliği
    col_par = "".join(parity_bit("".join(r[c] for r in rows)) for c in range(8))
    return row_par, col_par


def parity2d_encode(data):
    """GÖNDERİCİ: Kontrol bilgisini 'satırlar_sütunlar' biçiminde üretir."""
    row_par, col_par = parity2d_compute(data)
    return row_par + "_" + col_par


def parity2d_table(data, row_par=None, col_par=None):
    """
    Hesaplamayı ekranda göstermek için matrisi tablo olarak yazdırılabilir hâle getirir.
    (Ödev, gönderici ve alıcı tarafındaki hesaplama işlemlerinin gösterilmesini istiyor.)
    """
    if row_par is None or col_par is None:
        row_par, col_par = parity2d_compute(data)
    lines = ["      Karakter | Bitler (b7..b0)   | Satır eşliği"]
    lines.append("      ---------+-------------------+-------------")
    for i, b in enumerate(data):
        bits = " ".join(byte_to_bits(b))
        lines.append("      %-8s | %s   |      %s" % ("\'" + show(bytes([b])) + "\'", bits, row_par[i] if i < len(row_par) else "?"))
    lines.append("      ---------+-------------------+-------------")
    lines.append("      Sütun    | %s   |" % " ".join(col_par))
    return "\n".join(lines)


# =============================================================================
# YÖNTEM 2 — CRC-16 (DÖNGÜSEL ARTIKLIK DENETİMİ)
# =============================================================================
#
# Fikir:
#   Verinin tüm bitleri tek bir büyük ikili sayı gibi düşünülür ve sabit bir
#   "üreteç polinomuna" bölünür. Bu bölme normal bölme değil, "modulo-2"
#   bölmedir: çıkarma yerine XOR kullanılır. Bölmeden KALAN değer CRC'dir.
#
# Kullandığımız standart: CRC-16/CCITT-FALSE
#   Polinom   : 0x1021  (x^16 + x^12 + x^5 + 1)
#   Başlangıç : 0xFFFF
#   Bu ayarlarla "123456789" metninin CRC'si 0x29B1 olmalıdır (test için kullanılabilir).
#
# Neyi yakalar:
#   - Tüm tek bit ve iki bit hataları, tek sayıda bit hataları,
#   - 16 bit ve daha kısa tüm patlama (burst) hataları (örn. bir karakterin değişmesi),
#   - Daha uzun / dağınık hataların da ~%99.998'ini.
#   Uzunluk değişirse (karakter ekleme) kalan da değişir -> yakalanır.
#   Sadece TESPİT eder, hatanın yerini bulamaz / düzeltemez.
CRC16_POLY = 0x1021
CRC16_INIT = 0xFFFF


def crc16_compute(data, steps=None):
    """
    CRC-16/CCITT-FALSE değerini bit bit hesaplar.
    steps parametresine bir liste verilirse her baytın işlenmesinden sonraki ara CRC
    değeri bu listeye eklenir (ekranda hesaplama adımlarını göstermek için).
    """
    crc = CRC16_INIT
    for byte in data:
        # Yeni baytı CRC kaydedicisinin üst 8 bitine XOR'la "ekle"
        crc ^= byte << 8
        # Baytın 8 biti için birer bölme adımı yap
        for _ in range(8):
            if crc & 0x8000:
                # En üst bit 1 ise: sola kaydır ve polinomla XOR'la ("bölünebilir" adım)
                crc = ((crc << 1) ^ CRC16_POLY) & 0xFFFF
            else:
                # En üst bit 0 ise: sadece sola kaydır (bu adımda bölüm biti 0)
                crc = (crc << 1) & 0xFFFF
        if steps is not None:
            steps.append((byte, crc))
    return crc


def crc16_encode(data):
    """GÖNDERİCİ: CRC değerini 4 haneli onaltılık (hex) metin olarak üretir. Örn: '87AF'."""
    return "%04X" % crc16_compute(data)


def crc16_steps_text(data):
    """CRC hesaplama adımlarını ekranda göstermek için tablo üretir."""
    steps = []
    crc16_compute(data, steps)
    lines = ["      Başlangıç değeri: 0x%04X, polinom: 0x%04X" % (CRC16_INIT, CRC16_POLY)]
    for i, (byte, crc) in enumerate(steps):
        lines.append("      %2d. bayt %-6s (0x%02X) işlendi -> ara CRC = 0x%04X"
                     % (i + 1, "\'" + show(bytes([byte])) + "\'", byte, crc))
    return "\n".join(lines)


# =============================================================================
# YÖNTEM 3 — HAMMING KODU (SEC-DED: Tek hata düzeltme, çift hata tespiti)
# =============================================================================
#
# Fikir:
#   Her karakter (8 veri biti) ayrı bir blok olarak kodlanır. 12 bitlik bir
#   "kod sözcüğü" oluşturulur; 1'den 12'ye numaralanan konumlardan:
#       - 2'nin kuvveti olan konumlar (1, 2, 4, 8) -> KONTROL (eşlik) bitleri
#       - diğer konumlar (3, 5, 6, 7, 9, 10, 11, 12) -> VERİ bitleri
#   Bu yapıya Hamming(12,8) denir.
#
#   Her kontrol biti, konum numarasında kendi bitini içeren konumları denetler:
#       p1 -> konum numarasında 1 biti olanlar: 1, 3, 5, 7, 9, 11
#       p2 -> 2 biti olanlar                  : 2, 3, 6, 7, 10, 11
#       p4 -> 4 biti olanlar                  : 4, 5, 6, 7, 12
#       p8 -> 8 biti olanlar                  : 8, 9, 10, 11, 12
#
#   Alıcı bu dört kontrolü yeniden yapar. Tutmayan kontrollerin numaraları
#   toplanır; bu toplama SENDROM denir ve hatalı bitin KONUMUNU verir.
#       Örn: p2 ve p4 tutmuyorsa sendrom = 2 + 4 = 6 -> 6. bit bozuk -> çevir, düzelt.
#
# Ek genel eşlik biti (SEC-DED genişletmesi):
#   Temel Hamming(12,8) bir blokta 2 bit bozulursa bunu tek bit hatası sanıp
#   YANLIŞ biti "düzeltir". Bunu ayırt edebilmek için 12 bitin tamamı için bir
#   GENEL eşlik biti (p0) daha ekliyoruz:
#       sendrom = 0, genel eşlik tutuyor   -> hata yok
#       sendrom ≠ 0, genel eşlik tutmuyor  -> TEK bit hatası  -> düzeltilebilir
#       sendrom ≠ 0, genel eşlik tutuyor   -> ÇİFT bit hatası -> tespit edildi, düzeltilemez
#       sendrom = 0, genel eşlik tutmuyor  -> sadece p0 bozulmuş, veri sağlam
#   Not: 3 veya daha fazla bit bozulursa bu ayrım da yanılabilir (tek hata
#   sanılıp yanlış düzeltme yapılabilir). Doküman da "çok bitlik hatalarda
#   düzeltme garantisi yoktur" diyor; bu durumlar raporda açıklanmalı.
#
# Paket içinde gönderim:
#   Veri alanı (DATA) olduğu gibi gönderilir. Kontrol bilgisi olarak her karakter
#   için 5 bit gönderilir: p1 p2 p4 p8 p0. n karakterlik veri için 5n bitlik bir
#   metin oluşur. Alıcı bu bitleri, aldığı veri bitleriyle birleştirip her blok
#   için kod sözcüğünü yeniden kurar.
HAMMING_DATA_POS = [3, 5, 6, 7, 9, 10, 11, 12]   # Veri bitlerinin yerleştiği konumlar (b7..b0 sırasıyla)
HAMMING_PARITY_POS = [1, 2, 4, 8]                # Kontrol bitlerinin konumları
HAMMING_BITS_PER_BLOCK = 5                       # Blok başına gönderilen kontrol biti: p1 p2 p4 p8 p0


def _hamming_parity(code, p):
    """Kod sözcüğünde, konum numarası p bitini içeren TÜM konumların XOR'unu (eşliğini) hesaplar."""
    return sum(code[i] for i in range(1, 13) if i & p) % 2


def hamming_encode_byte(b):
    """
    Tek bir baytı kodlar.
    Dönüş: (kod_sozcugu, kontrol_bitleri)
        kod_sozcugu    -> 13 elemanlı liste; code[1..12] kullanılır (code[0] boş bırakılır,
                          böylece liste indeksi = konum numarası olur)
        kontrol_bitleri -> 'p1p2p4p8p0' biçiminde 5 karakterlik metin
    """
    code = [0] * 13
    # 1) Veri bitlerini (en anlamlı bitten başlayarak) veri konumlarına yerleştir
    for pos, bit in zip(HAMMING_DATA_POS, byte_to_bits(b)):
        code[pos] = int(bit)
    # 2) Her kontrol bitini, denetlediği veri bitlerinin çift eşliği olacak şekilde hesapla.
    #    (Kontrol bitinin kendi konumu şu an 0 olduğu için hesaba etkisi yoktur.)
    for p in HAMMING_PARITY_POS:
        code[p] = _hamming_parity(code, p)
    # 3) Genel eşlik biti: 12 bitin tamamının çift eşliği
    p0 = sum(code[1:13]) % 2
    ctrl = "".join(str(code[p]) for p in HAMMING_PARITY_POS) + str(p0)
    return code, ctrl


def hamming_encode(data):
    """GÖNDERİCİ: Her bayt için 5 kontrol bitini üretir ve hepsini art arda birleştirir."""
    return "".join(hamming_encode_byte(b)[1] for b in data)


def hamming_steps_text(data):
    """Hamming kodlamasını ekranda göstermek için her karakterin kod sözcüğünü tablo hâlinde verir."""
    lines = ["      Kar.   | Veri bitleri | Kod sözcüğü (konum 1..12)   | p1 p2 p4 p8 | p0"]
    lines.append("      -------+--------------+-----------------------------+-------------+---")
    for b in data:
        code, ctrl = hamming_encode_byte(b)
        cw = " ".join(str(code[i]) for i in range(1, 13))
        lines.append("      %-6s | %s     | %s     |  %s  %s  %s  %s  | %s"
                     % ("\'" + show(bytes([b])) + "\'", byte_to_bits(b), cw,
                        ctrl[0], ctrl[1], ctrl[2], ctrl[3], ctrl[4]))
    return "\n".join(lines)


# =============================================================================
# PAKET BİÇİMİ
# =============================================================================
#
# Dokümandaki "birleşik" (combined) paket biçimi kullanılır:
#     SENSOR_ID|DATA|2DPARITY:<...>;CRC16:<....>;HAMMING:<...>\n
#
# - Alanlar '|' ile ayrılır.
# - Üç yöntemin kontrol bilgisi aynı pakette ';' ile ayrılarak gönderilir.
#   Böylece Sunucu veriyi BİR KEZ bozar ve üç yöntem de AYNI bozuk veriyi
#   denetler (adil karşılaştırma).
# - Her paketin sonunda '\n' (yeni satır) vardır. TCP bir "akış" (stream)
#   protokolüdür; mesaj sınırlarını korumaz. İki paket tek seferde gelebilir
#   veya bir paket parça parça gelebilir. Alıcı '\n' görene kadar okuyarak
#   paketleri birbirinden ayırır. Buna ÇERÇEVELEME (framing) denir.


def build_packet(sensor_id, data):
    """GÖNDERİCİ: Veriden üç kontrol bilgisini hesaplar ve paketi (sonunda \\n olmadan) oluşturur."""
    controls = "2DPARITY:%s;CRC16:%s;HAMMING:%s" % (
        parity2d_encode(data), crc16_encode(data), hamming_encode(data))
    return "%s|%s|%s" % (sensor_id, to_text(data), controls)


# #############################################################################
# PROGRAMIN KENDİ KODU
# #############################################################################

SENSOR_ID = "SENSOR01"   # Bu sensör düğümünün kimliği; her pakete eklenir.


# Menüdeki 1. seçenekte gönderilen SABİT sensör verisi.
# Biçim dokümandaki örnekle aynıdır: ANAHTAR=DEĞER çiftleri ';' ile ayrılır.
#     TEMP : Sıcaklık (°C)            = 23.7
#     HUM  : Bağıl nem (%)            = 66
#     AIR  : Hava kalitesi indeksi    = 62
#     PRES : Ortam basıncı (hPa)      = 1040
# Veri her seferinde aynı olduğu için testler tekrarlanabilir: aynı veri, aynı
# kontrol bilgisi (2B Eşlik, CRC, Hamming) ve Sunucuda --seed ile aynı bozmalar.
FIXED_SENSOR_DATA = "TEMP=23.7;HUM=66;AIR=62;PRES=1040"


# Elle giriş için sorulacak alanlar: (anahtar, ekranda gösterilecek soru, zorunlu mu?, tam sayı mı?)
# Sıcaklık, nem ve hava kalitesi zorunludur. Basınç isteğe bağlıdır: boş bırakılırsa
# PRES alanı pakete hiç eklenmez (örn. dokümandaki TEMP=28.5;HUM=65;AIR=42 verisi
# 28.5, 65, 42 girilip basınç boş bırakılarak gönderilebilir).
MANUAL_FIELDS = [
    ("TEMP", "Sıcaklık (°C)",                               True,  False),
    ("HUM",  "Bağıl nem (%)",                               True,  True),
    ("AIR",  "Hava kalitesi indeksi",                       True,  True),
    ("PRES", "Ortam basıncı (hPa) - istemiyorsanız boş bırakın", False, True),
]


def ask_number(label, required, integer):
    """
    Kullanıcıdan TEK bir sayısal değer ister.
    - Zorunlu alan boş bırakılırsa uyarı verilir ve soru tekrar sorulur.
    - Zorunlu olmayan alan boş bırakılırsa None döner (alan pakete eklenmez).
    - Sayı olmayan bir giriş yapılırsa uyarı verilir ve aynı soru tekrar sorulur.
    - Ondalık ayırıcı olarak virgül de kabul edilir (28,5 -> 28.5).
    - integer=True olan alanlarda ondalıklı değer kabul edilmez (nem, hava kalitesi, basınç).
    """
    while True:
        raw = input("    %s: " % label).strip().replace(",", ".")
        if raw == "":
            if not required:
                return None
            print("    Bu değer zorunludur, lütfen bir sayı girin.")
            continue
        try:
            value = int(raw) if integer else float(raw)
        except ValueError:
            print("    Geçersiz değer. Lütfen %s girin." % ("bir tam sayı" if integer else "bir sayı"))
            continue
        return str(value)


def ask_manual_data():
    """
    Sensör verisini alan alan elle alır ve paket biçimine (ANAHTAR=DEĞER;...) çevirir.
    Kullanıcı biçimi ('TEMP=..;HUM=..') bilmek zorunda değildir: her ölçüm ayrı sorulur.
    Örn: 28.5, 65, 42 girilip basınç boş bırakılırsa sonuç 'TEMP=28.5;HUM=65;AIR=42' olur.
    """
    print("  Sensör değerlerini girin:")
    parts = []
    for key, label, required, integer in MANUAL_FIELDS:
        value = ask_number(label, required, integer)
        if value is not None:                 # Boş bırakılan basınç pakete eklenmez
            parts.append("%s=%s" % (key, value))
    return ";".join(parts)


def show_calculations(data):
    """
    Üç yöntemin hesaplama adımlarını ekrana basar.
    (Doküman Bölüm 10: her yöntem için gönderici tarafındaki hesaplamalar gösterilmeli.)
    """
    print("\n  [1] 2B EŞLİK — her karakter bir satır, satır ve sütun çift eşlik bitleri:")
    print(parity2d_table(data))
    print("      => Kontrol bilgisi: %s" % parity2d_encode(data))

    print("\n  [2] CRC-16/CCITT-FALSE — bayt bayt modulo-2 bölme, son kalan = CRC:")
    print(crc16_steps_text(data))
    print("      => Kontrol bilgisi: %s" % crc16_encode(data))

    print("\n  [3] HAMMING (12,8) + genel eşlik (p0) — her karakter için 5 kontrol biti:")
    print(hamming_steps_text(data))
    print("      => Kontrol bilgisi: %s" % hamming_encode(data))


# =============================================================================
# PAKETİ EKRANDA OKUNAKLI GÖSTERME
# =============================================================================

def format_packet(packet):
    """
    Bir paketi ekranda alt alta, okunaklı bloklar hâlinde göstermek için metne çevirir.
    Ağa giden paket DEĞİŞMEZ (yine tek satır, '|' ve ';' ile ayrılmış); bu fonksiyon
    yalnızca terminal çıktısını düzenler. Örnek çıktı:

      Sensör ID : SENSOR01
      Veri      : TEMP=23.7;HUM=66;AIR=62;PRES=1040  (33 bayt)
      2DPARITY  : Satır eşlikleri (33 bit) : 1100110011...
                  Sütun eşlikleri (8 bit)  : 00110000
      CRC16     : 38B5
      HAMMING   : 33 blok x 5 bit (p1 p2 p4 p8 p0) = 165 bit
                   1-8  : 00010 11001 01010 01001 01110 01011 01100 01111
                   9-16 : ...
    """
    # Paketi alanlarına ayır: SENSOR_ID | DATA | KONTROL_BİLGİLERİ
    sensor_id, data, control = packet.rstrip("\r\n").split("|")
    # Kontrol bilgilerini yöntem adına göre sözlüğe çevir: {'2DPARITY': ..., 'CRC16': ..., 'HAMMING': ...}
    controls = dict(item.split(":", 1) for item in control.split(";"))
    raw = to_bytes(data)

    lines = ["  Sensör ID : %s" % sensor_id,
             "  Veri      : %s  (%d bayt)" % (show(raw), len(raw))]

    # 2B Eşlik: '_' işaretinden önce satır eşlikleri, sonra sütun eşlikleri gelir
    row, _, col = controls.get("2DPARITY", "").partition("_")
    lines.append("  2DPARITY  : Satır eşlikleri (%d bit) : %s" % (len(row), row))
    lines.append("              Sütun eşlikleri (%d bit)  : %s" % (len(col), col))

    # CRC-16: 4 haneli onaltılık değer
    lines.append("  CRC16     : %s" % controls.get("CRC16", ""))

    # Hamming: her karakter için 5 bit (p1 p2 p4 p8 p0). Okunabilirlik için 5'erli
    # gruplara ayrılır ve her satırda 8 grup (8 karakterin kontrol bitleri) gösterilir.
    ham = controls.get("HAMMING", "")
    groups = [ham[i:i + 5] for i in range(0, len(ham), 5)]
    lines.append("  HAMMING   : %d blok x 5 bit (p1 p2 p4 p8 p0) = %d bit" % (len(groups), len(ham)))
    for i in range(0, len(groups), 8):
        label = "%d-%d" % (i + 1, min(i + 8, len(groups)))
        lines.append("              %-5s : %s" % (label, " ".join(groups[i:i + 8])))
    return "\n".join(lines)


def main():
    # Komut satırı parametreleri: Sunucunun IP adresi ve portu değiştirilebilir.
    parser = argparse.ArgumentParser(description="İstemci 1 - IoT Sensör Düğümü")
    parser.add_argument("--host", default=HOST, help="Sunucunun IP adresi (varsayılan 127.0.0.1)")
    parser.add_argument("--port", type=int, default=SERVER_PORT, help="Sunucunun portu (varsayılan 5000)")
    args = parser.parse_args()

    # --- TCP bağlantısını kur ---------------------------------------------------
    # AF_INET = IPv4, SOCK_STREAM = TCP. connect() çağrıldığında işletim sistemi
    # TCP Üçlü El Sıkışmayı (SYN -> SYN-ACK -> ACK) yapar. Wireshark'ta bu anda
    # bu üç paket görülür.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((args.host, args.port))
    except ConnectionRefusedError:
        print("Sunucuya bağlanılamadı. Önce client2.py, sonra server.py çalıştırılmalı.")
        return
    print("=" * 70)
    print("İSTEMCİ 1 (IoT Sensör Düğümü) — Sunucuya bağlandı: %s:%d" % (args.host, args.port))
    print("Yerel adres (kaynak IP:port): %s:%d" % sock.getsockname())
    print("=" * 70)

    try:
        while True:
            # --- Menü: veri nasıl üretilecek? ----------------------------------
            print("\n[1] Sabit sensör verisini gönder (%s)" % FIXED_SENSOR_DATA)
            print("[2] Sensör verisini elle gir ve gönder")
            print("[q] Çıkış")
            choice = input("Seçim: ").strip().lower()

            if choice == "q":
                break
            elif choice == "1":
                text = FIXED_SENSOR_DATA
            elif choice == "2":
                text = ask_manual_data()
            else:
                print("Geçersiz seçim.")
                continue

            # Metni bayta çevir: hata tespit yöntemleri bitler/baytlar üzerinde çalışır.
            data = to_bytes(text)
            print("\nÜretilen sensör verisi : %s  (%d bayt = %d bit)" % (text, len(data), len(data) * 8))

            # Hesaplamaları ekranda göster
            show_calculations(data)

            # --- Paketi oluştur ve gönder ----------------------------------------
            # build_packet: SENSOR_ID|DATA|2DPARITY:..;CRC16:..;HAMMING:..
            packet = build_packet(SENSOR_ID, data)
            print("\nGönderilen paket:")
            print(format_packet(packet))

            # Paketin sonuna '\n' eklenir (çerçeveleme). sendall(), verinin tamamı
            # gönderilene kadar bekler. Wireshark'ta bu paket PSH,ACK bayraklı bir
            # TCP segmenti olarak ve içeriği "TCP payload" bölümünde görünür.
            sock.sendall((packet + "\n").encode("latin-1"))
            print("Paket Sunucuya gönderildi (%d bayt)." % (len(packet) + 1))
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        # close(): TCP bağlantısı FIN/ACK paketleriyle kapatılır (Wireshark'ta görülür).
        sock.close()
        print("\nBağlantı kapatıldı.")


if __name__ == "__main__":
    main()