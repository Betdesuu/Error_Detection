# -*- coding: utf-8 -*-
"""
client2.py — İSTEMCİ 2: IoT İZLEME MERKEZİ (ALICI)
==================================================

Grup üyeleri: Betül Tütüncü (2310205016), ...

Görevi (dokümandaki Bölüm 2-C):
    1. Sunucudan gelen paketi TCP üzerinden alır; sensör verisini ve iletilen
       kontrol bilgisini ayrıştırır.
    2. Gruba atanan 3 hata tespit yöntemini (2B Eşlik, CRC-16, Hamming) alınan veri
       üzerinde uygular: her yöntemin kontrol bilgisini ALINAN veriden yeniden
       hesaplar ve gelen kontrol bilgisiyle karşılaştırır.
    3. Her yöntemin sonucunu (DATA OK / DATA CORRUPTED / ERROR DETECTED) ekranda
       karşılaştırmalı bir tablo olarak gösterir.
    4. Hamming için TESPİT ve DÜZELTME sonuçlarını ayrı ayrı gösterir
       (dokümandaki "Not (Hamming Code)").

Bu program bağlantıyı BEKLEYEN taraftır, bu yüzden İLK ÖNCE çalıştırılır:
    python client2.py
"""

import argparse
import csv
import datetime
import os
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


def parity2d_check(data, control):
    """
    ALICI: Gelen veriden 2B eşliği yeniden hesaplar ve gelen kontrol bilgisiyle karşılaştırır.
    Dönüş: sözlük (dict)
        ok      -> True ise veri sağlam (DATA OK), False ise bozuk (DATA CORRUPTED)
        reason  -> Sonucun kısa açıklaması
        calc    -> Alıcının hesapladığı kontrol bilgisi
    """
    try:
        sent_row, sent_col = control.split("_")
    except ValueError:
        return {"ok": False, "reason": "Kontrol bilgisi biçimi hatalı", "calc": ""}

    calc_row, calc_col = parity2d_compute(data)
    calc = calc_row + "_" + calc_col

    # 1) Uzunluk kontrolü: Karakter ekleme yapılmışsa satır sayısı artmıştır.
    #    Satır sayısı tutmuyorsa matrisler karşılaştırılamaz; bu zaten bir hatadır.
    #    (Ödev: uzunluk/çerçeve uyuşmazlığından hata bildirmek geçerli bir tespittir.)
    if len(calc_row) != len(sent_row):
        return {"ok": False,
                "reason": "Satır sayısı uyuşmuyor (gönderilen %d, alınan %d) -> uzunluk/çerçeve hatası"
                          % (len(sent_row), len(calc_row)),
                "calc": calc}

    # 2) Hangi satır ve sütunların eşliği tutmuyor?
    bad_rows = [i for i in range(len(calc_row)) if calc_row[i] != sent_row[i]]
    bad_cols = [c for c in range(8) if calc_col[c] != sent_col[c]]

    if not bad_rows and not bad_cols:
        return {"ok": True, "reason": "Tüm satır ve sütun eşlikleri tutuyor", "calc": calc}

    return {"ok": False,
            "reason": "Hatalı satırlar: %s, hatalı sütunlar: %s"
                      % (bad_rows or "-", ["b%d" % (7 - c) for c in bad_cols] or "-"),
            "calc": calc}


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


def crc16_check(data, control):
    """
    ALICI: Gelen veriden CRC'yi yeniden hesaplar, gelen CRC ile karşılaştırır.
    Eşitse veri sağlam, farklıysa bozuk.
    """
    calc = crc16_encode(data)
    if calc == control.upper():
        return {"ok": True, "reason": "Hesaplanan CRC (%s) = gelen CRC (%s)" % (calc, control), "calc": calc}
    return {"ok": False, "reason": "Hesaplanan CRC (%s) != gelen CRC (%s)" % (calc, control), "calc": calc}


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


def hamming_decode_byte(b, ctrl):
    """
    ALICI: Tek bir bloğu (1 veri baytı + 5 kontrol biti) çözer.
    Dönüş: sözlük
        status    -> 'OK', 'P0' (sadece genel eşlik biti bozuk), 'CORRECTED' (tek hata düzeltildi),
                     'DOUBLE' (çift hata, düzeltilemez), 'UNCORRECTABLE' (geçersiz sendrom)
        syndrome  -> hesaplanan sendrom değeri (0-15)
        error_pos -> düzeltilen bitin kod sözcüğündeki konumu (yoksa None)
        byte      -> (düzeltme yapıldıysa düzeltilmiş) veri baytı
    """
    code = [0] * 13
    # 1) Alınan veri bitlerini ve gelen kontrol bitlerini kod sözcüğüne yerleştir
    for pos, bit in zip(HAMMING_DATA_POS, byte_to_bits(b)):
        code[pos] = int(bit)
    for p, bit in zip(HAMMING_PARITY_POS, ctrl[:4]):
        code[p] = int(bit)
    p0_sent = int(ctrl[4])

    # 2) Sendromu hesapla: her kontrol grubu yeniden denetlenir. Bu kez kontrol biti de
    #    hesaba katıldığı için, grup sağlamsa sonuç 0, bozuksa 1 çıkar.
    syndrome = 0
    for p in HAMMING_PARITY_POS:
        if _hamming_parity(code, p):
            syndrome += p

    # 3) Genel eşlik kontrolü: 12 bit + p0 içindeki 1 sayısı çift olmalı
    overall_ok = (sum(code[1:13]) + p0_sent) % 2 == 0

    # 4) Duruma karar ver
    error_pos = None
    if syndrome == 0 and overall_ok:
        status = "OK"
    elif syndrome == 0 and not overall_ok:
        status = "P0"                          # Veri bitleri sağlam, yalnızca genel eşlik biti farklı
    elif not overall_ok:
        if syndrome <= 12:
            code[syndrome] ^= 1                # Sendromun gösterdiği biti ters çevir -> DÜZELTME
            error_pos = syndrome
            status = "CORRECTED"
        else:
            status = "UNCORRECTABLE"           # 13-15 arası sendrom geçerli bir konum değil
    else:
        status = "DOUBLE"                      # Sendrom ≠ 0 ama genel eşlik tutuyor -> çift bit hatası

    # 5) (Düzeltilmiş olabilecek) kod sözcüğünden veri baytını geri çıkar
    new_bits = "".join(str(code[pos]) for pos in HAMMING_DATA_POS)
    return {"status": status, "syndrome": syndrome, "error_pos": error_pos, "byte": int(new_bits, 2)}


def hamming_check(data, control):
    """
    ALICI: Hamming ile hem TESPİT hem DÜZELTME sonucunu üretir.
    (Doküman, Hamming için tespit ve düzeltme sonuçlarının ayrı raporlanmasını istiyor.)

    Dönüş: sözlük
        ok          -> Tespit sonucu: True = DATA OK, False = ERROR DETECTED
        reason      -> Kısa açıklama
        corrected   -> Düzeltilmiş veri (bayt) ya da düzeltme mümkün değilse None
        correction  -> Düzeltme sonucunun açıklaması
        blocks      -> Her blok için ayrıntılı sonuç listesi
        calc        -> Alınan veriden yeniden hesaplanan kontrol bitleri
    """
    calc = hamming_encode(data)
    n_blocks = len(control) // HAMMING_BITS_PER_BLOCK

    # 1) Uzunluk kontrolü: Karakter ekleme yapıldıysa veri baytı sayısı ile blok sayısı tutmaz.
    #    Hangi baytın fazladan eklendiği bilinemediği için bloklar hizalanamaz -> düzeltme imkânsız.
    if len(control) % HAMMING_BITS_PER_BLOCK != 0 or n_blocks != len(data):
        return {"ok": False,
                "reason": "Blok sayısı uyuşmuyor (gönderilen %d blok, alınan %d bayt) -> uzunluk/çerçeve hatası"
                          % (n_blocks, len(data)),
                "corrected": None,
                "correction": "DÜZELTİLEMEZ (veri uzunluğu değişmiş, bloklar hizalanamıyor)",
                "blocks": [], "calc": calc}

    # 2) Her bloğu ayrı ayrı çöz
    blocks = []
    for i, b in enumerate(data):
        ctrl = control[i * 5:(i + 1) * 5]
        res = hamming_decode_byte(b, ctrl)
        res["index"] = i
        res["received"] = b
        blocks.append(res)

    errors = [r for r in blocks if r["status"] != "OK"]
    if not errors:
        return {"ok": True, "reason": "Tüm blokların sendromu 0", "corrected": bytes(data),
                "correction": "Gerek yok", "blocks": blocks, "calc": calc}

    corrected = bytes(r["byte"] for r in blocks)
    uncorrectable = [r for r in errors if r["status"] in ("DOUBLE", "UNCORRECTABLE")]
    reason = "Hatalı blok sayısı: %d / %d" % (len(errors), len(blocks))

    if uncorrectable:
        return {"ok": False, "reason": reason, "corrected": None,
                "correction": "DÜZELTİLEMEDİ (%d blokta çoklu bit hatası)" % len(uncorrectable),
                "blocks": blocks, "calc": calc}

    n_fixed = sum(1 for r in errors if r["status"] == "CORRECTED")
    return {"ok": False, "reason": reason, "corrected": corrected,
            "correction": "DÜZELTİLDİ (%d blokta tek bit hatası düzeltildi)" % n_fixed,
            "blocks": blocks, "calc": calc}


def hamming_receiver_table(data, control, result):
    """
    ALICI: Hamming kontrolünü HER blok (karakter) için tablo hâlinde gösterir.
    (Doküman Bölüm 10: alıcı tarafındaki hesaplamalar da gösterilmeli.)

    Her satırda:
        Gelen       -> İstemci 1'in gönderdiği kontrol bitleri (p1 p2 p4 p8 | p0)
        Hesaplanan  -> Alınan karakterden İstemci 2'nin yeniden hesapladığı kontrol bitleri
        Sendrom     -> Gelen ile hesaplananın FARKLI olduğu kontrol bitlerinin konum toplamı.
                       Örn. p2 ve p4 farklıysa sendrom = 2 + 4 = 6 -> 6. konumdaki bit bozuk.
                       Sendrom 0 ise o karakterde hata yoktur.
        Durum       -> hamming_decode_byte'ın kararı (hata yok / düzeltildi / düzeltilemez)
    """
    # Veri uzunluğu ile blok sayısı tutmuyorsa (karakter ekleme) bloklar eşleştirilemez.
    if not result["blocks"]:
        return ("      Gelen kontrol bitleri %d blok, alınan veri %d karakter.\n"
                "      Hangi karakterin fazla/eksik olduğu bilinemediği için bloklar eşleştirilemiyor."
                % (len(control) // HAMMING_BITS_PER_BLOCK, len(data)))

    status_tr = {"OK": "hata yok", "P0": "sadece p0 farklı, veri sağlam",
                 "CORRECTED": "TEK bit hatası -> düzeltildi",
                 "DOUBLE": "ÇİFT bit hatası -> düzeltilemez",
                 "UNCORRECTABLE": "geçersiz sendrom -> düzeltilemez"}
    lines = ["      Blok | Kar.    | Veri bitleri | Gelen        | Hesaplanan   | Sendrom    | Durum",
             "           |         |              | p1p2p4p8 p0  | p1p2p4p8 p0  |            |",
             "      -----+---------+--------------+--------------+--------------+------------+------------------"]
    for r in result["blocks"]:
        i, b = r["index"], r["received"]
        sent = control[i * 5:(i + 1) * 5]                 # Gelen 5 kontrol biti
        calc = hamming_encode_byte(b)[1]                  # Alınan karakterden yeniden hesaplanan 5 bit
        # Sendromu açıkça göster: p1, p2, p4, p8 bitlerinden hangileri farklı?
        diffs = [p for p, g, h in zip(HAMMING_PARITY_POS, sent[:4], calc[:4]) if g != h]
        synd = "0" if not diffs else ("%d" % diffs[0] if len(diffs) == 1
                                      else "+".join(str(p) for p in diffs) + "=%d" % sum(diffs))
        lines.append("      %4d | %-7s | %-12s | %-12s | %-12s | %-10s | %s"
                     % (i, "'" + show(bytes([b])) + "'", byte_to_bits(b),
                        sent[:4] + " " + sent[4], calc[:4] + " " + calc[4], synd, status_tr[r["status"]]))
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


def parse_packet(line):
    """
    ALICI / SUNUCU: Gelen paket satırını parçalarına ayırır.
    Dönüş: (sensor_id, data_bayt, kontrol_metni, kontrol_sozlugu)
    Örn kontrol_sozlugu: {'2DPARITY': '101_0110..', 'CRC16': '87AF', 'HAMMING': '0101...'}
    """
    line = line.rstrip("\r\n")
    sensor_id, data, control = line.split("|")
    controls = {}
    for item in control.split(";"):
        name, value = item.split(":", 1)
        controls[name] = value
    return sensor_id, to_bytes(data), control, controls


# #############################################################################
# PROGRAMIN KENDİ KODU
# #############################################################################

RESULTS_FILE = "client2_results.csv"   # Her paketin sonucu buraya da yazılır (rapordaki tablo için)


def status_text(ok, corrupted_word="DATA CORRUPTED"):
    """Tespit sonucunu dokümandaki ifadelere çevirir."""
    return "DATA OK" if ok else corrupted_word


def save_result(row):
    """Sonucu CSV dosyasına ekler; dosya yoksa önce başlık satırını yazar."""
    new_file = not os.path.exists(RESULTS_FILE)
    with open(RESULTS_FILE, "a", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["Zaman", "Sensör ID", "Alınan veri", "2B Eşlik", "CRC-16",
                        "Hamming tespit", "Hamming düzeltme", "Düzeltilmiş veri"])
        w.writerow(row)


def process_packet(line):
    """Tek bir paketi işler: ayrıştır -> 3 yöntemle denetle -> sonuçları göster ve kaydet."""
    # --- 1) Paketi ayrıştır ------------------------------------------------------------
    sensor_id, data, control, controls = parse_packet(line)

    print("\n" + "=" * 70)
    print("Alınan paket:")
    print(format_packet(line))

    # --- 2) Üç yöntemle denetle ----------------------------------------------------------
    # Her check fonksiyonu kontrol bilgisini alınan veriden YENİDEN hesaplar ve gelenle karşılaştırır.
    r2d = parity2d_check(data, controls.get("2DPARITY", ""))
    rcrc = crc16_check(data, controls.get("CRC16", ""))
    rham = hamming_check(data, controls.get("HAMMING", ""))

    # --- 3) Alıcı tarafındaki hesaplama ayrıntıları ----------------------------------------
    # (Doküman Bölüm 10: alıcı tarafındaki hesaplamalar da gösterilmeli.)
    print("\n  [1] 2B EŞLİK — alınan veriden yeniden kurulan matris:")
    print(parity2d_table(data))
    print("      Gelen      : %s" % controls.get("2DPARITY", ""))
    print("      Hesaplanan : %s" % r2d["calc"])
    print("      Sonuç      : %s" % r2d["reason"])

    print("\n  [2] CRC-16 — alınan veriden bayt bayt yeniden hesaplanan CRC:")
    print(crc16_steps_text(data))
    print("      Gelen      : %s" % controls.get("CRC16", ""))
    print("      Hesaplanan : %s" % rcrc["calc"])
    print("      Sonuç      : %s" % rcrc["reason"])

    print("\n  [3] HAMMING — her blok (karakter) için sendrom hesabı:")
    print(hamming_receiver_table(data, controls.get("HAMMING", ""), rham))
    print("      Sonuç      : %s" % rham["reason"])

    # --- 4) Karşılaştırmalı sonuç tablosu --------------------------------------------------
    ham_detect = status_text(rham["ok"], "ERROR DETECTED")
    print("\n  | Hata Tespit Yöntemi | Durum          |")
    print("  |---------------------|----------------|")
    print("  | 2B Eşlik (2D Parity)| %-14s |" % status_text(r2d["ok"]))
    print("  | CRC-16              | %-14s |" % status_text(rcrc["ok"]))
    print("  | Hamming Kodu        | %-14s |" % ham_detect)

    # --- 5) Hamming düzeltme sonucu (tespitten AYRI) ---------------------------------------
    print("\n  Hamming düzeltme sonucu : %s" % rham["correction"])
    corrected_str = ""
    if rham["corrected"] is not None and not rham["ok"]:
        corrected_str = show(rham["corrected"])
        print("  Düzeltilmiş veri        : %s" % corrected_str)
        # Ek bilgi: Düzeltilmiş veri gerçekten orijinal mi? İstemci 2 orijinal veriyi
        # bilmez; ama düzeltilmiş verinin CRC'si gelen CRC ile tutuyorsa düzeltmenin
        # doğru olduğu çok yüksek olasılıkla doğrulanmış olur.
        verified = crc16_encode(rham["corrected"]) == controls.get("CRC16", "").upper()
        print("  CRC ile doğrulama       : %s" % (
            "EVET - düzeltilmiş veri orijinalle aynı" if verified
            else "HAYIR - yanlış düzeltme (veri hâlâ bozuk)"))
        if not verified:
            rham["correction"] = "YANLIŞ DÜZELTME (" + rham["correction"] + ")"

    # --- 6) Sonucu dosyaya kaydet ----------------------------------------------------------
    save_result([datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), sensor_id, show(data),
                 status_text(r2d["ok"]), status_text(rcrc["ok"]), ham_detect,
                 rham["correction"], corrected_str])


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
    parser = argparse.ArgumentParser(description="İstemci 2 - IoT İzleme Merkezi")
    parser.add_argument("--port", type=int, default=CLIENT2_PORT, help="Dinlenecek port (varsayılan 5001)")
    args = parser.parse_args()

    # --- Sunucunun bağlanacağı dinleme soketini aç -----------------------------------------
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.port))
    srv.listen(1)
    print("=" * 70)
    print("İSTEMCİ 2 (IoT İzleme Merkezi) — port %d dinleniyor, Sunucu bekleniyor..." % args.port)
    print("=" * 70)

    try:
        while True:
            conn, addr = srv.accept()
            print("Sunucu bağlandı: %s:%d" % addr)
            # '\n' ile biten her satır bir pakettir (çerçeveleme). latin-1 ile okunur ki
            # bit çevirme sonucu oluşan 127'den büyük baytlar da hatasız okunabilsin.
            reader = conn.makefile("r", encoding=ENCODING, newline="\n")
            for line in reader:
                if not line.strip():
                    continue
                try:
                    process_packet(line)
                except ValueError:
                    print("Paket ayrıştırılamadı: %r" % line)
            conn.close()
            print("\nSunucu bağlantıyı kapattı. Yeniden bağlantı bekleniyor (çıkmak için Ctrl+C)...")
    except KeyboardInterrupt:
        print("\nİstemci 2 kapatılıyor.")
    finally:
        srv.close()


if __name__ == "__main__":
    main()