# -*- coding: utf-8 -*-
"""
server.py — SUNUCU: IoT AĞ GEÇİDİ (AĞ GEÇİDİ VE VERİ BOZUCU)
============================================================

Grup üyeleri: Betül Tütüncü (2310205016), ...

Görevi (dokümandaki Bölüm 2-B):
    1. İstemci 1'den gelen paketleri TCP soketi üzerinden alır ve ayrıştırır.
    2. Yalnızca VERİ alanını (DATA) bilerek bozar. Gruba atanan 3 bozma yöntemi:
           1 - Karakter Değiştirme (Character Substitution)
           2 - Karakter Ekleme     (Character Insertion)
           3 - Çoklu Bit Çevirme   (Multiple Bit Flips)
       Ayrıca sistemin doğru çalıştığını göstermek için:
           0 - Bozma yok (No Error / Hatasız İletim)
    3. Yapılan bozma işlemini ve hata türünü ekranda gösterir ve server_log.txt
       dosyasına kaydeder.
    4. Bozulmuş veriyi, İstemci 1'in hesapladığı ORİJİNAL kontrol bilgisine
       DOKUNMADAN, TCP üzerinden İstemci 2'ye iletir.

Bu programda İKİ ayrı TCP bağlantısı vardır (Wireshark'ta ikisi de görülür):
    İstemci 1  --->  Sunucu (port 5000'i dinler)
    Sunucu     --->  İstemci 2 (port 5001'i dinler)

Çalıştırma (client2.py çalıştıktan sonra):
    python server.py                      -> her pakette bozma yöntemini sorar
    python server.py --mode 3 --bits 4    -> hep 4 bitlik çoklu bit çevirme uygular
    python server.py --seed 42            -> aynı rastgele bozmaları tekrar üretir
"""

import argparse
import datetime
import random
import socket
import string
import time


# #############################################################################
# ORTAK AYARLAR VE YARDIMCI FONKSİYONLAR
# #############################################################################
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

# Bozma sonucunda veride OLUŞMAMASI gereken baytlar:
#   '\n' (0x0A) ve '\r' (0x0D) -> paketlerin sonunu belirten çerçeveleme karakteri; veri
#                                içinde oluşursa İstemci 2 paketi yanlış yerden keser.
#   '|'  (0x7C)                -> paket alanlarını ayıran karakter; veri içinde oluşursa
#                                paket yanlış ayrıştırılır.
# Bu baytlar oluşursa bozma yeniden (başka konumlarla) yapılır.
FORBIDDEN = {0x0A, 0x0D, ord("|")}

# Değiştirme/ekleme için kullanılacak karakter havuzu (yazdırılabilir, '|' içermez)
CHAR_POOL = string.ascii_letters + string.digits + "=.;:-_#*+"

LOG_FILE = "server_log.txt"

MODE_NAMES = {
    0: "Bozma Yok (No Error)",
    1: "Karakter Değiştirme (Character Substitution)",
    2: "Karakter Ekleme (Character Insertion)",
    3: "Çoklu Bit Çevirme (Multiple Bit Flips)",
}


# =============================================================================
# BOZMA (HATA ENJEKSİYONU) FONKSİYONLARI
# Her fonksiyon: (bozulmuş_veri, açıklama) döndürür. Veri bayt (bytes) türündedir.
# =============================================================================

def corrupt_substitution(data, rng):
    """
    KARAKTER DEĞİŞTİRME: Rastgele bir konumdaki karakteri, farklı rastgele bir karakterle değiştirir.
    Örn: TEMP=28.5;HUM=65 -> TEMP=28.5;HUM=85  ('6' yerine '8')
    Bit düzeyinde, aynı bayt içinde 1 ile 8 arasında bit birden değişmiş olur.
    """
    pos = rng.randrange(len(data))
    old = chr(data[pos])
    new = rng.choice([c for c in CHAR_POOL if c != old])   # Eskisiyle aynı karakter seçilmesin
    out = bytearray(data)
    out[pos] = ord(new)
    diff_bits = bin(data[pos] ^ ord(new)).count("1")       # Kaç bit değişti? (rapor için faydalı)
    desc = ("Konum %d: '%s' -> '%s'  (%s -> %s, %d bit değişti)"
            % (pos, show(old), new, byte_to_bits(data[pos]), byte_to_bits(ord(new)), diff_bits))
    return bytes(out), desc


def corrupt_insertion(data, rng):
    """
    KARAKTER EKLEME: Rastgele bir konuma rastgele bir karakter ekler. Verinin uzunluğu 1 bayt artar.
    Örn: TEMP=28.5;HUM=65 -> TEMP=28.5;HUMX=65
    Uzunluk değiştiği için blok/matris tabanlı yöntemler (2B Eşlik, Hamming) hatayı
    uzunluk uyuşmazlığından yakalar.
    """
    pos = rng.randrange(len(data) + 1)        # Sona eklemek de mümkün olsun diye +1
    ch = rng.choice(CHAR_POOL)
    out = data[:pos] + ch.encode(ENCODING) + data[pos:]
    desc = "Konum %d'ye '%s' eklendi  (uzunluk %d -> %d bayt)" % (pos, ch, len(data), len(out))
    return out, desc


def corrupt_multi_bit_flip(data, rng, count):
    """
    ÇOKLU BİT ÇEVİRME: Verinin bit gösteriminde FARKLI konumlardaki 'count' adet biti ters çevirir (0<->1).
    Bit konumları verinin başından itibaren numaralanır: 0. bit = 1. baytın en soldaki (en anlamlı) biti.
    Çevirme sonucunda yasaklı bir bayt ('\\n', '\\r', '|') oluşursa başka konumlar denenir.
    """
    total_bits = len(data) * 8
    count = max(2, min(count, total_bits))            # "Çoklu" olduğu için en az 2 bit
    for _ in range(1000):
        positions = sorted(rng.sample(range(total_bits), count))   # Birbirinden farklı rastgele konumlar
        out = bytearray(data)
        for p in positions:
            byte_index, bit_index = divmod(p, 8)
            out[byte_index] ^= 1 << (7 - bit_index)   # XOR ile o biti ters çevir
        if not any(b in FORBIDDEN for b in out):
            break
    details = []
    for p in positions:
        byte_index, bit_index = divmod(p, 8)
        details.append("bit %d (bayt %d '%s', b%d)" % (p, byte_index, show(bytes([data[byte_index]])), 7 - bit_index))
    # Aynı bayta (yani aynı Hamming bloğuna) birden fazla çevirme düştü mü? Rapor için önemli.
    per_byte = {}
    for p in positions:
        per_byte[p // 8] = per_byte.get(p // 8, 0) + 1
    multi = [i for i, n in per_byte.items() if n > 1]
    desc = "%d bit çevrildi: %s" % (count, ", ".join(details))
    if multi:
        desc += "\n           Not: %s numaralı bayt(lar)da birden fazla bit çevrildi (aynı Hamming bloğu)." % multi
    return bytes(out), desc


def apply_corruption(mode, data, rng, bits):
    """Seçilen moda göre ilgili bozma fonksiyonunu çağırır."""
    if mode == 0:
        return data, "Veri değiştirilmeden iletildi"
    if mode == 1:
        return corrupt_substitution(data, rng)
    if mode == 2:
        return corrupt_insertion(data, rng)
    return corrupt_multi_bit_flip(data, rng, bits)


def ask_mode():
    """Her paket için kullanıcıya hangi bozma yönteminin uygulanacağını sorar."""
    print("\nBozma yöntemi seçin:")
    for k, v in MODE_NAMES.items():
        print("  %d - %s" % (k, v))
    while True:
        s = input("Seçim [0-3]: ").strip()
        if s in ("0", "1", "2", "3"):
            return int(s)
        print("  Geçersiz seçim.")


def log(text):
    """Yapılan işlemi zaman damgasıyla server_log.txt dosyasına ekler (rapor için kayıt)."""
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write("[%s] %s\n" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), text))


def connect_to_client2(host, port):
    """
    İstemci 2'ye TCP bağlantısı kurar. İstemci 2 henüz açılmamışsa 2 saniyede bir yeniden dener.
    Bu bağlantı kurulurken Wireshark'ta ikinci TCP Üçlü El Sıkışması görülür.
    """
    while True:
        try:
            s = socket.create_connection((host, port))
            print("İstemci 2'ye bağlanıldı: %s:%d" % (host, port))
            return s
        except ConnectionRefusedError:
            print("İstemci 2 (%s:%d) bekleniyor... (client2.py çalışıyor mu?)" % (host, port))
            time.sleep(2)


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
    parser = argparse.ArgumentParser(description="Sunucu - IoT Ağ Geçidi ve Veri Bozucu")
    parser.add_argument("--listen-port", type=int, default=SERVER_PORT, help="İstemci 1'in bağlanacağı port (5000)")
    parser.add_argument("--client2-host", default=HOST, help="İstemci 2'nin IP adresi")
    parser.add_argument("--client2-port", type=int, default=CLIENT2_PORT, help="İstemci 2'nin portu (5001)")
    parser.add_argument("--mode", type=int, choices=[0, 1, 2, 3],
                        help="Sabit bozma yöntemi (verilmezse her pakette sorulur)")
    parser.add_argument("--bits", type=int, default=3, help="Çoklu bit çevirmede çevrilecek bit sayısı (varsayılan 3)")
    parser.add_argument("--seed", type=int, help="Rastgelelik tohumu: aynı değer aynı bozmaları üretir")
    args = parser.parse_args()

    # Kendi rastgele sayı üretecimiz: --seed verilirse her çalıştırmada aynı bozmalar oluşur.
    # Bu sayede Wireshark kaydı ve rapordaki örnekler tekrar üretilebilir.
    rng = random.Random(args.seed)

    print("=" * 70)
    print("SUNUCU (IoT Ağ Geçidi ve Veri Bozucu)")
    print("=" * 70)

    # --- 1) Önce İstemci 2'ye bağlan (veriyi ileteceğimiz yer) ------------------------
    out_sock = connect_to_client2(args.client2_host, args.client2_port)

    # --- 2) İstemci 1'i dinlemek için sunucu soketi aç ------------------------------
    # SO_REUSEADDR: Program kapanıp hemen tekrar açıldığında "port kullanımda" hatasını önler.
    # bind(("0.0.0.0", 5000)): Bilgisayarın tüm ağ arayüzlerinde 5000 portunu dinle.
    # listen(): Gelen bağlantıları kabul etmeye hazır ol.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.listen_port))
    srv.listen(1)
    print("İstemci 1 için port %d dinleniyor..." % args.listen_port)

    try:
        while True:
            # accept(): İstemci 1 bağlanana kadar bekler; bağlanınca yeni bir soket döndürür.
            conn, addr = srv.accept()
            print("\nİstemci 1 bağlandı: %s:%d" % addr)
            log("İstemci 1 bağlandı: %s:%d" % addr)

            # makefile + readline: TCP akışından '\n' ile biten TAM satırları (paketleri) okur.
            # Böylece paket parça parça gelse bile bütün olarak alınır (çerçeveleme).
            reader = conn.makefile("r", encoding=ENCODING, newline="\n")
            for line in reader:
                if not line.strip():
                    continue
                # --- 3) Paketi ayrıştır -----------------------------------------------
                try:
                    sensor_id, data, control, _ = parse_packet(line)
                except ValueError:
                    print("Hatalı paket atlandı: %r" % line)
                    continue

                print("\n" + "-" * 70)
                print("Gelen paket (İstemci 1'den):")
                print(format_packet(line))

                # --- 4) Veriyi boz (yalnızca DATA alanı) ------------------------------
                mode = args.mode if args.mode is not None else ask_mode()
                corrupted, desc = apply_corruption(mode, data, rng, args.bits)

                print("Uygulanan yöntem : %s" % MODE_NAMES[mode])
                print("Ayrıntı          : %s" % desc)
                print("Orijinal veri    : %s" % show(data))
                print("Bozulmuş veri    : %s" % show(corrupted))

                log("%s | %s | %s | orijinal=%s | bozuk=%s"
                    % (sensor_id, MODE_NAMES[mode], desc.replace("\n", " "), show(data), show(corrupted)))

                # --- 5) İstemci 2'ye ilet ---------------------------------------------
                # Kontrol bilgisi (control) İstemci 1'den geldiği gibi, DEĞİŞTİRİLMEDEN eklenir.
                out_packet = "%s|%s|%s" % (sensor_id, to_text(corrupted), control)
                out_sock.sendall((out_packet + "\n").encode(ENCODING))
                print("\nİstemci 2'ye iletilen paket (kontrol bilgisi değişmedi):")
                print(format_packet(out_packet))
            conn.close()
            print("\nİstemci 1 bağlantıyı kapattı. Yeni bağlantı bekleniyor (çıkmak için Ctrl+C)...")
    except (KeyboardInterrupt, EOFError):
        print("\nSunucu kapatılıyor.")
    finally:
        out_sock.close()
        srv.close()


if __name__ == "__main__":
    main()