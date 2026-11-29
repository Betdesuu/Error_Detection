import argparse
import random
import socket



ENCODING = "latin-1"
SERVER_PORT = 5000
CLIENT2_PORT = 5001
HOST = "127.0.0.1"




def to_bytes(text):
    return text.encode(ENCODING)


def to_text(data):
    return data.decode(ENCODING)


def byte_to_bits(b):
    return format(b, "08b")


def show(data):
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
    return str(bits.count("1") % 2)




def parity2d_matrix(data):
    return [byte_to_bits(b) for b in data]


def parity2d_compute(data):
    rows = parity2d_matrix(data)

    row_par = "".join(parity_bit(r) for r in rows)

    col_par = "".join(parity_bit("".join(r[c] for r in rows)) for c in range(8))
    return row_par, col_par


def parity2d_encode(data):
    row_par, col_par = parity2d_compute(data)
    return row_par + "_" + col_par


def parity2d_table(data, row_par=None, col_par=None):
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


CRC16_POLY = 0x1021
CRC16_INIT = 0xFFFF


def crc16_compute(data, steps=None):
    crc = CRC16_INIT
    for byte in data:

        crc ^= byte << 8

        for _ in range(8):
            if crc & 0x8000:

                crc = ((crc << 1) ^ CRC16_POLY) & 0xFFFF
            else:

                crc = (crc << 1) & 0xFFFF
        if steps is not None:
            steps.append((byte, crc))
    return crc


def crc16_encode(data):
    return "%04X" % crc16_compute(data)


def crc16_steps_text(data):
    steps = []
    crc16_compute(data, steps)
    lines = ["      Başlangıç değeri: 0x%04X, polinom: 0x%04X" % (CRC16_INIT, CRC16_POLY)]
    for i, (byte, crc) in enumerate(steps):
        lines.append("      %2d. bayt %-6s (0x%02X) işlendi -> ara CRC = 0x%04X"
                     % (i + 1, "\'" + show(bytes([byte])) + "\'", byte, crc))
    return "\n".join(lines)


HAMMING_DATA_POS = [3, 5, 6, 7, 9, 10, 11, 12]
HAMMING_PARITY_POS = [1, 2, 4, 8]
HAMMING_BITS_PER_BLOCK = 5


def _hamming_parity(code, p):
    return sum(code[i] for i in range(1, 13) if i & p) % 2


def hamming_encode_byte(b):
    code = [0] * 13

    for pos, bit in zip(HAMMING_DATA_POS, byte_to_bits(b)):
        code[pos] = int(bit)


    for p in HAMMING_PARITY_POS:
        code[p] = _hamming_parity(code, p)

    p0 = sum(code[1:13]) % 2
    ctrl = "".join(str(code[p]) for p in HAMMING_PARITY_POS) + str(p0)
    return code, ctrl


def hamming_encode(data):
    return "".join(hamming_encode_byte(b)[1] for b in data)


def hamming_steps_text(data):
    lines = ["      Kar.   | Veri bitleri | Kod sözcüğü (konum 1..12)   | p1 p2 p4 p8 | p0"]
    lines.append("      -------+--------------+-----------------------------+-------------+---")
    for b in data:
        code, ctrl = hamming_encode_byte(b)
        cw = " ".join(str(code[i]) for i in range(1, 13))
        lines.append("      %-6s | %s     | %s     |  %s  %s  %s  %s  | %s"
                     % ("\'" + show(bytes([b])) + "\'", byte_to_bits(b), cw,
                        ctrl[0], ctrl[1], ctrl[2], ctrl[3], ctrl[4]))
    return "\n".join(lines)




def build_packet(sensor_id, data):
    controls = "2DPARITY:%s;CRC16:%s;HAMMING:%s" % (
        parity2d_encode(data), crc16_encode(data), hamming_encode(data))
    return "%s|%s|%s" % (sensor_id, to_text(data), controls)



SENSOR_ID = "SENSOR01"


def generate_sensor_data():
    temp = round(random.uniform(15.0, 35.0), 1)
    hum = random.randint(30, 90)
    air = random.randint(0, 150)
    pres = random.randint(980, 1040)
    return "TEMP=%s;HUM=%d;AIR=%d;PRES=%d" % (temp, hum, air, pres)


def ask_manual_data():
    default = "TEMP=28.5;HUM=65;AIR=42"
    while True:
        text = input("  Sensör verisini girin [Enter = %s]: " % default).strip() or default
        if "|" in text:
            print("  '|' karakteri kullanılamaz (paket alan ayırıcısı). Tekrar deneyin.")
            continue
        try:
            text.encode("ascii")
        except UnicodeEncodeError:
            print("  Lütfen yalnızca İngilizce (ASCII) karakterler kullanın.")
            continue
        return text


def show_calculations(data):
    print("\n  [1] 2B EŞLİK — her karakter bir satır, satır ve sütun çift eşlik bitleri:")
    print(parity2d_table(data))
    print("      => Kontrol bilgisi: %s" % parity2d_encode(data))

    print("\n  [2] CRC-16/CCITT-FALSE — bayt bayt modulo-2 bölme, son kalan = CRC:")
    print(crc16_steps_text(data))
    print("      => Kontrol bilgisi: %s" % crc16_encode(data))

    print("\n  [3] HAMMING (12,8) + genel eşlik (p0) — her karakter için 5 kontrol biti:")
    print(hamming_steps_text(data))
    print("      => Kontrol bilgisi: %s" % hamming_encode(data))


def main():

    parser = argparse.ArgumentParser(description="İstemci 1 - IoT Sensör Düğümü")
    parser.add_argument("--host", default=HOST, help="Sunucunun IP adresi (varsayılan 127.0.0.1)")
    parser.add_argument("--port", type=int, default=SERVER_PORT, help="Sunucunun portu (varsayılan 5000)")
    args = parser.parse_args()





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

            print("\n[1] Rastgele sensör verisi üret ve gönder")
            print("[2] Sensör verisini elle gir ve gönder")
            print("[q] Çıkış")
            choice = input("Seçim: ").strip().lower()

            if choice == "q":
                break
            elif choice == "1":
                text = generate_sensor_data()
            elif choice == "2":
                text = ask_manual_data()
            else:
                print("Geçersiz seçim.")
                continue


            data = to_bytes(text)
            print("\nÜretilen sensör verisi : %s  (%d bayt = %d bit)" % (text, len(data), len(data) * 8))


            show_calculations(data)



            packet = build_packet(SENSOR_ID, data)
            print("\nGönderilen paket:\n  %s" % packet)




            sock.sendall((packet + "\n").encode("latin-1"))
            print("Paket Sunucuya gönderildi (%d bayt)." % (len(packet) + 1))
    except (KeyboardInterrupt, EOFError):
        pass
    finally:

        sock.close()
        print("\nBağlantı kapatıldı.")


if __name__ == "__main__":
    main()
