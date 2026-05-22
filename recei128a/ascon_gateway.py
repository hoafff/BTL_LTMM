# ascon_gateway.py
import socket
import json
import base64
import struct
import traceback

from ascon_decrypt import ascon_aead128_decrypt_asconc
from thingspeak_uploader import send_to_thingspeak, ThingSpeakError

# MUST match ESP32 firmware g_key
KEY = bytes([
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
])

HOST = "0.0.0.0"
PORT = 9000

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

def handle_packet(line: str):
    obj = json.loads(line)

    nonce = b64d(obj["nonce_b64"])
    ad    = b64d(obj["ad_b64"])
    ct    = b64d(obj["ct_b64"])
    tag   = b64d(obj["tag_b64"])

    # decrypt compatible with ascon-c on ESP
    pt = ascon_aead128_decrypt_asconc(KEY, nonce, ad, ct, tag)

    # plaintext is packed struct from ESP32 (little-endian):
    # typedef packed { uint32 ts; uint32 ctr; int16 temp_x10; int16 humi_x10; }
    if len(pt) != 12:
        raise ValueError(f"unexpected plaintext length={len(pt)} (want 12)")

    ts, ctr, temp_x10, humi_x10 = struct.unpack("<IIhh", pt)
    temp = temp_x10 / 10.0
    humi = humi_x10 / 10.0

    print("=== PACKET OK ===")
    print("dev:", obj.get("dev"), "alg:", obj.get("alg"), "nonce_ctr64:", obj.get("nonce_ctr64"))
    print("ad:", ad.decode("utf-8", errors="replace"))
    print(f"sensor: ts={ts}s ctr={ctr} temp={temp:.1f}C humi={humi:.1f}%")

    # Push to ThingSpeak (Field1=temp, Field2=humi)
    try:
        entry_id = send_to_thingspeak(temp, humi, status=f"ctr={ctr} ts={ts}")
        print(f"[ThingSpeak] OK entry_id={entry_id}")
    except ThingSpeakError as e:
        print(f"[ThingSpeak] FAIL: {e}")

    print()

def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(5)
    print(f"Listening TCP on {HOST}:{PORT}")

    buf = b""
    while True:
        conn, addr = srv.accept()
        with conn:
            data = conn.recv(4096)
            if not data:
                continue
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    handle_packet(line)
                except Exception as e:
                    print("!!! PACKET FAIL !!!", addr)
                    print("Exception:", repr(e))
                    print("Traceback:\n", traceback.format_exc())
                    print("Raw:", line)
                    print()

if __name__ == "__main__":
    main()
