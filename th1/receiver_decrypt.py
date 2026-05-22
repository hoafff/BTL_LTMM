# receiver_decrypt.py
import argparse
import base64
import json
import socketserver
import struct
from typing import Any, Dict, Optional

# Try to use a known-good Ascon implementation if available
PYASCON_OK = False
try:
    import ascon as pyascon  # NOTE: this is "pyascon" library module name in many installs
    PYASCON_OK = True
except Exception:
    pyascon = None
    PYASCON_OK = False


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))


def hx(b: bytes) -> str:
    return b.hex()


def try_decrypt_with_pyascon(key: bytes, nonce: bytes, ad: bytes, ct: bytes, tag: bytes) -> Optional[bytes]:
    """
    Trả plaintext nếu decrypt OK, None nếu fail.
    Thử các variant phổ biến tương ứng với các implement khác nhau.
    """
    if not PYASCON_OK:
        return None

    c_and_tag = ct + tag

    # Tùy phiên bản pyascon, tên variant có thể khác nhau.
    # Mình thử theo kiểu hay gặp.
    variants_to_try = [
        "Ascon-128",
        "Ascon-AEAD128",
        "Ascon-AEAD128a",
        "Ascon-128a",
    ]

    for v in variants_to_try:
        try:
            pt = pyascon.ascon_decrypt(key, nonce, ad, c_and_tag, variant=v)
            if pt is not None:
                return pt
        except Exception:
            continue
    return None


def parse_plaintext_sensor(pt: bytes) -> Optional[Dict[str, Any]]:
    # Bạn pack bên ESP32: <IIhh (12 bytes)
    if len(pt) != 12:
        return None
    ts, ctr_plain, temp_x10, humi_x10 = struct.unpack("<IIhh", pt)
    return {
        "ts": ts,
        "ctr_plain": ctr_plain,
        "temp": temp_x10 / 10.0,
        "humi": humi_x10 / 10.0,
    }


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        peer = self.client_address
        print(f"\n[+] Client connected: {peer}")

        while True:
            line = self.rfile.readline()
            if not line:
                print(f"[-] Client disconnected: {peer}")
                return

            line = line.strip()
            if not line:
                continue

            try:
                pkt = json.loads(line.decode("utf-8", errors="ignore"))
            except Exception as e:
                print(f"[!] Bad JSON: {e} raw={line[:200]!r}")
                continue

            # PLAINTEXT
            if "temp" in pkt and "humi" in pkt:
                print(f"[RX-PLAINTEXT] dev={pkt.get('dev')} temp={pkt.get('temp')} humi={pkt.get('humi')} pkt={pkt}")
                continue

            # ENCRYPTED
            need = ("nonce_b64", "ad_b64", "ct_b64", "tag_b64")
            if not all(k in pkt for k in need):
                print(f"[!] Unknown packet format: {pkt}")
                continue

            nonce = b64d(pkt["nonce_b64"])
            ad = b64d(pkt["ad_b64"])
            ct = b64d(pkt["ct_b64"])
            tag = b64d(pkt["tag_b64"])

            print(f"[RX-ENC] dev={pkt.get('dev')} ctr={pkt.get('ctr')} lens: nonce={len(nonce)} ad={len(ad)} ct={len(ct)} tag={len(tag)}")
            # In ra để bạn đối chiếu
            try:
                ad_str = ad.decode("utf-8", errors="replace")
            except Exception:
                ad_str = "<non-utf8>"

            print(f"    nonce(hex)={hx(nonce)}")
            print(f"    ad(str)={ad_str}")
            print(f"    ad(hex)={hx(ad)}")
            print(f"    ct(hex)={hx(ct)}")
            print(f"    tag(hex)={hx(tag)}")

            key = self.server.ascon_key

            # 1) Try decrypt via pyascon if available
            pt = try_decrypt_with_pyascon(key, nonce, ad, ct, tag)
            if pt is None:
                if PYASCON_OK:
                    print("[!] Decrypt FAILED even with pyascon (tag mismatch)")
                else:
                    print("[!] pyascon not installed -> cannot do reliable decrypt here.")
                    print("    Suggest: pip install pyascon   (or run in venv)")
                continue

            parsed = parse_plaintext_sensor(pt)
            if parsed is None:
                print(f"[!] Decrypt OK but plaintext length={len(pt)} bytes, raw_pt(hex)={hx(pt)}")
                continue

            print(f"[DECRYPT OK] ts={parsed['ts']} ctr_plain={parsed['ctr_plain']} temp={parsed['temp']:.1f} humi={parsed['humi']:.1f}")


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_cls, ascon_key: bytes):
        super().__init__(server_address, handler_cls)
        self.ascon_key = ascon_key


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--key-hex", default="000102030405060708090a0b0c0d0e0f")
    args = ap.parse_args()

    key = bytes.fromhex(args.key_hex)
    if len(key) != 16:
        raise SystemExit("Key must be 16 bytes (32 hex chars).")

    if PYASCON_OK:
        print("[INFO] pyascon import OK -> will try decrypt using pyascon")
    else:
        print("[WARN] pyascon not available -> will only log fields, not reliably decrypt")

    with ThreadingTCPServer((args.host, args.port), Handler, key) as srv:
        print(f"Listening on {args.host}:{args.port}")
        print("Waiting for clients... (Ctrl+C to stop)")
        srv.serve_forever()


if __name__ == "__main__":
    main()
