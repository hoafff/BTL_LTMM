import argparse
import base64
import json
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

import requests
import socketserver

import ascon  # type: ignore


THINGSPEAK_UPDATE_URL = "https://api.thingspeak.com/update.json"


@dataclass
class ThingSpeakConfig:
    write_api_key: str
    field_temp: str = "field1"
    field_humi: str = "field2"
    min_interval_s: float = 15.0  # free tier: >= 15s/update


class RateLimiter:
    def __init__(self, min_interval_s: float):
        self.min_interval_s = min_interval_s
        self._lock = threading.Lock()
        self._last_ts = 0.0

    def wait_if_needed(self):
        with self._lock:
            now = time.time()
            dt = now - self._last_ts
            if dt < self.min_interval_s:
                time.sleep(self.min_interval_s - dt)
            self._last_ts = time.time()


def push_thingspeak(cfg: ThingSpeakConfig, temp: float, humi: float, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    payload = {
        "api_key": cfg.write_api_key,
        cfg.field_temp: temp,
        cfg.field_humi: humi,
    }
    if extra:
        payload.update(extra)

    r = requests.post(THINGSPEAK_UPDATE_URL, data=payload, timeout=10)
    r.raise_for_status()
    try:
        return r.json()
    except Exception:
        return {"raw": r.text}


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))


def _try_decrypt_variants(key_bytes: bytes, nonce: bytes, ad: bytes, c_and_tag: bytes) -> Tuple[str, bytes]:
    """
    Try common Ascon variants used by ascon-c crypto_aead implementations.
    Return (variant_used, plaintext) or raise ValueError.
    """
    for variant in ("Ascon-128", "Ascon-128a"):
        pt = ascon.ascon_decrypt(key_bytes, nonce, ad, c_and_tag, variant=variant)
        if pt is not None:
            return variant, pt
    raise ValueError("ASCON verify/decrypt failed for both variants (tag mismatch?)")


def decrypt_ascon_packet(pkt: Dict[str, Any], key_bytes: bytes) -> Dict[str, Any]:
    """
    Input pkt:
      {dev, alg, ctr, nonce_b64, ad_b64, ct_b64, tag_b64}
    Output:
      pkt + {temp, humi, ts, ctr_plain, variant_used}
    """
    nonce = _b64d(pkt["nonce_b64"])
    ad = _b64d(pkt["ad_b64"])
    ct = _b64d(pkt["ct_b64"])
    tag = _b64d(pkt["tag_b64"])
    c_and_tag = ct + tag

    variant_used, pt = _try_decrypt_variants(key_bytes, nonce, ad, c_and_tag)

    # Plaintext struct (ESP32 little-endian):
    # uint32 ts; uint32 ctr; int16 temp_x10; int16 humi_x10;
    if len(pt) != 12:
        raise ValueError(f"Unexpected plaintext length {len(pt)} (expected 12)")

    ts, ctr_plain, temp_x10, humi_x10 = struct.unpack("<IIhh", pt)
    temp = temp_x10 / 10.0
    humi = humi_x10 / 10.0

    out = dict(pkt)
    out.update({
        "variant_used": variant_used,
        "ts": ts,
        "ctr_plain": ctr_plain,
        "temp": temp,
        "humi": humi,
    })
    return out


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        peer = self.client_address
        print(f"\n[+] Client connected: {peer}")

        while True:
            line = self.rfile.readline()
            if not line:
                print(f"[-] Client disconnected: {peer}")
                break

            line = line.strip()
            if not line:
                continue

            try:
                pkt = json.loads(line.decode("utf-8", errors="ignore"))
            except json.JSONDecodeError as e:
                print(f"[!] Bad JSON from {peer}: {e} | raw={line[:200]!r}")
                continue

            # Case A: plaintext temp/humi (for testing)
            if "temp" in pkt and "humi" in pkt:
                try:
                    temp = float(pkt["temp"])
                    humi = float(pkt["humi"])
                except Exception:
                    print(f"[!] Invalid plaintext temp/humi: {pkt}")
                    continue
                print(f"[RX-PLAINTEXT] dev={pkt.get('dev')} temp={temp:.1f} humi={humi:.1f}")

            # Case B: ciphertext
            elif all(k in pkt for k in ("nonce_b64", "ad_b64", "ct_b64", "tag_b64")):
                try:
                    dec = decrypt_ascon_packet(pkt, self.server.ascon_key)
                    temp = float(dec["temp"])
                    humi = float(dec["humi"])
                    print(
                        f"[RX-DECRYPT] dev={dec.get('dev')} ctr={dec.get('ctr')} "
                        f"ts={dec.get('ts')} ctr_plain={dec.get('ctr_plain')} "
                        f"temp={temp:.1f} humi={humi:.1f} variant={dec.get('variant_used')}"
                    )
                except Exception as e:
                    print(f"[!] Decrypt failed: {e} | pkt={pkt}")
                    continue
            else:
                print(f"[!] Unknown packet format: {pkt}")
                continue

            # Rate-limit ThingSpeak
            self.server.rate_limiter.wait_if_needed()

            try:
                resp = push_thingspeak(self.server.ts_cfg, temp, humi)
                print(f"[TS] OK resp={resp}")
            except Exception as e:
                print(f"[TS] push failed: {e}")


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass, ts_cfg: ThingSpeakConfig, ascon_key: bytes):
        super().__init__(server_address, RequestHandlerClass)
        self.ts_cfg = ts_cfg
        self.ascon_key = ascon_key
        self.rate_limiter = RateLimiter(ts_cfg.min_interval_s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--thingspeak-key", required=True, help="ThingSpeak Write API Key")
    ap.add_argument("--min-interval", type=float, default=15.0, help="Seconds between ThingSpeak updates (free: 15s)")
    ap.add_argument("--field-temp", default="field1")
    ap.add_argument("--field-humi", default="field2")
    ap.add_argument("--key-hex", default="000102030405060708090a0b0c0d0e0f",
                    help="ASCON key in hex (must match ESP32 g_key). Default matches your C code.")
    args = ap.parse_args()

    key_bytes = bytes.fromhex(args.key_hex)
    if len(key_bytes) != 16:
        raise SystemExit("ASCON key must be 16 bytes (32 hex chars).")

    ts_cfg = ThingSpeakConfig(
        write_api_key=args.thingspeak_key,
        field_temp=args.field_temp,
        field_humi=args.field_humi,
        min_interval_s=args.min_interval,
    )

    with ThreadingTCPServer((args.host, args.port), Handler, ts_cfg, key_bytes) as srv:
        print(f"Listening on {args.host}:{args.port}")
        print("Waiting for ESP32 clients...")
        srv.serve_forever()


if __name__ == "__main__":
    main()
