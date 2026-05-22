# pc_send_plain.py
import argparse
import json
import socket
import time

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--count", type=int, default=3)
    ap.add_argument("--delay", type=float, default=0.2)
    args = ap.parse_args()

    for i in range(1, args.count + 1):
        pkt = {"dev": "pc_test", "temp": 25.3, "humi": 60.1, "seq": i}
        line = (json.dumps(pkt) + "\n").encode("utf-8")

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect((args.host, args.port))
        s.sendall(line)
        s.close()

        print(f"[SENT] {pkt}")
        time.sleep(args.delay)

if __name__ == "__main__":
    main()
