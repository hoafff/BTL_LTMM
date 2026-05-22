import socket

HOST = "0.0.0.0"
PORT = 9000

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((HOST, PORT))
s.listen(5)
print("Listening on", HOST, PORT)

while True:
    conn, addr = s.accept()
    print("\nClient connected:", addr)

    with conn:
        while True:
            d = conn.recv(4096)
            if not d:
                print("Client disconnected:", addr)
                break
            print(d.decode(errors="ignore"), end="")
