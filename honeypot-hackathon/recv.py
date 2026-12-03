import socket
from datetime import datetime

LOG_FILE = "received.txt"

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 5055))
srv.listen()
print("listening on port 5055...")

while True:
    conn, addr = srv.accept()
    data = conn.recv(4096).decode(errors="replace")
    conn.close()

    line = f"{datetime.now().isoformat(timespec='seconds')}  from {addr[0]}:{addr[1]}  {data!r}\n"
    print(line, end="")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line)