# 02 · Is the bank's web port open?

Before you can attack a service, you have to find it. Do a minimal **TCP-connect
scan** of the bank server (`$SERVER_IP`, i.e. `10.13.0.10`): try to open a
connection to a few candidate ports and see which one accepts.

Report the open web port:

    FLAG: <port>

Edit `answer.py`. `$SERVER_IP` is already in your environment.

- A successful `socket.create_connection((ip, port), timeout=1)` means something
  is listening on that port.
- A closed/refused port raises `OSError` — catch it and try the next one.
- Candidates worth trying: `22, 80, 443, 8080`.

Grade with:  `./bin/check 2 2`
