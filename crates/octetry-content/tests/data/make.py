"""Records the exchanges of this folder with OpenSSL, through Python, and the `h2` package.

Usage: python make.py CERTIFICATE KEY   (a self-signed pair, used only here)

Each file holds the lines of the key log, then what the client (`>`) and the server (`<`) sent.
"""
import pathlib, ssl, sys, tempfile

import h2.config, h2.connection

HERE = pathlib.Path(__file__).parent
CERTIFICATE, KEY = sys.argv[1:]


def exchange(name, talk, version, cipher=None, alpn=None):
    log = pathlib.Path(tempfile.mkdtemp()) / "keys.txt"
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname, client.verify_mode = False, ssl.CERT_NONE
    client.keylog_filename = str(log)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(CERTIFICATE, KEY)
    server.num_tickets = 1
    for context in client, server:
        context.minimum_version = context.maximum_version = version
        if cipher:
            context.set_ciphers(cipher)
        if alpn:
            context.set_alpn_protocols([alpn])
    ends = [ssl.MemoryBIO() for _ in range(4)]
    c = client.wrap_bio(ends[0], ends[1], server_hostname="example.test")
    s = server.wrap_bio(ends[2], ends[3], server_side=True)
    wire = []

    def move():
        for mark, source, target in (">", ends[1], ends[2]), ("<", ends[3], ends[0]):
            data = source.read()
            if data:
                wire.append(f"{mark} {data.hex()}")
                target.write(data)

    done = set()
    while len(done) < 2:
        for side in c, s:
            try:
                side.do_handshake()
                done.add(side)
            except ssl.SSLWantReadError:
                pass
            move()
    talk(c, s, move)
    keys = [line for line in log.read_text().splitlines() if not line.startswith("#")]
    (HERE / name).write_text("\n".join(keys + wire) + "\n", newline="\n")
    print(name, c.cipher())


def http1(c, s, move):
    c.write(b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
    move()
    s.read(1000)
    s.write(b"HTTP/1.1 200 OK\r\nContent-Length: 20000\r\n\r\n")
    move()
    s.write(b"octetry " * 2500)
    move()


def http2(c, s, move):
    client = h2.connection.H2Connection()
    server = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
    client.initiate_connection()
    server.initiate_connection()
    base = [(":method", "GET"), (":scheme", "https"), (":authority", "example.test")]
    client.send_headers(1, base + [(":path", "/first"), ("user-agent", "octetry-test")], end_stream=True)
    client.send_headers(3, base + [(":path", "/second"), ("user-agent", "octetry-test")], end_stream=True)
    c.write(client.data_to_send())
    move()
    server.receive_data(s.read(10000))
    for stream in 1, 3:
        server.send_headers(stream, [(":status", "200"), ("content-type", "text/plain")])
    for part in range(2):
        for stream in 3, 1:
            server.send_data(stream, f"part {part} of {stream}\n".encode(), end_stream=part == 1)
    s.write(server.data_to_send())
    move()


for name in "AES128-GCM-SHA256", "AES256-GCM-SHA384", "CHACHA20-POLY1305":
    exchange(f"tls12-{name.split('-')[0].lower()}.txt", http1, ssl.TLSVersion.TLSv1_2, f"ECDHE-RSA-{name}")
exchange("tls12-cbc.txt", http1, ssl.TLSVersion.TLSv1_2, "ECDHE-RSA-AES128-SHA256")
exchange("tls13.txt", http1, ssl.TLSVersion.TLSv1_3)
exchange("tls13-http2.txt", http2, ssl.TLSVersion.TLSv1_3, alpn="h2")
