# Reading your own HTTPS traffic

HTTPS hides what is said from everyone on the network, octetry included. But the two ends know the
keys, and your browser can write them to a file, the *key log*. With this file, octetry shows the
pages, requests and answers of a capture.

This only works for programs that you run yourself, and for connections opened after you asked for
the file. Nothing is broken or guessed.

## 1. Open the browser with a key log

Close every window of the browser first: one that is already running ignores the variable.

Windows, in PowerShell:

```powershell
$env:SSLKEYLOGFILE = "$HOME\keys.txt"; & "C:\Program Files\Google\Chrome\Application\chrome.exe"
```

Linux:

```sh
SSLKEYLOGFILE=~/keys.txt google-chrome
```

macOS:

```sh
SSLKEYLOGFILE=~/keys.txt "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
```

Other browsers based on Chromium, Firefox, and programs that use OpenSSL through curl or Python
often accept the same variable.

## 2. Capture, then visit the site

Start the capture first: octetry needs the beginning of each connection.

Many sites use QUIC, which octetry does not decrypt yet. To make Chrome use TLS over TCP instead, add
`--disable-quic` to its command.

## 3. Read the exchange

In the application, select a packet of the conversation, open "Exchange", then choose the key file.
The browser can still be running: the file is read again each time.

From the command line:

```sh
octetry conversations capture.pcapng
octetry stream capture.pcapng 3 --keys keys.txt
```

`fixtures/https.pcap` and `fixtures/https-keys.txt` are a small example.

## Keep this file private

Anyone who has both the key log and the capture can read your traffic, passwords included. Delete
the key log when you are done, and never attach it to a bug report. octetry only remembers where it is
until you close the application, and does not copy the keys anywhere.

## What is supported

| | |
|---|---|
| TLS 1.3 | AES-GCM and ChaCha20-Poly1305, key updates and early data included |
| TLS 1.2 | Same ciphers. Not the older ones, such as CBC |
| HTTP/2 | Requests and answers, separated and put back together |
| Compressed contents in HTTP/2 | gzip, deflate, Brotli and Zstandard |
| Other data inside TLS, HTTP/1.x included | Shown as sent, so a compressed page stays unreadable |

Not supported: QUIC and HTTP/3, TLS 1.1 and older, protocols that start in clear and switch to TLS
later such as SMTP, and what follows a hole in the capture. The packet list and the filters still
show encrypted packets: only the exchange is decrypted.
