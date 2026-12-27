# FTP, SMTP, POP3 and IMAP

Specifications: RFC 959, 2228, 2389, 2428 and 3659 for FTP; RFC 5321, 3030, 3207 and 4954 for SMTP;
RFC 1939, 2449, 2595 and 5034 for POP3; RFC 9051 for IMAP.

Ports: TCP 21 for FTP; 25, 587 and 2525 for SMTP; 110 for POP3; 143 for IMAP. The encrypted versions
on ports 465, 990, 993 and 995 are decoded as TLS.

**Implemented.** Commands with their argument, replies with their status and text, several lines in one
segment, and the free text inside a long FTP or SMTP reply.

**Not implemented.** The content of mails and files, the data connection of FTP, the structure of IMAP
replies, and what follows a switch to TLS.

**Behavior**

- A segment whose first line is neither a known command nor a reply stays TCP data. It is not an error.
- Decoding stops at the first line that is not recognized, or after an IMAP size such as `{120}`.
- The sentence is about the first line of the segment.
- Passwords are shown in the fields, since they are in the packet. The sentence does not repeat them.
