# HTTP/1.x

Specifications: RFC 9110, 9112; RFC 5789 and 4918 for additional methods.

Ports: TCP 80, 8000 and 8080.

**Implemented.** Request line, status line and headers of a message that starts with the segment.
Host, User-Agent, Server, Content-Type, Content-Length and Location also have their own field.

**Not implemented.** Bodies, chunked coding, several messages in one segment, headers that continue
in another segment, HTTP/2.

**Behavior**

- A segment that starts neither with `HTTP/1.` nor with a known method and a valid request line stays
  TCP data. It is not an error.
- Headers that continue in the next segment are a note. An unfinished line is kept as it is.
- At most 128 lines are read after the start line.
- A folded header is an anomaly; a line without a colon, an invalid status code or content length is
  an error, and the next line is decoded.
- Values are the raw packet bytes: whoever displays them must escape them. The summary does.
