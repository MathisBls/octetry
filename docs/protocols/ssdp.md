# SSDP

Specification: UPnP Device Architecture 2.0, section 1.

Port: UDP 1900.

**Implemented.** Searches, announcements and positive answers: start line and headers. ST, NT, NTS,
USN, Location, Server and MX also have their own field.

**Not implemented.** The description of the device, which is a separate HTTP exchange.

**Behavior**

- A datagram that starts with none of the three known start lines stays UDP data.
- Lines are read like those of [HTTP](http.md), at most 64 after the start line.
- A missing empty line at the end is accepted, since some devices leave it out.
