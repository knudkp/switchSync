# switchSync 2.2

Netværksovervågning i ren C. Ingen eksterne biblioteker.

## Ping-tilstand (standard, virker med en almindelig "dum" switch)

```
switchSync [valg] [mål ...]
```

Uden mål scannes dit lokale netværk automatisk. Grøn = online, rød = offline/forsvundet.

- Mål: `192.168.1.10`, `nas.lan`, `192.168.1.0/24`, `192.168.1.1-50`
- `-t<sek>` – tid mellem scanninger, fx `-t20` (standard 10)
- `-rc` – kør hele tiden, til Ctrl+C (standard)
- `-rs<antal>` – kør et bestemt antal scanninger, fx `-rs5`
- `-w<ms>` – ventetid på svar, fx `-w600` (standard 600)
- `-g` – gitter med alle adresser
- `-n` – ingen navneopslag
- `-h` – hjælp
- `/about` – om switchSync

## SNMP-tilstand (administreret switch)

```
switchSync snmp [-c community] [-d] [-t<sek>] [-rc | -rs<antal>] <switch> ...
```

## Byg

- Linux: `gcc -O2 -o switchSync switchSync.c -lpthread`
- macOS: `cc -O2 -o switchSync switchSync.c`
- Windows (MinGW): `gcc -O2 -o switchSync.exe switchSync.c -lws2_32 -liphlpapi`
- Windows (MSVC): `cl /O2 switchSync.c ws2_32.lib iphlpapi.lib`
- Fra Linux til Windows (med ikon): `make win`

Ikonet (`switchSync.ico`) og versionsinfo bygges ind i Windows-exe via `switchSync.rc`.
