# switchSync

Se hvem der er på dit netværk – lige nu.

switchSync scanner dit lokale netværk på få sekunder og viser med grønt og rødt, hvilke enheder der er online, hvilke der forsvinder, og hvornår. Det virker med enhver switch, også en almindelig "dum" switch, fordi programmet pinger enhederne i stedet for at spørge switchen. Har du en administreret switch, kan `switchSync snmp` vise hver port med status og trafik.

Ét lille program i ren C. Ingen installation og ingen eksterne biblioteker.

## Download

| Platform | Fil |
|---|---|
| Windows 10/11, 64-bit | [Download](https://github.com/knudkp/switchSync/raw/main/Windows/switchSync.exe) – `Windows/switchSync.exe` |
| Linux pc/server (x86_64) | [Download](https://github.com/knudkp/switchSync/raw/main/Linux/x86_64/switchSync) – `Linux/x86_64/switchSync` |
| Linux ARM 64-bit (Raspberry Pi 64-bit, nyere Sailfish) | [Download](https://github.com/knudkp/switchSync/raw/main/Linux/arm64/switchSync) – `Linux/arm64/switchSync` |
| Linux ARM 32-bit (Raspberry Pi 32-bit, ældre Sailfish) | [Download](https://github.com/knudkp/switchSync/raw/main/Linux/armv7/switchSync) – `Linux/armv7/switchSync` |
| Mac (Intel og Apple Silicon) | [Download](https://github.com/knudkp/switchSync/raw/main/Mac/switchSync) – `Mac/switchSync` |

Klik på **Download** for at hente filen direkte.

**Hele pakken som ZIP** (alle programmer, kildekode og præsentationsside): [Download switchSync-2.2.zip](https://github.com/knudkp/switchSync/raw/main/Download/switchSync-2.2.zip)

`index.html` er en præsentationsside med de samme downloads. Den kan vises med GitHub Pages på `https://knudkp.github.io/switchSync/`.

## Start

- Windows: `switchSync.exe`
- Linux: `chmod +x switchSync` og derefter `./switchSync`
- Mac: `chmod +x switchSync`, `xattr -d com.apple.quarantine switchSync` og derefter `./switchSync`

## Valg

| Valg | Betydning |
|---|---|
| `-t20` | 20 sekunder mellem scanninger (standard 10) |
| `-rc` | Kør hele tiden, til Ctrl+C (standard) |
| `-rs5` | Kør 5 scanninger og stop |
| `/rapport` | Vis en samlet rapport til sidst, efter `-rs` eller ved Ctrl+C |
| `-g` | Vis et gitter med alle adresser |
| `-n` | Slå navneopslag fra |
| `-w600` | Ventetid på svar i millisekunder (standard 600) |
| `-h` | Hjælp |
| `/about` | Om switchSync |

Eksempler:

```
switchSync.exe
switchSync.exe -t20 -rs7 /rapport
switchSync.exe 192.168.1.1 192.168.1.20
switchSync.exe snmp -d -c public 192.168.1.2
```

## Byg selv

Kildekoden ligger i [`Kildekode/`](Kildekode/). Se [`Kildekode/README.md`](Kildekode/README.md).

- Linux: `gcc -O2 -o switchSync switchSync.c -lpthread`
- macOS: `cc -O2 -o switchSync switchSync.c`
- Windows (MinGW): `gcc -O2 -o switchSync.exe switchSync.c -lws2_32 -liphlpapi`

## Om

(C) 2026 - Knud Kjølhede Petersen. SwitchSync er udviklet til Linux, Windows og MAC udstyr.

Ved fair brug, overvej en donation via [paypal.me/knudkp](https://paypal.me/knudkp)

Brug kun switchSync på netværk, du selv ejer eller har lov til at overvåge.
