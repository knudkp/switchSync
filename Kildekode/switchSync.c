/*
 * switchSync.c  –  netværksovervågning i ren C (ingen eksterne biblioteker)
 *
 * Standard-tilstand (virker med en almindelig "dum" switch):
 *   - Pinger alle adresser på det lokale netværk (eller dem du angiver)
 *   - Viser hvilke enheder der er online (grøn) og hvilke der er forsvundet (rød)
 *   - Navn (DNS), MAC-adresse og svartid for hver enhed
 *
 * SNMP-tilstand ("switchSync snmp ...", kræver en administreret switch):
 *   - Henter hele interface-tabellen med GETBULK (virker uanset ifIndex-nummerering)
 *   - Viser kun fysiske porte (ethernet), resten (VLAN, loopback, LAG) filtreres fra
 *   - Portnavne (ifName / ifDescr) og beskrivelser (ifAlias)
 *   - 64-bit trafiktællere (ifHCIn/OutOctets) med fallback til 32-bit
 *   - Trafikhastighed (bit/s) beregnet mellem to opdateringer
 *   - To-rækket layout + SFP/uplink-række med farver
 *   - Flere switche på én gang
 *
 * Byg:
 *   Linux/Sailfish:  gcc -O2 -o switchSync switchSync.c -lpthread
 *   macOS:           cc -O2 -o switchSync switchSync.c
 *   Windows MinGW:   gcc -O2 -o switchSync.exe switchSync.c -lws2_32 -liphlpapi
 *   Windows MSVC:    cl /O2 switchSync.c ws2_32.lib iphlpapi.lib
 */

#ifndef __APPLE__
  #define _DEFAULT_SOURCE
  #define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <signal.h>

#ifdef _WIN32
  #ifndef _WIN32_WINNT
    #define _WIN32_WINNT 0x0600
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <iphlpapi.h>
  #include <icmpapi.h>
  #ifdef _MSC_VER
    #pragma comment(lib, "ws2_32.lib")
    #pragma comment(lib, "iphlpapi.lib")
  #endif
  typedef int socklen_t;
  #define sock_close(s) closesocket(s)
  #define sleep_ms(ms) Sleep(ms)
#else
  #include <unistd.h>
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <poll.h>
  #include <pthread.h>
  #include <ifaddrs.h>
  #include <net/if.h>
  typedef int SOCKET;
  #define INVALID_SOCKET (-1)
  #define sock_close(s) close(s)
  #define sleep_ms(ms) usleep((ms) * 1000)
#endif

#define VERSION        "2.2"
#define MAX_OID        32
#define MAX_VB         128
#define MAX_IF         256
#define MAX_SWITCHES   16
#define PKT_MAX        65536
#define TIMEOUT_MS     1500
#define RETRIES        2

/* ------------------------------------------------------------------ */
/* Tid                                                                 */
/* ------------------------------------------------------------------ */

static double now_sec(void) {
#ifdef _WIN32
    return (double)GetTickCount64() / 1000.0;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
#endif
}

/* ------------------------------------------------------------------ */
/* BER-kodning                                                         */
/* ------------------------------------------------------------------ */

static int enc_len(uint8_t *b, int len) {
    if (len < 128)  { b[0] = (uint8_t)len; return 1; }
    if (len < 256)  { b[0] = 0x81; b[1] = (uint8_t)len; return 2; }
    b[0] = 0x82; b[1] = (uint8_t)(len >> 8); b[2] = (uint8_t)len; return 3;
}

/* Skriv tag + længde + indhold. Returnerer antal bytes. */
static int enc_tlv(uint8_t *out, uint8_t tag, const uint8_t *val, int vlen) {
    int p = 0;
    out[p++] = tag;
    p += enc_len(out + p, vlen);
    if (vlen > 0) memmove(out + p, val, vlen);
    return p + vlen;
}

static int enc_int(uint8_t *out, long v) {
    uint8_t tmp[5];
    int n = 0;
    uint32_t u = (uint32_t)v;
    tmp[0] = (uint8_t)(u >> 24); tmp[1] = (uint8_t)(u >> 16);
    tmp[2] = (uint8_t)(u >> 8);  tmp[3] = (uint8_t)u;
    /* fjern overflødige foranstillede bytes */
    while (n < 3 && ((tmp[n] == 0x00 && !(tmp[n+1] & 0x80)) ||
                     (tmp[n] == 0xff &&  (tmp[n+1] & 0x80)))) n++;
    return enc_tlv(out, 0x02, tmp + n, 4 - n);
}

static int enc_oid(uint8_t *out, const int *oid, int n) {
    uint8_t b[MAX_OID * 5 + 8];
    int p = 0;
    if (n < 2 || n > MAX_OID) return 0;
    b[p++] = (uint8_t)(oid[0] * 40 + oid[1]);
    for (int i = 2; i < n; i++) {
        uint32_t v = (uint32_t)oid[i];
        uint8_t t[5]; int k = 0;
        do { t[k++] = v & 0x7f; v >>= 7; } while (v);
        while (k--) b[p++] = t[k] | (k ? 0x80 : 0);
    }
    if (p > (int)sizeof(b)) return 0;
    return enc_tlv(out, 0x06, b, p);
}

/*
 * Byg en SNMPv2c-forespørgsel.
 *   type 0xA0 = GET, 0xA5 = GETBULK (a = non-repeaters, b = max-repetitions)
 */
static int build_request(uint8_t *pkt, uint8_t type, const char *comm, int reqid,
                         const int (*oids)[MAX_OID], const int *oidn, int count,
                         int a, int b) {
    static uint8_t vbl[4096], pdu[4200];
    uint8_t vb[512], tmp[512];
    int vl = 0, pp = 0, mp = 0;

    for (int i = 0; i < count; i++) {
        if (oidn[i] < 2 || oidn[i] > MAX_OID) return 0;
        int t = enc_oid(tmp, oids[i], oidn[i]);
        tmp[t++] = 0x05; tmp[t++] = 0x00;          /* NULL-værdi */
        int l = enc_tlv(vb, 0x30, tmp, t);
        memcpy(vbl + vl, vb, l); vl += l;
    }

    pp += enc_int(pdu + pp, reqid);
    pp += enc_int(pdu + pp, a);
    pp += enc_int(pdu + pp, b);
    pp += enc_tlv(pdu + pp, 0x30, vbl, vl);

    static uint8_t msg[4400];
    int clen = (int)strlen(comm);
    if (clen > 200) clen = 200;
    mp += enc_int(msg + mp, 1);                    /* version: 1 = v2c */
    mp += enc_tlv(msg + mp, 0x04, (const uint8_t *)comm, clen);
    mp += enc_tlv(msg + mp, type, pdu, pp);

    return enc_tlv(pkt, 0x30, msg, mp);
}

/* ------------------------------------------------------------------ */
/* BER-afkodning                                                       */
/* ------------------------------------------------------------------ */

static int ber_read(const uint8_t *buf, int len, int *pos,
                    uint8_t *tag, const uint8_t **val, int *vlen) {
    int p = *pos;
    if (p + 2 > len) return 0;
    *tag = buf[p++];
    int l = buf[p++];
    if (l & 0x80) {
        int nb = l & 0x7f;
        if (nb == 0 || nb > 3 || p + nb > len) return 0;
        l = 0;
        while (nb--) l = (l << 8) | buf[p++];
    }
    if (l < 0 || p + l > len) return 0;
    *val = buf + p;
    *vlen = l;
    *pos = p + l;
    return 1;
}

typedef struct {
    int oid[MAX_OID];
    int oidn;
    uint8_t type;
    const uint8_t *val;
    int vlen;
} VarBind;

static int dec_oid(const uint8_t *v, int l, int *oid) {
    int n = 0;
    if (l < 1) return 0;
    int f = v[0];
    oid[n++] = f < 40 ? 0 : (f < 80 ? 1 : 2);
    oid[n++] = f - oid[0] * 40;
    uint32_t acc = 0;
    for (int i = 1; i < l && n < MAX_OID; i++) {
        acc = (acc << 7) | (v[i] & 0x7f);
        if (!(v[i] & 0x80)) { oid[n++] = (int)acc; acc = 0; }
    }
    return n;
}

static unsigned long long dec_uint(const uint8_t *v, int l) {
    unsigned long long r = 0;
    for (int i = 0; i < l && i < 9; i++) r = (r << 8) | v[i];
    return r;
}

static long long dec_int(const uint8_t *v, int l) {
    if (l < 1) return 0;
    long long r = (v[0] & 0x80) ? -1 : 0;
    for (int i = 0; i < l && i < 8; i++) r = (long long)(((unsigned long long)r << 8) | v[i]);
    return r;
}

/* Parse et GetResponse. Returnerer antal varbinds eller -1. */
static int parse_response(const uint8_t *buf, int len, int *reqid, int *err,
                          VarBind *vbs, int maxvb) {
    int pos = 0, ipos, ppos, lpos;
    uint8_t tag; const uint8_t *v; int vl;

    if (!ber_read(buf, len, &pos, &tag, &v, &vl) || tag != 0x30) return -1;
    const uint8_t *m = v; int ml = vl; ipos = 0;
    if (!ber_read(m, ml, &ipos, &tag, &v, &vl) || tag != 0x02) return -1;   /* version */
    if (!ber_read(m, ml, &ipos, &tag, &v, &vl) || tag != 0x04) return -1;   /* community */
    if (!ber_read(m, ml, &ipos, &tag, &v, &vl) || tag != 0xA2) return -1;   /* GetResponse */
    const uint8_t *pdu = v; int pl = vl; ppos = 0;
    if (!ber_read(pdu, pl, &ppos, &tag, &v, &vl) || tag != 0x02) return -1;
    *reqid = (int)dec_int(v, vl);
    if (!ber_read(pdu, pl, &ppos, &tag, &v, &vl) || tag != 0x02) return -1;
    *err = (int)dec_int(v, vl);
    if (!ber_read(pdu, pl, &ppos, &tag, &v, &vl) || tag != 0x02) return -1;
    if (!ber_read(pdu, pl, &ppos, &tag, &v, &vl) || tag != 0x30) return -1;
    const uint8_t *list = v; int ll = vl; lpos = 0;

    int n = 0;
    while (lpos < ll && n < maxvb) {
        if (!ber_read(list, ll, &lpos, &tag, &v, &vl) || tag != 0x30) return -1;
        const uint8_t *vb = v; int vbl = vl, bpos = 0;
        if (!ber_read(vb, vbl, &bpos, &tag, &v, &vl) || tag != 0x06) return -1;
        vbs[n].oidn = dec_oid(v, vl, vbs[n].oid);
        if (!ber_read(vb, vbl, &bpos, &tag, &v, &vl)) return -1;
        vbs[n].type = tag;
        vbs[n].val = v;
        vbs[n].vlen = vl;
        n++;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* UDP / SNMP                                                          */
/* ------------------------------------------------------------------ */

static SOCKET udp_open(void) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
#ifdef _WIN32
    DWORD tv = TIMEOUT_MS;                         /* Windows: millisekunder */
#else
    struct timeval tv = { TIMEOUT_MS / 1000, (TIMEOUT_MS % 1000) * 1000 };
#endif
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    return s;
}

static int resolve(const char *host, struct sockaddr_in *out) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, "161", &hints, &res) != 0 || !res) return 0;
    memcpy(out, res->ai_addr, sizeof(*out));
    freeaddrinfo(res);
    return 1;
}

static uint8_t g_resp[PKT_MAX];

/* Send en forespørgsel og vent på svaret med samme request-id. */
static int snmp_request(SOCKET s, const struct sockaddr_in *addr, const uint8_t *req, int rl,
                        int reqid, VarBind *vbs, int maxvb, int *err) {
    for (int attempt = 0; attempt <= RETRIES; attempt++) {
        if (sendto(s, (const char *)req, rl, 0, (const struct sockaddr *)addr, sizeof(*addr)) < 0)
            return -1;
        double deadline = now_sec() + TIMEOUT_MS / 1000.0;
        while (now_sec() < deadline) {
            struct sockaddr_in from; socklen_t fl = sizeof(from);
            int n = recvfrom(s, (char *)g_resp, sizeof(g_resp), 0, (struct sockaddr *)&from, &fl);
            if (n <= 0) break;                     /* timeout */
            if (from.sin_addr.s_addr != addr->sin_addr.s_addr) continue;
            int rid = 0;
            int cnt = parse_response(g_resp, n, &rid, err, vbs, maxvb);
            if (cnt < 0 || rid != reqid) continue; /* gammelt/ukendt svar */
            return cnt;
        }
    }
    return -1;
}

static int next_reqid(void) {
    static int id = 0;
    if (!id) id = (int)(time(NULL) & 0x3fffffff);
    id = (id + 1) & 0x3fffffff;
    return id;
}

/* ------------------------------------------------------------------ */
/* Datamodel                                                           */
/* ------------------------------------------------------------------ */

typedef struct {
    int ifindex;
    int type;
    int admin, oper;
    char descr[64];
    char name[32];
    char alias[64];
    unsigned long long in32, out32, inhc, outhc;
    int have_hc;
    /* til hastighedsberegning */
    unsigned long long prev_in, prev_out;
    double prev_t;
    int have_prev;
    double rate_in, rate_out;      /* bit/s */
    int have_rate;
} Iface;

typedef struct {
    char host[128];
    char label[16];
    char sysname[64];
    struct sockaddr_in addr;
    int resolved;
    int ok;
    char errmsg[64];
    Iface ifs[MAX_IF];
    int nifs;
    int ports[MAX_IF];             /* indeks i ifs[] for fysiske porte */
    int nports;
    int bulk_reps;
} Switch;

static Iface *get_iface(Switch *sw, int ifindex) {
    for (int i = 0; i < sw->nifs; i++)
        if (sw->ifs[i].ifindex == ifindex) return &sw->ifs[i];
    if (sw->nifs >= MAX_IF) return NULL;
    Iface *f = &sw->ifs[sw->nifs++];
    memset(f, 0, sizeof(*f));
    f->ifindex = ifindex;
    return f;
}

static void copy_str(char *dst, int dsz, const uint8_t *v, int l) {
    int n = 0;
    for (int i = 0; i < l && n < dsz - 1; i++)
        if (v[i] >= 32 && v[i] != 127) dst[n++] = (char)v[i];   /* filtrér kontroltegn */
    while (n > 0 && dst[n-1] == ' ') n--;
    dst[n] = 0;
}

/* Kolonner der hentes med GETBULK */
enum { C_DESCR, C_TYPE, C_ADMIN, C_OPER, C_IN, C_OUT, C_NAME, C_HCIN, C_HCOUT, C_ALIAS, NCOLS };

static const int col_base[NCOLS][12] = {
    {1,3,6,1,2,1,2,2,1,2},          /* ifDescr       */
    {1,3,6,1,2,1,2,2,1,3},          /* ifType        */
    {1,3,6,1,2,1,2,2,1,7},          /* ifAdminStatus */
    {1,3,6,1,2,1,2,2,1,8},          /* ifOperStatus  */
    {1,3,6,1,2,1,2,2,1,10},         /* ifInOctets    */
    {1,3,6,1,2,1,2,2,1,16},         /* ifOutOctets   */
    {1,3,6,1,2,1,31,1,1,1,1},       /* ifName        */
    {1,3,6,1,2,1,31,1,1,1,6},       /* ifHCInOctets  */
    {1,3,6,1,2,1,31,1,1,1,10},      /* ifHCOutOctets */
    {1,3,6,1,2,1,31,1,1,1,18},      /* ifAlias       */
};
static const int col_len[NCOLS] = {10,10,10,10,10,10,11,11,11,11};

static int oid_cmp(const int *a, int an, const int *b, int bn) {
    for (int i = 0; i < an && i < bn; i++)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return an - bn;
}

static void store_value(Iface *f, int col, const VarBind *vb) {
    switch (col) {
    case C_DESCR: copy_str(f->descr, sizeof(f->descr), vb->val, vb->vlen); break;
    case C_NAME:  copy_str(f->name,  sizeof(f->name),  vb->val, vb->vlen); break;
    case C_ALIAS: copy_str(f->alias, sizeof(f->alias), vb->val, vb->vlen); break;
    case C_TYPE:  f->type  = (int)dec_int(vb->val, vb->vlen); break;
    case C_ADMIN: f->admin = (int)dec_int(vb->val, vb->vlen); break;
    case C_OPER:  f->oper  = (int)dec_int(vb->val, vb->vlen); break;
    case C_IN:    f->in32  = dec_uint(vb->val, vb->vlen); break;
    case C_OUT:   f->out32 = dec_uint(vb->val, vb->vlen); break;
    case C_HCIN:  f->inhc  = dec_uint(vb->val, vb->vlen); f->have_hc |= 1; break;
    case C_HCOUT: f->outhc = dec_uint(vb->val, vb->vlen); f->have_hc |= 2; break;
    }
}

static int is_physical(int t) {
    return t == 6 || t == 62 || t == 69 || t == 117;   /* ethernetCsmacd, fastEther(FX), gigabitEthernet */
}

static int fetch_sysname(SOCKET s, Switch *sw, const char *comm) {
    static const int oid[1][MAX_OID] = {{1,3,6,1,2,1,1,5,0}};
    static const int n[1] = {9};
    uint8_t req[1024];
    VarBind vb[2];
    int err = 0, rid = next_reqid();
    int rl = build_request(req, 0xA0, comm, rid, oid, n, 1, 0, 0);
    int cnt = snmp_request(s, &sw->addr, req, rl, rid, vb, 2, &err);
    if (cnt < 1) return 0;
    if (err == 0 && vb[0].type == 0x04) copy_str(sw->sysname, sizeof(sw->sysname), vb[0].val, vb[0].vlen);
    return 1;
}

static int poll_switch(SOCKET s, Switch *sw, const char *comm) {
    sw->ok = 0;
    sw->errmsg[0] = 0;
    if (!sw->resolved) {
        if (!resolve(sw->host, &sw->addr)) { strcpy(sw->errmsg, "kan ikke slå navnet op"); return 0; }
        sw->resolved = 1;
    }
    if (!fetch_sysname(s, sw, comm)) { strcpy(sw->errmsg, "intet svar (tjek IP/community)"); return 0; }

    /* Nulstil "set i denne runde"-data, men behold historik til hastighed */
    for (int i = 0; i < sw->nifs; i++) {
        Iface *f = &sw->ifs[i];
        f->have_hc = 0; f->name[0] = 0; f->alias[0] = 0; f->type = 0;
    }

    int cur[NCOLS][MAX_OID], curn[NCOLS], done[NCOLS];
    for (int c = 0; c < NCOLS; c++) {
        memcpy(cur[c], col_base[c], sizeof(int) * col_len[c]);
        curn[c] = col_len[c];
        done[c] = 0;
    }
    if (sw->bulk_reps <= 0) sw->bulk_reps = 8;

    static uint8_t req[4096];
    static VarBind vbs[MAX_VB];
    int guard = 0;

    for (;;) {
        int act[NCOLS], na = 0;
        static int oids[NCOLS][MAX_OID];
        int on[NCOLS];
        for (int c = 0; c < NCOLS; c++) if (!done[c]) {
            memcpy(oids[na], cur[c], sizeof(int) * curn[c]);
            on[na] = curn[c];
            act[na++] = c;
        }
        if (na == 0) break;
        if (++guard > 500) break;

        int reps = sw->bulk_reps;
        if (reps * na > MAX_VB) reps = MAX_VB / na;
        int rid = next_reqid(), err = 0;
        int rl = build_request(req, 0xA5, comm, rid, (const int (*)[MAX_OID])oids, on, na, 0, reps);
        int cnt = snmp_request(s, &sw->addr, req, rl, rid, vbs, MAX_VB, &err);

        if (cnt < 0 || err == 1 /* tooBig */) {
            if (sw->bulk_reps > 1) { sw->bulk_reps = 1; continue; }   /* prøv med mindre svar */
            strcpy(sw->errmsg, cnt < 0 ? "timeout under hentning" : "svar for stort");
            return 0;
        }
        if (err != 0) { snprintf(sw->errmsg, sizeof(sw->errmsg), "SNMP-fejl %d", err); return 0; }
        if (cnt == 0) break;

        for (int j = 0; j < cnt; j++) {
            int c = act[j % na];
            if (done[c]) continue;
            VarBind *vb = &vbs[j];
            if (vb->type == 0x80 || vb->type == 0x81 || vb->type == 0x82 ||
                vb->oidn != col_len[c] + 1 ||
                oid_cmp(vb->oid, col_len[c], col_base[c], col_len[c]) != 0 ||
                oid_cmp(vb->oid, vb->oidn, cur[c], curn[c]) <= 0) {
                done[c] = 1;                       /* ude af kolonnen */
                continue;
            }
            memcpy(cur[c], vb->oid, sizeof(int) * vb->oidn);
            curn[c] = vb->oidn;
            Iface *f = get_iface(sw, vb->oid[col_len[c]]);
            if (f) store_value(f, c, vb);
        }
    }

    /* Sortér efter ifIndex */
    for (int i = 1; i < sw->nifs; i++) {
        Iface t = sw->ifs[i]; int j = i - 1;
        while (j >= 0 && sw->ifs[j].ifindex > t.ifindex) { sw->ifs[j+1] = sw->ifs[j]; j--; }
        sw->ifs[j+1] = t;
    }

    /* Vælg fysiske porte; fallback: alt undtagen loopback */
    sw->nports = 0;
    for (int i = 0; i < sw->nifs; i++)
        if (is_physical(sw->ifs[i].type)) sw->ports[sw->nports++] = i;
    if (sw->nports == 0)
        for (int i = 0; i < sw->nifs; i++)
            if (sw->ifs[i].type != 24 && sw->ifs[i].type != 0) sw->ports[sw->nports++] = i;

    /* Hastigheder */
    double t = now_sec();
    for (int i = 0; i < sw->nifs; i++) {
        Iface *f = &sw->ifs[i];
        int hc = (f->have_hc == 3);
        unsigned long long in = hc ? f->inhc : f->in32, out = hc ? f->outhc : f->out32;
        f->have_rate = 0;
        if (f->have_prev && t > f->prev_t) {
            double dt = t - f->prev_t;
            unsigned long long di, dout;
            if (hc) {
                di   = in  >= f->prev_in  ? in  - f->prev_in  : 0;
                dout = out >= f->prev_out ? out - f->prev_out : 0;
            } else {                               /* 32-bit tæller kan wrappe */
                di   = (in  - f->prev_in)  & 0xffffffffULL;
                dout = (out - f->prev_out) & 0xffffffffULL;
            }
            f->rate_in = di * 8.0 / dt;
            f->rate_out = dout * 8.0 / dt;
            f->have_rate = 1;
        }
        f->prev_in = in; f->prev_out = out; f->prev_t = t; f->have_prev = 1;
    }

    sw->ok = 1;
    return 1;
}

/* ------------------------------------------------------------------ */
/* Visning                                                             */
/* ------------------------------------------------------------------ */

#define C_RST  "\033[0m"
#define C_BOLD "\033[1m"
#define C_GRN  "\033[32m"
#define C_RED  "\033[31m"
#define C_YEL  "\033[33m"
#define C_GRY  "\033[90m"

static const char *port_color(const Iface *f) {
    if (f->admin == 2) return C_GRY;               /* slået fra */
    if (f->oper == 1)  return C_GRN;               /* up */
    if (f->oper == 2 || f->oper == 7) return C_RED;/* down / lowerLayerDown */
    return C_YEL;                                  /* andet (testing, dormant, ...) */
}

static const char *oper_text(const Iface *f) {
    if (f->admin == 2) return "disabled";
    switch (f->oper) {
    case 1: return "up";       case 2: return "down";    case 3: return "testing";
    case 5: return "dormant";  case 6: return "notPresent"; case 7: return "lowerDown";
    default: return "unknown";
    }
}

static void fmt_rate(char *buf, int sz, double bps, int valid) {
    if (!valid)            snprintf(buf, sz, "-");
    else if (bps >= 1e9)   snprintf(buf, sz, "%.2f Gbit/s", bps / 1e9);
    else if (bps >= 1e6)   snprintf(buf, sz, "%.1f Mbit/s", bps / 1e6);
    else if (bps >= 1e3)   snprintf(buf, sz, "%.1f kbit/s", bps / 1e3);
    else                   snprintf(buf, sz, "%.0f bit/s", bps);
}

static void print_row(const Switch *sw, int from, int to) {
    printf("  ");
    for (int i = from; i < to; i++)
        printf("%s%3d" C_RST, port_color(&sw->ifs[sw->ports[i]]), i + 1);
    printf("\n");
}

static void draw_switch(const Switch *sw, int details) {
    printf("\n" C_BOLD "%s" C_RST "  %s", sw->label, sw->host);
    if (sw->sysname[0]) printf("  \"%s\"", sw->sysname);
    printf("\n");

    if (!sw->ok) {
        printf("  " C_RED "Fejl: %s" C_RST "\n", sw->errmsg);
        return;
    }
    int n = sw->nports;
    if (n == 0) { printf("  (ingen porte fundet)\n"); return; }

    /* Bestem antal "kobberporte" og SFP/uplinks */
    int base;
    if (n > 48)                base = 48;
    else if (n > 24 && n <= 28) base = 24;
    else if (n > 8 && n <= 12)  base = 8;
    else if (n > 16 && n <= 20) base = 16;
    else                        base = n;

    if (base > 12) {
        int half = (base + 1) / 2;
        print_row(sw, 0, half);
        print_row(sw, half, base);
    } else {
        print_row(sw, 0, base);
    }
    if (n > base) {
        printf("  SFP:");
        for (int i = base; i < n; i++)
            printf("%s%3d" C_RST, port_color(&sw->ifs[sw->ports[i]]), i + 1);
        printf("\n");
    }

    int up = 0, down = 0, dis = 0, rv = 0;
    double rin = 0, rout = 0;
    for (int i = 0; i < n; i++) {
        const Iface *f = &sw->ifs[sw->ports[i]];
        if (f->admin == 2) dis++;
        else if (f->oper == 1) up++;
        else down++;
        if (f->have_rate) { rin += f->rate_in; rout += f->rate_out; rv = 1; }
    }
    char a[32], b[32];
    fmt_rate(a, sizeof(a), rin, rv);
    fmt_rate(b, sizeof(b), rout, rv);
    printf("  Up: " C_GRN "%d" C_RST "  Down: " C_RED "%d" C_RST "  Disabled: " C_GRY "%d" C_RST
           "   Ind: %s  Ud: %s\n", up, down, dis, a, b);

    if (details) {
        printf("  " C_BOLD "%4s %-20s %-10s %14s %14s  %s" C_RST "\n",
               "Nr", "Navn", "Status", "Ind", "Ud", "Beskrivelse");
        for (int i = 0; i < n; i++) {
            const Iface *f = &sw->ifs[sw->ports[i]];
            const char *nm = f->name[0] ? f->name : f->descr;
            fmt_rate(a, sizeof(a), f->rate_in, f->have_rate);
            fmt_rate(b, sizeof(b), f->rate_out, f->have_rate);
            printf("  %4d %-20.20s %s%-10s" C_RST " %14s %14s  %s\n",
                   i + 1, nm, port_color(f), oper_text(f), a, b, f->alias);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Main                                                                */
/* ------------------------------------------------------------------ */

/* Læs et talvalg skrevet både som "-t20" og "-t 20".
 * Returnerer 1 hvis argumentet er valget; *bad sættes ved ugyldig værdi. */
static int num_opt(int argc, char **argv, int *i, const char *prefix, int *val, int *bad) {
    size_t n = strlen(prefix);
    const char *a = argv[*i];
    if (strncmp(a, prefix, n) != 0) return 0;
    const char *rest = a + n;
    if (!*rest) {
        if (*i + 1 >= argc) { *bad = 1; return 1; }
        rest = argv[++*i];
    }
    char *end;
    long v = strtol(rest, &end, 10);
    if (end == rest || *end || v < 1 || v > 100000) { *bad = 1; return 1; }
    *val = (int)v;
    return 1;
}

/* Ctrl+C-håndtering (bruges kun med /rapport, så rapporten kan vises til sidst) */
static volatile sig_atomic_t g_stop = 0;
static int g_report = 0;

#ifdef _WIN32
static BOOL WINAPI ctrl_handler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) { g_stop = 1; return TRUE; }
    return FALSE;
}
static void install_stop_handler(void) { SetConsoleCtrlHandler(ctrl_handler, TRUE); }
#else
static void on_sigint(int sig) { (void)sig; g_stop = 1; }
static void install_stop_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigint;
    sigaction(SIGINT, &sa, NULL);
}
#endif

/* Vent i små bidder, så Ctrl+C reagerer med det samme */
static void wait_interval(int sec) {
    for (int ms = 0; ms < sec * 1000 && !g_stop; ms += 100) sleep_ms(100);
}

static int is_report_opt(const char *a) {
    return !strcmp(a, "/rapport") || !strcmp(a, "-rapport") || !strcmp(a, "--rapport");
}

static void wait_msg(int round, int max_rounds, int interval) {
    const char *stop = g_report ? "Ctrl+C for at stoppe og se rapporten" : "Ctrl+C for at stoppe";
    if (max_rounds)
        printf("Scan %d af %d – næste om %d sek.  (%s)\n", round, max_rounds, interval, stop);
    else
        printf("Kører hele tiden – scanner hvert %d. sekund  (%s)\n", interval, stop);
    fflush(stdout);
}

static void snmp_usage(const char *prog) {
    fprintf(stderr,
        "switchSync " VERSION " - SNMP-tilstand (kræver en administreret switch)\n\n"
        "Brug: %s [valg] <switch1> [switch2 ...] [community]\n\n"
        "Valg:\n"
        "  -c <community>  SNMP community (standard: public)\n"
        "  -t<sek>         tid mellem scanninger, fx -t20 (standard: 8)\n"
        "  -rc             kør hele tiden, til du trykker Ctrl+C (standard)\n"
        "  -rs<antal>      kør et bestemt antal scanninger, fx -rs5\n"
        "  -d              vis detaljer pr. port (navn, status, trafik)\n"
        "  -h              vis denne hjælp\n\n"
        "Eksempel: %s -d -c mycommunity 192.168.1.10 192.168.1.11\n",
        prog, prog);
}

static int looks_like_host(const char *s) {
    return strchr(s, '.') != NULL;                 /* IP-adresse eller FQDN */
}

static int snmp_main(int argc, char **argv) {
#ifdef _WIN32
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0) { fprintf(stderr, "Winsock fejl\n"); return 1; }
    SetConsoleOutputCP(CP_UTF8);
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (GetConsoleMode(h, &mode)) SetConsoleMode(h, mode | 0x0004 /* VT-processing */);
#endif

    const char *comm = "public";
    int interval = 8, details = 0, max_rounds = 0, bad = 0;
    static Switch switches[MAX_SWITCHES];
    int nsw = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help") || !strcmp(a, "/?")) { snmp_usage("switchSync snmp"); return 0; }
        else if (is_report_opt(a)) { fprintf(stderr, "/rapport findes kun i ping-tilstand (uden \"snmp\")\n"); return 1; }
        else if (!strcmp(a, "-c") && i + 1 < argc) comm = argv[++i];
        else if (num_opt(argc, argv, &i, "-t", &interval, &bad) ||
                 num_opt(argc, argv, &i, "-i", &interval, &bad) ||
                 num_opt(argc, argv, &i, "-rs", &max_rounds, &bad)) {
            if (bad) { fprintf(stderr, "Ugyldig værdi: %s\n", a); return 1; }
        }
        else if (!strcmp(a, "-rc")) max_rounds = 0;
        else if (!strcmp(a, "-d")) details = 1;
        else if (!strcmp(a, "-1")) max_rounds = 1;
        else if (a[0] == '-') { fprintf(stderr, "Ukendt valg: %s\n\n", a); snmp_usage("switchSync snmp"); return 1; }
        else if (looks_like_host(a)) {
            if (nsw >= MAX_SWITCHES) { fprintf(stderr, "Maks %d switche\n", MAX_SWITCHES); return 1; }
            Switch *sw = &switches[nsw];
            memset(sw, 0, sizeof(*sw));
            snprintf(sw->host, sizeof(sw->host), "%s", a);
            snprintf(sw->label, sizeof(sw->label), "SW%d", nsw + 1);
            nsw++;
        }
        else comm = a;                             /* bagudkompatibelt: community uden -c */
    }

    if (nsw == 0) { snmp_usage("switchSync snmp"); return 1; }

    SOCKET sock = udp_open();
    if (sock == INVALID_SOCKET) { fprintf(stderr, "Socket fejl\n"); return 1; }

    for (int round = 1; ; round++) {
        for (int i = 0; i < nsw; i++) poll_switch(sock, &switches[i], comm);

        /* Ryd skærmen først når data er klar – undgår blank skærm under hentning.
         * Ved et fast antal scanninger (-rs) beholdes alle resultater på skærmen. */
        if (!max_rounds) printf("\033[H\033[2J");
        else if (round > 1) printf("\n------------------------------------------------------------\n");
        time_t now = time(NULL);
        char ts[32];
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", localtime(&now));
        printf(C_BOLD "switchSync" C_RST "  %d switch(e)  community: %s  opdateret: %s\n", nsw, comm, ts);

        for (int i = 0; i < nsw; i++) draw_switch(&switches[i], details);

        printf("\n" C_GRN "grøn" C_RST "=up  " C_RED "rød" C_RST "=down  "
               C_GRY "grå" C_RST "=slået fra  " C_YEL "gul" C_RST "=andet\n");
        if (max_rounds && round >= max_rounds) break;
        wait_msg(round, max_rounds, interval);
        sleep_ms(interval * 1000);
    }

    sock_close(sock);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}

/* ================================================================== */
/* PING-TILSTAND – virker med en almindelig ("dum") switch             */
/* ================================================================== */

#define MAX_HOSTS    4096
#define MAX_THREADS  64

typedef struct {
    uint32_t ip;                   /* værtsrækkefølge (host byte order) */
    char label[64];                /* som brugeren skrev det, ellers tom */
    int explicit_host;             /* angivet enkeltvis -> vis altid */
    int in_range;                  /* del af et netværk/interval -> vises i gitteret */
    char name[96];
    char mac[24];
    int name_done, mac_done;
    /* resultat fra seneste runde (skrives af tråde) */
    int r_online, r_rtt;
    /* tilstand (opdateres i hovedtråden) */
    int online, ever_online, rtt;
    time_t first_seen, changed;
    /* statistik til rapporten */
    int n_ok, rtt_min, rtt_max, changes, last_r, change_scan;
    long long rtt_sum;
    uint64_t hist;                 /* bit 0 = seneste scanning */
} Host;

static Host  g_hosts[MAX_HOSTS];
static int   g_nhosts;
static int   g_timeout_ms = 600;
static int   g_lookup = 1;
static uint32_t g_own_ip;

#ifdef _WIN32
static volatile LONG g_next;
static int take_next(void) { return (int)InterlockedIncrement(&g_next) - 1; }
#else
static volatile int g_next;
static int take_next(void) { return __sync_fetch_and_add(&g_next, 1); }
#endif

static void ip_str(uint32_t ip, char *buf, int sz) {
    snprintf(buf, sz, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}

static int parse_ip(const char *s, uint32_t *out) {
    unsigned a, b, c, d; char extra;
    if (sscanf(s, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return 0;
    if (a > 255 || b > 255 || c > 255 || d > 255) return 0;
    *out = (a << 24) | (b << 16) | (c << 8) | d;
    return 1;
}

/* Navn (omvendt DNS) */
static void lookup_name(Host *h) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(h->ip);
    char buf[NI_MAXHOST];
    if (getnameinfo((struct sockaddr *)&sa, sizeof(sa), buf, sizeof(buf), NULL, 0, NI_NAMEREQD) == 0)
        snprintf(h->name, sizeof(h->name), "%.95s", buf);
    h->name_done = 1;
}

/* ------------------------- Windows ------------------------------- */
#ifdef _WIN32

static int ping_once(HANDLE icmp, uint32_t ip, int *rtt) {
    char data[32] = "switchSync";
    unsigned char reply[sizeof(ICMP_ECHO_REPLY) + sizeof(data) + 64];
    DWORD r = IcmpSendEcho(icmp, htonl(ip), data, sizeof(data), NULL, reply, sizeof(reply), g_timeout_ms);
    if (r == 0) return 0;
    PICMP_ECHO_REPLY e = (PICMP_ECHO_REPLY)reply;
    if (e->Status != IP_SUCCESS || e->Address != htonl(ip)) return 0;
    *rtt = (int)e->RoundTripTime;
    return 1;
}

static void lookup_mac(Host *h) {
    ULONG mac[2] = {0, 0}, len = 6;
    if (SendARP(htonl(h->ip), 0, mac, &len) == NO_ERROR && len == 6) {
        unsigned char *m = (unsigned char *)mac;
        snprintf(h->mac, sizeof(h->mac), "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    }
    h->mac_done = 1;
}

static DWORD WINAPI ping_worker(LPVOID arg) {
    (void)arg;
    HANDLE icmp = IcmpCreateFile();
    if (icmp == INVALID_HANDLE_VALUE) return 0;
    for (;;) {
        int i = take_next();
        if (i >= g_nhosts) break;
        Host *h = &g_hosts[i];
        int rtt = 0, ok = ping_once(icmp, h->ip, &rtt) || ping_once(icmp, h->ip, &rtt);
        h->r_online = ok; h->r_rtt = rtt;
        if (ok) {
            if (!h->mac_done) lookup_mac(h);
            if (g_lookup && !h->name_done) lookup_name(h);
        }
    }
    IcmpCloseHandle(icmp);
    return 0;
}

static void run_scan(void) {
    HANDLE th[MAX_THREADS];
    int nt = g_nhosts < MAX_THREADS ? g_nhosts : MAX_THREADS, started = 0;
    g_next = 0;
    for (int i = 0; i < nt; i++) {
        th[started] = CreateThread(NULL, 0, ping_worker, NULL, 0, NULL);
        if (th[started]) started++;
    }
    if (started == 0) ping_worker(NULL);
    for (int i = 0; i < started; i++) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
}

static int detect_subnet(uint32_t *ip, int *prefix) {
    ULONG sz = 32768;
    IP_ADAPTER_ADDRESSES *aa = malloc(sz), *a;
    if (!aa) return 0;
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, NULL, aa, &sz) == ERROR_BUFFER_OVERFLOW) {
        free(aa); aa = malloc(sz);
        if (!aa) return 0;
    }
    int found = 0;
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, NULL, aa, &sz) == NO_ERROR) {
        /* først: et aktivt kort med gateway (det "rigtige" netværk), ellers et hvilket som helst aktivt */
        for (int pass = 0; pass < 2 && !found; pass++) {
            for (a = aa; a && !found; a = a->Next) {
                if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
                if (pass == 0 && !a->FirstGatewayAddress) continue;
                for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
                    struct sockaddr_in *sin = (struct sockaddr_in *)u->Address.lpSockaddr;
                    if (sin->sin_family != AF_INET) continue;
                    uint32_t v = ntohl(sin->sin_addr.s_addr);
                    if ((v >> 16) == 0xA9FE) continue;     /* 169.254.x.x */
                    *ip = v; *prefix = u->OnLinkPrefixLength; found = 1; break;
                }
            }
        }
    }
    free(aa);
    return found;
}

/* ------------------------- Linux / POSIX ------------------------- */
#else

static uint16_t icmp_cksum(const uint8_t *p, int len) {
    uint32_t s = 0;
    for (int i = 0; i + 1 < len; i += 2) s += (p[i] << 8) | p[i+1];
    if (len & 1) s += p[len-1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

static int g_icmp_raw = -1;        /* -1 = ukendt, 0 = DGRAM (uden root), 1 = RAW */

static int icmp_open(int *raw) {
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (s >= 0) { *raw = 0; return s; }
    s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    *raw = 1;
    return s;
}

static volatile int g_seq;

static int ping_once(int s, int raw, uint32_t ip, int *rtt) {
    uint8_t pkt[64];
    uint16_t seq = (uint16_t)__sync_add_and_fetch(&g_seq, 1);
    uint16_t id = (uint16_t)(getpid() & 0xffff);
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 8;                                    /* echo request */
    pkt[4] = id >> 8; pkt[5] = id & 0xff;
    pkt[6] = seq >> 8; pkt[7] = seq & 0xff;
    memcpy(pkt + 8, "switchSync", 10);
    uint16_t ck = icmp_cksum(pkt, 32);
    pkt[2] = ck >> 8; pkt[3] = ck & 0xff;

    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = htonl(ip);
    double t0 = now_sec();
    if (sendto(s, pkt, 32, 0, (struct sockaddr *)&to, sizeof(to)) < 0) return 0;

    double deadline = t0 + g_timeout_ms / 1000.0;
    for (;;) {
        int left = (int)((deadline - now_sec()) * 1000);
        if (left <= 0) return 0;
        struct pollfd pfd = { s, POLLIN, 0 };
        if (poll(&pfd, 1, left) <= 0) return 0;
        uint8_t buf[1500];
        struct sockaddr_in from; socklen_t fl = sizeof(from);
        int n = recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) continue;
        if (from.sin_addr.s_addr != to.sin_addr.s_addr) continue;
        uint8_t *ic = buf; int il = n;
        if ((buf[0] >> 4) == 4) {                  /* IP-header med (RAW, og DGRAM på macOS) */
            int hl = (buf[0] & 0x0f) * 4;
            if (hl < 20 || n < hl + 8) continue;
            ic = buf + hl; il = n - hl;
        }
        if (il < 8 || ic[0] != 0) continue;        /* echo reply */
        if (((ic[6] << 8) | ic[7]) != seq) continue;
        if (raw && ((ic[4] << 8) | ic[5]) != id) continue;
        *rtt = (int)((now_sec() - t0) * 1000 + 0.5);
        return 1;
    }
}

static void lookup_mac(Host *h) {
    FILE *f = fopen("/proc/net/arp", "r");
    char line[256], ipb[32];
    ip_str(h->ip, ipb, sizeof(ipb));
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            char a[64], hw[64], fl[16], mac[64];
            if (sscanf(line, "%63s %63s %15s %63s", a, hw, fl, mac) == 4 && !strcmp(a, ipb) &&
                strcmp(mac, "00:00:00:00:00:00") != 0) {
                snprintf(h->mac, sizeof(h->mac), "%.23s", mac);
                break;
            }
        }
        fclose(f);
    }
    h->mac_done = 1;
}

static void *ping_worker(void *arg) {
    (void)arg;
    int raw;
    int s = icmp_open(&raw);
    if (s < 0) return NULL;
    for (;;) {
        int i = take_next();
        if (i >= g_nhosts) break;
        Host *h = &g_hosts[i];
        int rtt = 0, ok = ping_once(s, raw, h->ip, &rtt) || ping_once(s, raw, h->ip, &rtt);
        h->r_online = ok; h->r_rtt = rtt;
        if (ok) {
            if (!h->mac_done) lookup_mac(h);
            if (g_lookup && !h->name_done) lookup_name(h);
        }
    }
    close(s);
    return NULL;
}

static void run_scan(void) {
    pthread_t th[MAX_THREADS];
    int nt = g_nhosts < MAX_THREADS ? g_nhosts : MAX_THREADS, started = 0;
    g_next = 0;
    for (int i = 0; i < nt; i++)
        if (pthread_create(&th[started], NULL, ping_worker, NULL) == 0) started++;
    if (started == 0) ping_worker(NULL);
    for (int i = 0; i < started; i++) pthread_join(th[i], NULL);
}

static int detect_subnet(uint32_t *ip, int *prefix) {
    struct ifaddrs *ifa, *i;
    int found = 0;
    if (getifaddrs(&ifa) != 0) return 0;
    for (i = ifa; i && !found; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !i->ifa_netmask) continue;
        if (!(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK)) continue;
        uint32_t v = ntohl(((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr);
        uint32_t m = ntohl(((struct sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr);
        int p = 0;
        while (p < 32 && (m & (0x80000000u >> p))) p++;
        *ip = v; *prefix = p; found = 1;
    }
    freeifaddrs(ifa);
    return found;
}
#endif

/* ------------------------- fælles -------------------------------- */

static int add_host(uint32_t ip, const char *label, int explicit_host) {
    for (int i = 0; i < g_nhosts; i++)
        if (g_hosts[i].ip == ip) {
            if (!explicit_host) g_hosts[i].in_range = 1;
            if (explicit_host) {
                g_hosts[i].explicit_host = 1;
                if (label) snprintf(g_hosts[i].label, sizeof(g_hosts[i].label), "%s", label);
            }
            return 1;
        }
    if (g_nhosts >= MAX_HOSTS) return 0;
    Host *h = &g_hosts[g_nhosts++];
    memset(h, 0, sizeof(*h));
    h->ip = ip;
    h->explicit_host = explicit_host;
    h->in_range = !explicit_host;
    if (label) snprintf(h->label, sizeof(h->label), "%s", label);
    return 1;
}

static int add_range(uint32_t from, uint32_t to) {
    if (to < from) { uint32_t t = from; from = to; to = t; }
    if (to - from + 1 > MAX_HOSTS) { fprintf(stderr, "For mange adresser (maks %d)\n", MAX_HOSTS); return 0; }
    for (uint32_t ip = from; ; ip++) {
        if (!add_host(ip, NULL, 0)) return 0;
        if (ip == to) break;
    }
    return 1;
}

static int add_subnet(uint32_t ip, int prefix) {
    if (prefix < 1 || prefix > 32) return 0;
    uint32_t mask = prefix == 32 ? 0xffffffffu : ~(0xffffffffu >> prefix);
    uint32_t net = ip & mask, bc = net | ~mask;
    if (prefix <= 30) return add_range(net + 1, bc - 1);   /* uden netværks- og broadcastadresse */
    return add_range(net, bc);
}

/* Fortolk et argument: IP, IP/prefix, IP-slut, IP-IP eller værtsnavn */
static int add_target(const char *a) {
    char buf[128];
    snprintf(buf, sizeof(buf), "%s", a);
    char *slash = strchr(buf, '/'), *dash = strchr(buf, '-');
    uint32_t ip, ip2;
    if (slash) {
        *slash = 0;
        if (!parse_ip(buf, &ip)) return 0;
        return add_subnet(ip, atoi(slash + 1));
    }
    if (dash && parse_ip((*dash = 0, buf), &ip)) {
        if (parse_ip(dash + 1, &ip2)) return add_range(ip, ip2);
        int last = atoi(dash + 1);
        if (last < 0 || last > 255) return 0;
        return add_range(ip, (ip & 0xffffff00u) | (uint32_t)last);
    }
    if (dash) *dash = '-';
    if (parse_ip(buf, &ip)) return add_host(ip, NULL, 1);
    struct sockaddr_in sa;
    if (!resolve(buf, &sa)) return 0;
    return add_host(ntohl(sa.sin_addr.s_addr), buf, 1);
}

static int host_cmp(const void *a, const void *b) {
    uint32_t x = ((const Host *)a)->ip, y = ((const Host *)b)->ip;
    return x < y ? -1 : x > y;
}

static void update_state(int scan) {
    time_t now = time(NULL);
    for (int i = 0; i < g_nhosts; i++) {
        Host *h = &g_hosts[i];
        /* statistik */
        if (scan == 1) h->last_r = -1;
        h->hist = (h->hist << 1) | (h->r_online ? 1 : 0);
        if (h->r_online) {
            if (!h->n_ok || h->r_rtt < h->rtt_min) h->rtt_min = h->r_rtt;
            if (!h->n_ok || h->r_rtt > h->rtt_max) h->rtt_max = h->r_rtt;
            h->rtt_sum += h->r_rtt;
            h->n_ok++;
        }
        if (h->last_r >= 0 && h->last_r != h->r_online) { h->changes++; h->change_scan = scan; }
        h->last_r = h->r_online;

        if (h->r_online) {
            if (!h->ever_online) h->first_seen = now;
            if (!h->online) h->changed = now;
            h->online = 1; h->ever_online = 1; h->rtt = h->r_rtt;
        } else {
            if (h->online || !h->changed) h->changed = now;
            h->online = 0;
        }
    }
}

static void fmt_time(time_t t, char *buf, int sz) {
    struct tm *tm = localtime(&t);
    if (!tm) { snprintf(buf, sz, "?"); return; }
    time_t now = time(NULL);
    if (now - t < 20 * 3600) strftime(buf, sz, "%H:%M:%S", tm);
    else strftime(buf, sz, "%d-%m %H:%M", tm);
}

static void draw_grid(void) {
    int col = 0;
    printf("\n");
    for (int i = 0; i < g_nhosts; i++) {
        const Host *h = &g_hosts[i];
        if (!h->in_range) continue;
        if (col == 0) printf("  ");
        const char *c = h->online ? C_GRN : (h->ever_online ? C_RED : C_GRY);
        printf("%s%4u" C_RST, c, h->ip & 255);
        if (++col == 16) { printf("\n"); col = 0; }
    }
    if (col) printf("\n");
}

static void draw_hosts(const char *title, int grid, int round) {
    int on = 0, gone = 0, shown = 0;
    for (int i = 0; i < g_nhosts; i++) {
        if (g_hosts[i].online) on++;
        else if (g_hosts[i].ever_online || g_hosts[i].explicit_host) gone++;
    }
    time_t now = time(NULL);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", localtime(&now));
    printf(C_BOLD "switchSync" C_RST "  %s  opdateret: %s\n", title, ts);
    printf("Online: " C_GRN "%d" C_RST "   Offline: " C_RED "%d" C_RST "   (scan %d)\n", on, gone, round);

    if (grid) draw_grid();

    printf("\n  " C_BOLD "%-16s %-32s %-18s %7s  %s" C_RST "\n", "IP", "Navn", "MAC", "Svar", "Status");
    for (int i = 0; i < g_nhosts; i++) {
        const Host *h = &g_hosts[i];
        if (!h->explicit_host && !h->ever_online) continue;
        char ipb[20], nm[96], tb[32], rtt[16];
        ip_str(h->ip, ipb, sizeof(ipb));
        const char *base = h->name[0] ? h->name : h->label;
        snprintf(nm, sizeof(nm), "%.80s%s%s", base, (h->ip == g_own_ip && base[0]) ? " " : "",
                 h->ip == g_own_ip ? "(denne pc)" : "");
        fmt_time(h->changed, tb, sizeof(tb));
        if (h->online) snprintf(rtt, sizeof(rtt), "%d ms", h->rtt);
        else snprintf(rtt, sizeof(rtt), "-");
        printf("  %-16s %-32.32s %-18s %7s  ", ipb, nm, h->mac, rtt);
        if (h->online) printf(C_GRN "online" C_RST "%s%s\n", round > 1 ? "  siden " : "", round > 1 ? tb : "");
        else if (h->ever_online) printf(C_RED "offline" C_RST "  siden %s\n", tb);
        else printf(C_RED "svarer ikke" C_RST "\n");
        shown++;
    }
    if (!shown) printf("  (ingen enheder svarer endnu)\n");
}

/* ------------------------- rapport ------------------------------- */

#define HIST_MAX 60

static void draw_report(const char *title, int scans, int interval, time_t t_start, time_t t_end) {
    int seen = 0, stable = 0, flappy = 0, gone = 0, newc = 0, never = 0;
    for (int i = 0; i < g_nhosts; i++) {
        const Host *h = &g_hosts[i];
        if (!h->ever_online && !h->explicit_host) continue;
        if (h->n_ok == 0) { never++; continue; }
        seen++;
        if (h->n_ok == scans) stable++;
        else if (h->changes == 1 && h->online) newc++;
        else if (h->changes == 1 && !h->online) gone++;
        else flappy++;
    }

    char a[32], b[32];
    strftime(a, sizeof(a), "%H:%M:%S", localtime(&t_start));
    strftime(b, sizeof(b), "%H:%M:%S", localtime(&t_end));

    printf("\n" C_BOLD "==================================== RAPPORT ====================================" C_RST "\n");
    printf("  Mål:      %s  (%d adresse(r))\n", title, g_nhosts);
    printf("  Periode:  %s – %s  (%d scanninger, %d sek. mellem hver)\n", a, b, scans, interval);
    printf("  Enheder:  %d set   " C_GRN "%d altid online" C_RST "   " C_YEL "%d ustabile" C_RST
           "   " C_RED "%d forsvundet" C_RST "   " C_GRN "%d nye" C_RST, seen, stable, flappy, gone, newc);
    if (never) printf("   " C_RED "%d svarede aldrig" C_RST, never);
    printf("\n");

    int hw = scans < HIST_MAX ? scans : HIST_MAX;
    printf("\n  " C_BOLD "%-16s %-24s %10s  %-20s %-*s  %s" C_RST "\n",
           "IP", "Navn", "Oppe", "Svartid min/gns/max", hw < 7 ? 7 : hw, "Forløb", "Vurdering");

    for (int i = 0; i < g_nhosts; i++) {
        const Host *h = &g_hosts[i];
        if (!h->ever_online && !h->explicit_host) continue;
        char ipb[20], nm[96], rt[32], up[16], note[64];
        ip_str(h->ip, ipb, sizeof(ipb));
        const char *base = h->name[0] ? h->name : h->label;
        snprintf(nm, sizeof(nm), "%.80s%s%s", base, (h->ip == g_own_ip && base[0]) ? " " : "",
                 h->ip == g_own_ip ? "(denne pc)" : "");
        int pct = scans ? (h->n_ok * 100 + scans / 2) / scans : 0;
        snprintf(up, sizeof(up), "%d/%d", h->n_ok, scans);
        if (h->n_ok) snprintf(rt, sizeof(rt), "%d/%lld/%d ms", h->rtt_min, h->rtt_sum / h->n_ok, h->rtt_max);
        else snprintf(rt, sizeof(rt), "-");

        const char *col, *ncol;
        if (h->n_ok == scans)            { ncol = C_GRN; snprintf(note, sizeof(note), "altid online"); }
        else if (h->n_ok == 0)           { ncol = C_RED; snprintf(note, sizeof(note), "svarede aldrig"); }
        else if (h->changes == 1 && h->online)
                                         { ncol = C_GRN; snprintf(note, sizeof(note), "ny – kom i scan %d", h->change_scan); }
        else if (h->changes == 1)        { ncol = C_RED; snprintf(note, sizeof(note), "forsvandt i scan %d", h->change_scan); }
        else                             { ncol = C_YEL; snprintf(note, sizeof(note), "ustabil – %d skift", h->changes); }
        col = pct == 100 ? C_GRN : (pct >= 50 ? C_YEL : C_RED);

        printf("  %-16s %-24.24s %s%5s %3d%%" C_RST "  %-20s ", ipb, nm, col, up, pct, rt);
        /* forløb: ældste til venstre, nyeste til højre */
        for (int k = hw - 1; k >= 0; k--)
            printf("%s", (h->hist >> k) & 1 ? C_GRN "█" C_RST : C_RED "·" C_RST);
        for (int k = hw; k < 7; k++) printf(" ");
        printf("  %s%s" C_RST "\n", ncol, note);
    }
    if (scans > HIST_MAX) printf("\n  (Forløb viser de sidste %d scanninger)\n", HIST_MAX);
    printf("\n  Forløb: " C_GRN "█" C_RST "=svarede  " C_RED "·" C_RST "=svarede ikke   (ældste til venstre)\n");
}

static void ping_usage(void) {
    fprintf(stderr,
        "switchSync " VERSION " - viser hvilke enheder der er online på netværket\n\n"
        "Brug: switchSync [valg] [mål ...]\n\n"
        "Uden mål scannes dit lokale netværk automatisk.\n"
        "Mål kan være:\n"
        "  192.168.1.10          én enhed (vises altid, også når den er offline)\n"
        "  printer.lan           et navn\n"
        "  192.168.1.0/24        et helt netværk\n"
        "  192.168.1.1-50        et interval\n\n"
        "Valg:\n"
        "  -t<sek>         tid mellem scanninger, fx -t20 (standard: 10)\n"
        "  -rc             kør hele tiden, til du trykker Ctrl+C (standard)\n"
        "  -rs<antal>      kør et bestemt antal scanninger, fx -rs5\n"
        "  /rapport        vis en samlet rapport til sidst (efter -rs, eller når du trykker Ctrl+C)\n"
        "  -w<ms>          ventetid på svar fra hver enhed, fx -w600 (standard: 600)\n"
        "  -g              vis et gitter med alle adresser (grøn/rød/grå)\n"
        "  -n              slå navneopslag fra (hurtigere)\n"
        "  -h              vis denne hjælp\n\n"
        "  /about          om switchSync\n\n"
        "Administreret switch med SNMP:  switchSync snmp -h\n\n"
        "Eksempler:\n"
        "  switchSync\n"
        "  switchSync -t20 -rs5 /rapport\n"
        "  switchSync -g -t30 -rc 192.168.1.0/24\n"
        "  switchSync 192.168.1.1 192.168.1.20 nas.lan\n");
}

static int ping_main(int argc, char **argv) {
#ifdef _WIN32
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0) { fprintf(stderr, "Winsock fejl\n"); return 1; }
    SetConsoleOutputCP(CP_UTF8);
    HANDLE hc = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (GetConsoleMode(hc, &mode)) SetConsoleMode(hc, mode | 0x0004);
#endif
    int interval = 10, grid = 0, max_rounds = 0, ntargets = 0, bad = 0;
    char title[160] = "";

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help") || !strcmp(a, "/?")) { ping_usage(); return 0; }
        else if (num_opt(argc, argv, &i, "-t", &interval, &bad) ||
                 num_opt(argc, argv, &i, "-i", &interval, &bad) ||
                 num_opt(argc, argv, &i, "-rs", &max_rounds, &bad) ||
                 num_opt(argc, argv, &i, "-w", &g_timeout_ms, &bad)) {
            if (bad) { fprintf(stderr, "Ugyldig værdi: %s\n", a); return 1; }
            if (g_timeout_ms < 50) g_timeout_ms = 50;
            if (g_timeout_ms > 10000) g_timeout_ms = 10000;
        }
        else if (!strcmp(a, "-rc")) max_rounds = 0;
        else if (is_report_opt(a)) g_report = 1;
        else if (!strcmp(a, "-g")) grid = 1;
        else if (!strcmp(a, "-n")) g_lookup = 0;
        else if (!strcmp(a, "-1")) max_rounds = 1;
        else if (a[0] == '-') { fprintf(stderr, "Ukendt valg: %s\n\n", a); ping_usage(); return 1; }
        else {
            if (!add_target(a)) { fprintf(stderr, "Kan ikke forstå eller finde: %s\n", a); return 1; }
            ntargets++;
            if (strlen(title) + strlen(a) + 2 < sizeof(title)) { if (title[0]) strcat(title, " "); strcat(title, a); }
        }
    }

    uint32_t own = 0; int prefix = 0;
    int have_own = detect_subnet(&own, &prefix);
    if (have_own) g_own_ip = own;

    if (ntargets == 0) {
        if (!have_own) {
            fprintf(stderr, "Kunne ikke finde dit netværk. Angiv det selv, fx: switchSync 192.168.1.0/24\n");
            return 1;
        }
        int p = prefix;
        if (p < 24) p = 24;                        /* store netværk: scan kun pc'ens egen /24 */
        uint32_t mask = ~(0xffffffffu >> p);
        char ipb[20];
        ip_str(own & mask, ipb, sizeof(ipb));
        snprintf(title, sizeof(title), "netværk %s/%d", ipb, p);
        add_subnet(own, p);
    }
    if (g_nhosts == 0) { fprintf(stderr, "Ingen adresser at scanne\n"); return 1; }
    qsort(g_hosts, g_nhosts, sizeof(Host), host_cmp);

#ifndef _WIN32
    {
        int raw, s = icmp_open(&raw);
        if (s < 0) {
            fprintf(stderr, "Kan ikke sende ping. Kør som root, eller tillad ping for brugere:\n"
                            "  sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"\n");
            return 1;
        }
        close(s);
        g_icmp_raw = raw;
    }
#endif

    printf("switchSync: scanner %d adresse(r) (%s) ...\n", g_nhosts, title);
    fflush(stdout);

    if (g_report) install_stop_handler();
    time_t t_start = time(NULL), t_end = t_start;
    int scans = 0;
    for (int round = 1; ; round++) {
        run_scan();
        if (g_stop) break;                         /* afbrudt midt i en scanning: brug den ikke */
        update_state(round);
        scans = round;
        t_end = time(NULL);
        if (!max_rounds) printf("\033[H\033[2J");
        else if (round > 1) printf("\n------------------------------------------------------------\n");
        draw_hosts(title, grid, round);
        printf("\n" C_GRN "grøn" C_RST "=online  " C_RED "rød" C_RST "=offline/forsvundet");
        if (grid) printf("  " C_GRY "grå" C_RST "=aldrig set");
        printf("\n");
        if (max_rounds && round >= max_rounds) break;
        wait_msg(round, max_rounds, interval);
        wait_interval(interval);
        if (g_stop) break;
    }
    if (g_report) {
        if (scans > 0) draw_report(title, scans, interval, t_start, t_end);
        else printf("\nIngen færdige scanninger – ingen rapport.\n");
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}

static void about(void) {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
#endif
    printf("switchSync " VERSION "\n\n"
           "(C) 2026 - Knud Kjølhede Petersen. SwitchSync er udviklet til "
           "Linux, Windows og MAC udstyr.\n\n"
           "Ved fair brug, overvej en donation via paypal.me/knudkp\n\n");
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "/about") || !strcmp(argv[i], "-about") || !strcmp(argv[i], "--about")) {
            about();
            return 0;
        }
    if (argc > 1 && (!strcmp(argv[1], "snmp") || !strcmp(argv[1], "SNMP")))
        return snmp_main(argc - 1, argv + 1);
    return ping_main(argc, argv);
}
