//dgb_asn1_core.c - ber/der asn.1 primitives
#include "dgb_asn1_core.h"
#include "dgb_api.h"

#ifdef BOF
#include "beacon.h"
#else
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#endif


//oid constants


//spnego oid: 1.3.6.1.5.5.2 (encoded)
const uint8_t DGB_OID_SPNEGO[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02 };
const uint32_t DGB_OID_SPNEGO_LEN = sizeof(DGB_OID_SPNEGO);

//kerberos oid: 1.2.840.113554.1.2.2
const uint8_t DGB_OID_KERBEROS[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02 };
const uint32_t DGB_OID_KERBEROS_LEN = sizeof(DGB_OID_KERBEROS);

//kerb u2u oid: 1.2.840.113554.1.2.2.3
const uint8_t DGB_OID_KERBEROS_U2U[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x03 };
const uint32_t DGB_OID_KERBEROS_U2U_LEN = sizeof(DGB_OID_KERBEROS_U2U);

//ntlm oid: 1.3.6.1.4.1.311.2.2.10
const uint8_t DGB_OID_NTLM[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A };
const uint32_t DGB_OID_NTLM_LEN = sizeof(DGB_OID_NTLM);

//ms kerb oid: 1.2.840.48018.1.2.2
const uint8_t DGB_OID_MS_KERBEROS[] = { 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02 };
const uint32_t DGB_OID_MS_KERBEROS_LEN = sizeof(DGB_OID_MS_KERBEROS);

//internal strlen
static uint32_t dgb_strlen(const char* s) {
    if (!s) return 0;
    uint32_t n = 0;
    while (s[n]) n++;
    return n;
}


//ber/der reading funcs


BOOL DgbDerReadLen(const uint8_t* buf, uint32_t cb, uint32_t* pOff, uint32_t* pLen) {
    if (!buf || !pOff || !pLen) return FALSE;
    uint32_t off = *pOff;
    if (off >= cb) return FALSE;

    uint8_t b = buf[off++];
    if ((b & 0x80) == 0) {
        //short form
        *pLen = b;
        *pOff = off;
        return (*pLen <= cb - off);
    }

    //long form
    uint32_t n = b & 0x7F;
    if (n == 0 || n > 4 || off + n > cb) return FALSE;

    uint32_t len = 0;
    for (uint32_t i = 0; i < n; i++) {
        len = (len << 8) | buf[off++];
    }

    *pLen = len;
    *pOff = off;
    return (len <= cb - off);
}

BOOL DgbDerPeekTLV(const uint8_t* buf, uint32_t cb, uint32_t off,
                   uint8_t* pTag, uint32_t* pHdrLen, uint32_t* pValLen) {
    if (!buf || off >= cb) return FALSE;

    uint8_t tag = buf[off];
    uint32_t lenOff = off + 1;
    uint32_t valLen = 0;

    if (!DgbDerReadLen(buf, cb, &lenOff, &valLen)) return FALSE;

    if (pTag) *pTag = tag;
    if (pHdrLen) *pHdrLen = lenOff - off;
    if (pValLen) *pValLen = valLen;

    return (valLen <= cb - lenOff);
}

BOOL DgbDerSkipTLV(const uint8_t* buf, uint32_t cb, uint32_t* pOff) {
    uint8_t tag;
    uint32_t hdr, val;
    if (!DgbDerPeekTLV(buf, cb, *pOff, &tag, &hdr, &val)) return FALSE;
    *pOff += hdr + val;
    return TRUE;
}

BOOL DgbDerFindContextTag(const uint8_t* buf, uint32_t cb, uint32_t seqOff,
                          uint8_t ctxTag, uint32_t* pValueOff, uint32_t* pValueLen) {
    if (!buf || seqOff >= cb) return FALSE;

    //verify we're at a sequence
    uint8_t tag;
    uint32_t hdr, seqLen;
    if (!DgbDerPeekTLV(buf, cb, seqOff, &tag, &hdr, &seqLen)) return FALSE;
    if (tag != ASN1_TAG_SEQUENCE) return FALSE;

    uint32_t cur = seqOff + hdr;
    uint32_t end = cur + seqLen;

    while (cur < end) {
        uint8_t t;
        uint32_t h, v;
        if (!DgbDerPeekTLV(buf, cb, cur, &t, &h, &v)) return FALSE;

        if (t == ctxTag) {
            if (pValueOff) *pValueOff = cur + h;
            if (pValueLen) *pValueLen = v;
            return TRUE;
        }

        cur += h + v;
    }

    return FALSE;
}

BOOL DgbDerReadInt32(const uint8_t* buf, uint32_t cb, uint32_t off, int32_t* pValue) {
    if (!buf || !pValue) return FALSE;

    uint8_t tag;
    uint32_t hdr, len;
    if (!DgbDerPeekTLV(buf, cb, off, &tag, &hdr, &len)) return FALSE;
    if (tag != ASN1_TAG_INTEGER || len == 0 || len > 4) return FALSE;

    const uint8_t* p = buf + off + hdr;
    int32_t val = (p[0] & 0x80) ? -1 : 0;  //sign extend
    for (uint32_t i = 0; i < len; i++) {
        val = (val << 8) | p[i];
    }

    *pValue = val;
    return TRUE;
}

BOOL DgbDerCopyTLV(const uint8_t* buf, uint32_t cb, uint32_t off, DGB_BUFFER* out) {
    if (!buf || !out) return FALSE;

    uint8_t tag;
    uint32_t hdr, val;
    if (!DgbDerPeekTLV(buf, cb, off, &tag, &hdr, &val)) return FALSE;

    return DgbBufAssign(out, buf + off, hdr + val);
}


//ber/der writing funcs


BOOL DgbDerEncodeInteger(DGB_BUFFER* buf, int32_t value) {
    if (!buf) return FALSE;

    //canonical DER: big-endian, minimal length, right-justified
    uint8_t be[4];
    be[0] = (uint8_t)(((uint32_t)value >> 24) & 0xFF);
    be[1] = (uint8_t)(((uint32_t)value >> 16) & 0xFF);
    be[2] = (uint8_t)(((uint32_t)value >> 8) & 0xFF);
    be[3] = (uint8_t)((uint32_t)value & 0xFF);

    int start = 0;
    if (value >= 0) {
        //trim leading zero bytes while the next byte's high bit stays clear
        while (start < 3 && be[start] == 0x00 && !(be[start + 1] & 0x80)) start++;
    } else {
        //trim leading 0xFF bytes while the next byte's high bit stays set
        while (start < 3 && be[start] == 0xFF && (be[start + 1] & 0x80)) start++;
    }
    int n = 4 - start;

    if (!DgbBufAppendByte(buf, ASN1_TAG_INTEGER)) return FALSE;
    if (!DgbBufAppendDerLen(buf, (uint32_t)n)) return FALSE;
    return DgbBufAppend(buf, be + start, (uint32_t)n);
}

BOOL DgbDerEncodeIntegerTagged(DGB_BUFFER* buf, uint8_t tag, int32_t value) {
    DGB_BUFFER tmp = {0};
    if (!DgbBufInit(&tmp, 16)) return FALSE;

    BOOL ok = DgbDerEncodeInteger(&tmp, value);
    if (ok) {
        ok = DgbBufAppendByte(buf, tag) &&
             DgbBufAppendDerLen(buf, tmp.length) &&
             DgbBufAppend(buf, tmp.data, tmp.length);
    }

    DgbBufFree(&tmp);
    return ok;
}

BOOL DgbDerEncodeOctetString(DGB_BUFFER* buf, const uint8_t* data, uint32_t len) {
    if (!buf) return FALSE;
    if (!DgbBufAppendByte(buf, ASN1_TAG_OCTETSTRING)) return FALSE;
    if (!DgbBufAppendDerLen(buf, len)) return FALSE;
    if (len > 0 && data) {
        if (!DgbBufAppend(buf, data, len)) return FALSE;
    }
    return TRUE;
}

BOOL DgbDerEncodeOctetStringTagged(DGB_BUFFER* buf, uint8_t tag, const uint8_t* data, uint32_t len) {
    DGB_BUFFER tmp = {0};
    if (!DgbBufInit(&tmp, len + 8)) return FALSE;

    BOOL ok = DgbDerEncodeOctetString(&tmp, data, len);
    if (ok) {
        ok = DgbBufAppendByte(buf, tag) &&
             DgbBufAppendDerLen(buf, tmp.length) &&
             DgbBufAppend(buf, tmp.data, tmp.length);
    }

    DgbBufFree(&tmp);
    return ok;
}

BOOL DgbDerEncodeBitString(DGB_BUFFER* buf, const uint8_t* data, uint32_t bitLen) {
    if (!buf) return FALSE;

    uint32_t byteLen = (bitLen + 7) / 8;
    uint8_t unusedBits = (byteLen * 8 - bitLen) % 8;

    if (!DgbBufAppendByte(buf, ASN1_TAG_BITSTRING)) return FALSE;
    if (!DgbBufAppendDerLen(buf, byteLen + 1)) return FALSE;
    if (!DgbBufAppendByte(buf, unusedBits)) return FALSE;
    if (byteLen > 0 && data) {
        if (!DgbBufAppend(buf, data, byteLen)) return FALSE;
    }
    return TRUE;
}

BOOL DgbDerEncodeBitStringTagged(DGB_BUFFER* buf, uint8_t tag, const uint8_t* data, uint32_t bitLen) {
    DGB_BUFFER tmp = {0};
    if (!DgbBufInit(&tmp, (bitLen + 7) / 8 + 8)) return FALSE;

    BOOL ok = DgbDerEncodeBitString(&tmp, data, bitLen);
    if (ok) {
        ok = DgbBufAppendByte(buf, tag) &&
             DgbBufAppendDerLen(buf, tmp.length) &&
             DgbBufAppend(buf, tmp.data, tmp.length);
    }

    DgbBufFree(&tmp);
    return ok;
}

BOOL DgbDerEncodeGeneralString(DGB_BUFFER* buf, const char* str) {
    if (!buf) return FALSE;
    uint32_t len = str ? dgb_strlen(str) : 0;

    if (!DgbBufAppendByte(buf, ASN1_TAG_GENERALSTRING)) return FALSE;
    if (!DgbBufAppendDerLen(buf, len)) return FALSE;
    if (len > 0) {
        if (!DgbBufAppend(buf, (const uint8_t*)str, len)) return FALSE;
    }
    return TRUE;
}

BOOL DgbDerEncodeGeneralStringTagged(DGB_BUFFER* buf, uint8_t tag, const char* str) {
    DGB_BUFFER tmp = {0};
    uint32_t len = str ? dgb_strlen(str) : 0;
    if (!DgbBufInit(&tmp, len + 8)) return FALSE;

    BOOL ok = DgbDerEncodeGeneralString(&tmp, str);
    if (ok) {
        ok = DgbBufAppendByte(buf, tag) &&
             DgbBufAppendDerLen(buf, tmp.length) &&
             DgbBufAppend(buf, tmp.data, tmp.length);
    }

    DgbBufFree(&tmp);
    return ok;
}

BOOL DgbDerEncodeGeneralizedTime(DGB_BUFFER* buf, const SYSTEMTIME* st) {
    if (!buf || !st) return FALSE;

    //format: YYYYMMDDHHmmssZ
    char time[16];
#ifdef BOF
    //manual formatting for bof
    time[0] = '0' + (st->wYear / 1000) % 10;
    time[1] = '0' + (st->wYear / 100) % 10;
    time[2] = '0' + (st->wYear / 10) % 10;
    time[3] = '0' + st->wYear % 10;
    time[4] = '0' + (st->wMonth / 10) % 10;
    time[5] = '0' + st->wMonth % 10;
    time[6] = '0' + (st->wDay / 10) % 10;
    time[7] = '0' + st->wDay % 10;
    time[8] = '0' + (st->wHour / 10) % 10;
    time[9] = '0' + st->wHour % 10;
    time[10] = '0' + (st->wMinute / 10) % 10;
    time[11] = '0' + st->wMinute % 10;
    time[12] = '0' + (st->wSecond / 10) % 10;
    time[13] = '0' + st->wSecond % 10;
    time[14] = 'Z';
    time[15] = '\0';
#else
    sprintf(time, "%04d%02d%02d%02d%02d%02dZ",
            st->wYear, st->wMonth, st->wDay,
            st->wHour, st->wMinute, st->wSecond);
#endif

    if (!DgbBufAppendByte(buf, ASN1_TAG_GENERALIZEDTIME)) return FALSE;
    if (!DgbBufAppendDerLen(buf, 15)) return FALSE;
    return DgbBufAppend(buf, (const uint8_t*)time, 15);
}

BOOL DgbDerEncodeGeneralizedTimeTagged(DGB_BUFFER* buf, uint8_t tag, const SYSTEMTIME* st) {
    DGB_BUFFER tmp = {0};
    if (!DgbBufInit(&tmp, 32)) return FALSE;

    BOOL ok = DgbDerEncodeGeneralizedTime(&tmp, st);
    if (ok) {
        ok = DgbBufAppendByte(buf, tag) &&
             DgbBufAppendDerLen(buf, tmp.length) &&
             DgbBufAppend(buf, tmp.data, tmp.length);
    }

    DgbBufFree(&tmp);
    return ok;
}

BOOL DgbDerEncodeBoolean(DGB_BUFFER* buf, BOOL value) {
    if (!buf) return FALSE;
    if (!DgbBufAppendByte(buf, ASN1_TAG_BOOLEAN)) return FALSE;
    if (!DgbBufAppendByte(buf, 1)) return FALSE;
    return DgbBufAppendByte(buf, value ? 0xFF : 0x00);
}

BOOL DgbDerEncodeBooleanTagged(DGB_BUFFER* buf, uint8_t tag, BOOL value) {
    DGB_BUFFER tmp = {0};
    if (!DgbBufInit(&tmp, 8)) return FALSE;

    BOOL ok = DgbDerEncodeBoolean(&tmp, value);
    if (ok) {
        ok = DgbBufAppendByte(buf, tag) &&
             DgbBufAppendDerLen(buf, tmp.length) &&
             DgbBufAppend(buf, tmp.data, tmp.length);
    }

    DgbBufFree(&tmp);
    return ok;
}

BOOL DgbDerEncodeOIDRaw(DGB_BUFFER* buf, const uint8_t* oidBytes, uint32_t len) {
    if (!buf) return FALSE;
    if (!DgbBufAppendByte(buf, ASN1_TAG_OID)) return FALSE;
    if (!DgbBufAppendDerLen(buf, len)) return FALSE;
    if (len > 0 && oidBytes) {
        if (!DgbBufAppend(buf, oidBytes, len)) return FALSE;
    }
    return TRUE;
}


//sequence building


uint32_t DgbDerStartSequence(DGB_BUFFER* buf) {
    if (!buf) return 0;
    //write tag and placeholder for length
    uint32_t startOff = buf->length;
    DgbBufAppendByte(buf, ASN1_TAG_SEQUENCE);
    DgbBufAppendByte(buf, 0x84);  // 4-byte length
    DgbBufAppendByte(buf, 0);
    DgbBufAppendByte(buf, 0);
    DgbBufAppendByte(buf, 0);
    DgbBufAppendByte(buf, 0);
    return startOff;
}

BOOL DgbDerEndSequence(DGB_BUFFER* buf, uint32_t startOff) {
    if (!buf || startOff + 6 > buf->length) return FALSE;

    uint32_t contentLen = buf->length - startOff - 6;  // -6 for tag + 4-byte len

    //check if we can use shorter length encoding
    if (contentLen < 0x80) {
        //shift content and use 1-byte length
        uint8_t* p = buf->data + startOff;
        memmove(p + 2, p + 6, contentLen);
        p[1] = (uint8_t)contentLen;
        buf->length = startOff + 2 + contentLen;
    } else if (contentLen < 0x100) {
        //use 2-byte length
        uint8_t* p = buf->data + startOff;
        memmove(p + 3, p + 6, contentLen);
        p[1] = 0x81;
        p[2] = (uint8_t)contentLen;
        buf->length = startOff + 3 + contentLen;
    } else if (contentLen < 0x10000) {
        //use 3-byte length
        uint8_t* p = buf->data + startOff;
        memmove(p + 4, p + 6, contentLen);
        p[1] = 0x82;
        p[2] = (uint8_t)((contentLen >> 8) & 0xFF);
        p[3] = (uint8_t)(contentLen & 0xFF);
        buf->length = startOff + 4 + contentLen;
    } else {
        //keep 4-byte length
        //patch the length
        uint8_t* p = buf->data + startOff + 2;
        p[0] = (uint8_t)((contentLen >> 24) & 0xFF);
        p[1] = (uint8_t)((contentLen >> 16) & 0xFF);
        p[2] = (uint8_t)((contentLen >> 8) & 0xFF);
        p[3] = (uint8_t)(contentLen & 0xFF);
    }

    return TRUE;
}

uint32_t DgbDerStartContextTag(DGB_BUFFER* buf, uint8_t n) {
    if (!buf) return 0;
    uint32_t startOff = buf->length;
    DgbBufAppendByte(buf, ASN1_CONTEXT_TAG(n));
    DgbBufAppendByte(buf, 0x84);  // 4-byte length placeholder
    DgbBufAppendByte(buf, 0);
    DgbBufAppendByte(buf, 0);
    DgbBufAppendByte(buf, 0);
    DgbBufAppendByte(buf, 0);
    return startOff;
}

BOOL DgbDerEndContextTag(DGB_BUFFER* buf, uint32_t startOff) {
    return DgbDerEndSequence(buf, startOff);  //same logic
}

BOOL DgbDerWrapExplicit(DGB_BUFFER* buf, uint8_t tag, const uint8_t* content, uint32_t len) {
    if (!buf) return FALSE;
    if (!DgbBufAppendByte(buf, tag)) return FALSE;
    if (!DgbBufAppendDerLen(buf, len)) return FALSE;
    if (len > 0 && content) {
        if (!DgbBufAppend(buf, content, len)) return FALSE;
    }
    return TRUE;
}


//gss token helpers


BOOL DgbGssExtract60(const uint8_t* in, uint32_t inLen, DGB_BUFFER* gss) {
    if (!in || !gss || inLen < 2) return FALSE;

    //direct 0x60 token
    if (in[0] == 0x60) {
        uint8_t tag;
        uint32_t hdr, val;
        if (DgbDerPeekTLV(in, inLen, 0, &tag, &hdr, &val)) {
            return DgbBufAssign(gss, in, hdr + val);
        }
    }

    //wrapped in sequence (tsrequest)
    if (in[0] == ASN1_TAG_SEQUENCE) {
        uint8_t tag;
        uint32_t hdr, seqLen;
        if (!DgbDerPeekTLV(in, inLen, 0, &tag, &hdr, &seqLen)) return FALSE;

        uint32_t cur = hdr;
        uint32_t end = hdr + seqLen;

        while (cur < end) {
            uint8_t t;
            uint32_t h, v;
            if (!DgbDerPeekTLV(in, inLen, cur, &t, &h, &v)) break;

            if (t == 0x60) {
                return DgbBufAssign(gss, in + cur, h + v);
            }

            //check inside context tags
            if ((t & 0xE0) == 0xA0) {
                const uint8_t* inner = in + cur + h;
                uint32_t innerLen = v;
                if (innerLen > 0 && inner[0] == 0x60) {
                    uint8_t t2;
                    uint32_t h2, v2;
                    if (DgbDerPeekTLV(inner, innerLen, 0, &t2, &h2, &v2)) {
                        return DgbBufAssign(gss, inner, h2 + v2);
                    }
                }
            }

            cur += h + v;
        }
    }

    //linear scan for 0x60
    for (uint32_t i = 0; i + 2 < inLen; i++) {
        if (in[i] == 0x60) {
            uint8_t tag;
            uint32_t hdr, val;
            if (DgbDerPeekTLV(in, inLen, i, &tag, &hdr, &val)) {
                return DgbBufAssign(gss, in + i, hdr + val);
            }
        }
    }

    return FALSE;
}

BOOL DgbGssSkipOid(const uint8_t* gss, uint32_t len,
                   const uint8_t** ppPayload, uint32_t* pPayloadLen) {
    if (!gss || len < 2 || gss[0] != 0x60) return FALSE;

    uint32_t off = 1;
    uint32_t totalLen;
    if (!DgbDerReadLen(gss, len, &off, &totalLen)) return FALSE;

    //skip oid
    if (off >= len || gss[off] != ASN1_TAG_OID) return FALSE;
    uint32_t oidOff = off + 1;
    uint32_t oidLen;
    if (!DgbDerReadLen(gss, len, &oidOff, &oidLen)) return FALSE;

    uint32_t payloadOff = oidOff + oidLen;
    if (payloadOff > len) return FALSE;

    if (ppPayload) *ppPayload = gss + payloadOff;
    if (pPayloadLen) *pPayloadLen = len - payloadOff;

    return TRUE;
}

BOOL DgbGssWrap(DGB_BUFFER* out, const uint8_t* oid, uint32_t oidLen,
                const uint8_t* payload, uint32_t payloadLen) {
    if (!out) return FALSE;

    //calc total length oid tlv + payload
    uint32_t oidTlvLen = 2 + oidLen;  // tag + len + oid
    uint32_t contentLen = oidTlvLen + payloadLen;

    if (!DgbBufAppendByte(out, 0x60)) return FALSE;
    if (!DgbBufAppendDerLen(out, contentLen)) return FALSE;
    if (!DgbDerEncodeOIDRaw(out, oid, oidLen)) return FALSE;
    if (payloadLen > 0 && payload) {
        if (!DgbBufAppend(out, payload, payloadLen)) return FALSE;
    }

    return TRUE;
}


//spnego helpers


BOOL DgbSpnegoSliceInit(const uint8_t* gss, uint32_t len,
                        DGB_BUFFER* mechListDer, DGB_BUFFER* mechToken) {
    if (!gss || len < 2) return FALSE;

    //skip 0x60 header and oid
    const uint8_t* payload;
    uint32_t payloadLen;
    if (!DgbGssSkipOid(gss, len, &payload, &payloadLen)) return FALSE;

    //should be at negtokeninit (a0)
    if (payloadLen < 2 || payload[0] != 0xA0) return FALSE;

    uint32_t off = 1;
    uint32_t a0Len;
    if (!DgbDerReadLen(payload, payloadLen, &off, &a0Len)) return FALSE;

    //inside a0 should be sequence
    const uint8_t* seq = payload + off;
    uint32_t seqLen = a0Len;
    if (seqLen < 2 || seq[0] != ASN1_TAG_SEQUENCE) return FALSE;

    uint32_t seqOff = 1;
    uint32_t innerLen;
    if (!DgbDerReadLen(seq, seqLen, &seqOff, &innerLen)) return FALSE;

    //parse sequence members
    uint32_t cur = seqOff;
    uint32_t end = seqOff + innerLen;

    while (cur < end) {
        uint8_t tag;
        uint32_t hdr, val;
        if (!DgbDerPeekTLV(seq, seqLen, cur, &tag, &hdr, &val)) break;

        if (tag == 0xA0 && mechListDer) {
            // [0] mechTypeList
            DgbBufAssign(mechListDer, seq + cur + hdr, val);
        } else if (tag == 0xA2 && mechToken) {
            // [2] mechToken - unwrap OCTET STRING
            const uint8_t* inner = seq + cur + hdr;
            if (val > 0 && inner[0] == ASN1_TAG_OCTETSTRING) {
                uint32_t osOff = 1;
                uint32_t osLen;
                if (DgbDerReadLen(inner, val, &osOff, &osLen)) {
                    DgbBufAssign(mechToken, inner + osOff, osLen);
                }
            }
        }

        cur += hdr + val;
    }

    return TRUE;
}

BOOL DgbSpnegoBuildResp(DGB_BUFFER* out,
                        SPNEGO_NEGSTATE negState,
                        const uint8_t* mechOid, uint32_t mechOidLen,
                        const uint8_t* responseToken, uint32_t responseTokenLen,
                        const uint8_t* mechListMIC, uint32_t mechListMICLen) {
    if (!out) return FALSE;

    DGB_BUFFER inner = {0};
    if (!DgbBufInit(&inner, 256)) return FALSE;

    // [0] negState ENUMERATED
    uint32_t ctx0 = DgbDerStartContextTag(&inner, 0);
    DgbBufAppendByte(&inner, ASN1_TAG_ENUMERATED);
    DgbBufAppendByte(&inner, 1);
    DgbBufAppendByte(&inner, (uint8_t)negState);
    DgbDerEndContextTag(&inner, ctx0);

    // [1] supportedMech OID (optional)
    if (mechOid && mechOidLen > 0) {
        uint32_t ctx1 = DgbDerStartContextTag(&inner, 1);
        DgbDerEncodeOIDRaw(&inner, mechOid, mechOidLen);
        DgbDerEndContextTag(&inner, ctx1);
    }

    // [2] responseToken OCTET STRING (optional)
    if (responseToken && responseTokenLen > 0) {
        uint32_t ctx2 = DgbDerStartContextTag(&inner, 2);
        DgbDerEncodeOctetString(&inner, responseToken, responseTokenLen);
        DgbDerEndContextTag(&inner, ctx2);
    }

    // [3] mechListMIC OCTET STRING (optional)
    if (mechListMIC && mechListMICLen > 0) {
        uint32_t ctx3 = DgbDerStartContextTag(&inner, 3);
        DgbDerEncodeOctetString(&inner, mechListMIC, mechListMICLen);
        DgbDerEndContextTag(&inner, ctx3);
    }

    //wrap in sequence
    DGB_BUFFER seq = {0};
    if (!DgbBufInit(&seq, inner.length + 8)) {
        DgbBufFree(&inner);
        return FALSE;
    }

    uint32_t seqStart = DgbDerStartSequence(&seq);
    DgbBufAppend(&seq, inner.data, inner.length);
    DgbDerEndSequence(&seq, seqStart);

    //wrap in [1] negtokenresp
    DgbBufAppendByte(out, 0xA1);
    DgbBufAppendDerLen(out, seq.length);
    DgbBufAppend(out, seq.data, seq.length);

    DgbBufFree(&inner);
    DgbBufFree(&seq);
    return TRUE;
}

BOOL DgbSpnegoBuildGssResp(DGB_BUFFER* out,
                           SPNEGO_NEGSTATE negState,
                           const uint8_t* mechOid, uint32_t mechOidLen,
                           const uint8_t* responseToken, uint32_t responseTokenLen,
                           const uint8_t* mechListMIC, uint32_t mechListMICLen) {
    DGB_BUFFER resp = {0};
    if (!DgbBufInit(&resp, 256)) return FALSE;

    BOOL ok = DgbSpnegoBuildResp(&resp, negState, mechOid, mechOidLen,
                                 responseToken, responseTokenLen,
                                 mechListMIC, mechListMICLen);
    if (!ok) {
        DgbBufFree(&resp);
        return FALSE;
    }

    //wrap in gss with spnego oid
    ok = DgbGssWrap(out, DGB_OID_SPNEGO, DGB_OID_SPNEGO_LEN, resp.data, resp.length);
    DgbBufFree(&resp);
    return ok;
}
