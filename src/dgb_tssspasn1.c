//dgb_tssspasn1.c - tsrequest/tscredentials asn.1


#include "beacon.h"
#include "dgb_tssspasn1.h"
#include "dgb_asn1_core.h"


//encoding helpers


//encode octet string to buffer
static BOOL ts_encode_octet_string(const ASN1octetstring_t* s, DGB_BUFFER* out)
{
    DgbBufClear(out);
    DgbBufAppendByte(out, 0x04);  //octet string tag

    if (!s->value || s->length == 0) {
        DgbBufAppendDerLen(out, 0);
        return TRUE;
    }

    DgbBufAppendDerLen(out, s->length);
    DgbBufAppend(out, s->value, s->length);
    return TRUE;
}

//encode integer (32-bit signed, minimal 2's complement)
static BOOL ts_encode_integer_32(int32_t value, DGB_BUFFER* out)
{
    DgbBufClear(out);

    uint8_t buf[5];
    int len = 0;
    int32_t v = value;
    BOOL negative = (v < 0);

    //build bytes from lsb upwards
    do {
        buf[4 - len] = (uint8_t)(v & 0xFF);
        v >>= 8;
        ++len;
    } while (v != 0 && v != -1 && len < 4);

    //ensure correct sign bit
    uint8_t first = buf[5 - len];
    if ((!negative && (first & 0x80)) ||
        (negative && !(first & 0x80))) {
        buf[4 - len] = negative ? 0xFF : 0x00;
        ++len;
    }

    DgbBufAppendByte(out, 0x02);  //integer tag
    DgbBufAppendDerLen(out, len);
    DgbBufAppend(out, &buf[5 - len], len);
    return TRUE;
}


//tsrequest encoding


BOOL DgbTsEncodeRequest(const TSRequest* req, DGB_BUFFER* out)
{
    if (!req || !out) return FALSE;

    DGB_BUFFER content = {0};
    DGB_BUFFER temp = {0};
    DGB_BUFFER temp2 = {0};

    DgbBufInit(&content, 512);
    DgbBufInit(&temp, 256);
    DgbBufInit(&temp2, 256);

    // version [0] INTEGER
    ts_encode_integer_32(req->Version, &temp);
    DgbBufAppendTLV(&content, 0xA0, temp.data, temp.length);

    // negoTokens [1] NegoData OPTIONAL
    if (req->Flags & TSREQUEST_HAS_NEGOTOKENS) {
        DGB_BUFFER seqOf = {0};
        DgbBufInit(&seqOf, 4096);

        NegoData* n;
        for (n = req->NegoTokens; n; n = n->Next) {
            // [0] OCTET STRING
            ts_encode_octet_string(&n->NegoToken, &temp);

            //wrap in [0] explicit
            DGB_BUFFER inner = {0};
            DgbBufInit(&inner, 256);
            DgbBufAppendTLV(&inner, 0xA0, temp.data, temp.length);

            //inner sequence
            DGB_BUFFER innerSeq = {0};
            DgbBufInit(&innerSeq, 256);
            DgbBufAppendByte(&innerSeq, 0x30);
            DgbBufAppendDerLen(&innerSeq, inner.length);
            DgbBufAppend(&innerSeq, inner.data, inner.length);

            //append to sequence of
            DgbBufAppendByte(&seqOf, 0x30);
            DgbBufAppendDerLen(&seqOf, innerSeq.length);
            DgbBufAppend(&seqOf, innerSeq.data, innerSeq.length);

            DgbBufFree(&inner);
            DgbBufFree(&innerSeq);
        }

        DgbBufAppendTLV(&content, 0xA1, seqOf.data, seqOf.length);
        DgbBufFree(&seqOf);
    }

    // authInfo [2] OCTET STRING OPTIONAL
    if (req->Flags & TSREQUEST_HAS_AUTHINFO) {
        ts_encode_octet_string(&req->AuthInfo, &temp);
        DgbBufAppendTLV(&content, 0xA2, temp.data, temp.length);
    }

    // pubKeyAuth [3] OCTET STRING OPTIONAL
    if (req->Flags & TSREQUEST_HAS_PUBKEYAUTH) {
        ts_encode_octet_string(&req->PubKeyAuth, &temp);
        DgbBufAppendTLV(&content, 0xA3, temp.data, temp.length);
    }

    // errorCode [4] INTEGER OPTIONAL
    if (req->Flags & TSREQUEST_HAS_ERRORCODE) {
        ts_encode_integer_32(req->ErrorCode, &temp);
        DgbBufAppendTLV(&content, 0xA4, temp.data, temp.length);
    }

    // clientNonce [5] OCTET STRING OPTIONAL
    if (req->Flags & TSREQUEST_HAS_CLIENTNONCE) {
        ts_encode_octet_string(&req->ClientNonce, &temp);
        DgbBufAppendTLV(&content, 0xA5, temp.data, temp.length);
    }

    //build final sequence
    DgbBufClear(out);
    DgbBufAppendByte(out, 0x30);
    DgbBufAppendDerLen(out, content.length);
    DgbBufAppend(out, content.data, content.length);

    DgbBufFree(&content);
    DgbBufFree(&temp);
    DgbBufFree(&temp2);

    return TRUE;
}


//tsremoteguardinnerpacket encoding
//important: we do not encode [0] version field (default tsremoteguardv1)


BOOL DgbTsEncodeRemoteGuardInnerPacket(const TSRemoteGuardInnerPacket* pkt, DGB_BUFFER* out)
{
    if (!pkt || !out) return FALSE;

    DGB_BUFFER content = {0};
    DGB_BUFFER temp = {0};

    DgbBufInit(&content, 512);
    DgbBufInit(&temp, 256);

    // packageName [1] OCTET STRING
    ts_encode_octet_string(&pkt->PackageName, &temp);
    DgbBufAppendTLV(&content, 0xA1, temp.data, temp.length);

    // buffer [2] OCTET STRING
    ts_encode_octet_string(&pkt->Buffer, &temp);
    DgbBufAppendTLV(&content, 0xA2, temp.data, temp.length);

    // extension [3] ANY OPTIONAL - ignored on encode

    //build final sequence
    DgbBufClear(out);
    DgbBufAppendByte(out, 0x30);
    DgbBufAppendDerLen(out, content.length);
    DgbBufAppend(out, content.data, content.length);

    DgbBufFree(&content);
    DgbBufFree(&temp);

    return TRUE;
}


//decoding helpers


//read der length (returns bytes consumed into *hdr, value into *len)
static BOOL ts_der_read_len(const uint8_t* p, uint32_t rem, uint32_t* len, uint32_t* hdr)
{
    if (rem == 0) return FALSE;
    uint8_t b0 = p[0];

    if ((b0 & 0x80) == 0) {
        //short form
        *len = b0;
        *hdr = 1;
        return (*len <= rem - *hdr);
    }

    uint32_t n = b0 & 0x7F;
    if (n == 0 || n > 4 || 1 + n > rem) return FALSE;

    *len = 0;
    *hdr = 1 + n;
    uint32_t i;
    for (i = 0; i < n; ++i) {
        *len = (*len << 8) | p[1 + i];
    }
    return (*len <= rem - *hdr);
}

//read integer and return value
static BOOL der_read_uint32(const uint8_t* p, uint32_t rem, int32_t* outVal)
{
    if (rem == 0 || p[0] != 0x02) return FALSE;  //integer tag

    uint32_t len = 0, hdr = 0;
    if (!ts_der_read_len(p + 1, rem - 1, &len, &hdr)) return FALSE;
    if (1 + hdr + len > rem) return FALSE;
    if (len > 8) return FALSE;  //width sanity (5-byte forms are legal)

    const uint8_t* v = p + 1 + hdr;
    //interpret as signed big-endian
    int32_t val = (v[0] & 0x80) ? -1 : 0;
    uint32_t i;
    for (i = 0; i < len; ++i) {
        val = (val << 8) | v[i];
    }
    *outVal = val;
    return TRUE;
}

//read octet string (explicit 0x04 tag)
static BOOL der_read_octet_string_explicit(const uint8_t* p, uint32_t rem,
                                           ASN1octetstring_t* os)
{
    if (rem == 0 || p[0] != 0x04) return FALSE;  //octet string

    uint32_t len = 0, hdr = 0;
    if (!ts_der_read_len(p + 1, rem - 1, &len, &hdr)) return FALSE;
    if (1 + hdr + len > rem) return FALSE;

    os->length = len;
    os->value = (uint8_t*)(p + 1 + hdr);  //points into original buffer
    return TRUE;
}

//decode octet string (maybe explicit or raw) and copy to new allocation
static BOOL decode_octetstring_maybe_explicit(const uint8_t* v, uint32_t vlen,
                                               ASN1octetstring_t* out)
{
    out->length = 0;
    out->value = NULL;

    if (!v || vlen == 0) return FALSE;

    const uint8_t* p = v;
    uint32_t n = vlen;

    //if explicit: 04 <len> <data>
    if (n >= 2 && p[0] == 0x04) {
        uint32_t osLen = 0, osHdr = 0;
        if (!ts_der_read_len(p + 1, n - 1, &osLen, &osHdr)) return FALSE;
        if (1 + osHdr + osLen > n) return FALSE;
        p += 1 + osHdr;
        n = osLen;
    }

    if (n == 0) return FALSE;

    out->length = n;
    out->value = (uint8_t*)LocalAlloc(LMEM_FIXED, n);
    if (!out->value) {
        out->length = 0;
        return FALSE;
    }

#ifdef BOF
    KERNEL32$RtlMoveMemory(out->value, p, n);
#else
    memcpy(out->value, p, n);
#endif
    return TRUE;
}


//tsrequest decoding

//failure paths must also free a partially built NegoTokens list (nodes only;
//their values point into the caller's buffer)

static void ts_free_request_partial(TSRequest* ts)
{
    NegoData* n = ts->NegoTokens;
    while (n) {
        NegoData* next = n->Next;
        LocalFree(n);
        n = next;
    }
    LocalFree(ts);
}


BOOL DgbTsDecodeRequest(const uint8_t* data, uint32_t len, TSRequest** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;
    if (!data || len < 2 || data[0] != 0x30) return FALSE;  //sequence

    uint32_t seqLen = 0, seqHdr = 0;
    if (!ts_der_read_len(data + 1, len - 1, &seqLen, &seqHdr)) return FALSE;
    if (1 + seqHdr + seqLen > len) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    TSRequest* ts = (TSRequest*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(TSRequest));
    if (!ts) return FALSE;

    while (off < end) {
        uint8_t tag = data[off++];
        uint32_t fldLen = 0, fldHdr = 0;
        if (!ts_der_read_len(data + off, end - off, &fldLen, &fldHdr)) {
            ts_free_request_partial(ts);
            return FALSE;
        }

        uint32_t innerOff = off + fldHdr;
        if (innerOff + fldLen > end) {
            ts_free_request_partial(ts);
            return FALSE;
        }

        switch (tag) {
        case 0xA0:  // [0] version (INTEGER)
            {
                int32_t v = 0;
                if (!der_read_uint32(data + innerOff, fldLen, &v)) {
                    ts_free_request_partial(ts);
                    return FALSE;
                }
                ts->Version = v;
            }
            break;

        case 0xA1:  // [1] negoTokens (NegoData) OPTIONAL
            {
                //negodata ::= sequence of sequence { negotoken [0] octet string }
                ts->Flags |= TSREQUEST_HAS_NEGOTOKENS;

                // innerOff points to the content of [1]
                //should start with sequence of
                if (fldLen < 2 || data[innerOff] != 0x30) break;

                uint32_t seqOfLen = 0, seqOfHdr = 0;
                if (!ts_der_read_len(data + innerOff + 1, fldLen - 1, &seqOfLen, &seqOfHdr)) break;

                uint32_t seqOfOff = innerOff + 1 + seqOfHdr;
                uint32_t seqOfEnd = seqOfOff + seqOfLen;
                if (seqOfEnd > innerOff + fldLen) break;

                NegoData* head = NULL;
                NegoData* tail = NULL;

                //parse each element in sequence of
                while (seqOfOff < seqOfEnd) {
                    //each element is: sequence { [0] octet string }
                    if (data[seqOfOff] != 0x30) break;

                    uint32_t elemLen = 0, elemHdr = 0;
                    if (!ts_der_read_len(data + seqOfOff + 1, seqOfEnd - seqOfOff - 1, &elemLen, &elemHdr)) break;

                    uint32_t elemContent = seqOfOff + 1 + elemHdr;
                    uint32_t elemEnd = elemContent + elemLen;
                    if (elemEnd > seqOfEnd) break;

                    //inside element look for [0] tag
                    if (elemContent < elemEnd && data[elemContent] == 0xA0) {
                        uint32_t a0Len = 0, a0Hdr = 0;
                        if (ts_der_read_len(data + elemContent + 1, elemEnd - elemContent - 1, &a0Len, &a0Hdr)) {
                            uint32_t a0Content = elemContent + 1 + a0Hdr;

                            //inside [0] should be octet string
                            if (a0Content < elemEnd && data[a0Content] == 0x04) {
                                uint32_t osLen = 0, osHdr = 0;
                                if (ts_der_read_len(data + a0Content + 1, elemEnd - a0Content - 1, &osLen, &osHdr)) {
                                    uint32_t osData = a0Content + 1 + osHdr;

                                    //create negodata node
                                    NegoData* node = (NegoData*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(NegoData));
                                    if (node) {
                                        node->NegoToken.length = osLen;
                                        node->NegoToken.value = (uint8_t*)(data + osData);  //point into original buffer
                                        node->Next = NULL;

                                        if (!head) head = node;
                                        else tail->Next = node;
                                        tail = node;
                                    }
                                }
                            }
                        }
                    }

                    seqOfOff = elemEnd;
                }

                ts->NegoTokens = head;
            }
            break;

        case 0xA2:  // [2] authInfo (OCTET STRING) OPTIONAL
            {
                ASN1octetstring_t os = {0};
                if (!der_read_octet_string_explicit(data + innerOff, fldLen, &os)) {
                    ts_free_request_partial(ts);
                    return FALSE;
                }
                ts->Flags |= TSREQUEST_HAS_AUTHINFO;
                ts->AuthInfo = os;
            }
            break;

        case 0xA3:  // [3] pubKeyAuth (OCTET STRING) OPTIONAL
            {
                ASN1octetstring_t os = {0};
                if (!der_read_octet_string_explicit(data + innerOff, fldLen, &os)) {
                    ts_free_request_partial(ts);
                    return FALSE;
                }
                ts->Flags |= TSREQUEST_HAS_PUBKEYAUTH;
                ts->PubKeyAuth = os;
            }
            break;

        case 0xA4:  // [4] errorCode (INTEGER) OPTIONAL
            {
                int32_t v = 0;
                if (!der_read_uint32(data + innerOff, fldLen, &v)) {
                    ts_free_request_partial(ts);
                    return FALSE;
                }
                ts->Flags |= TSREQUEST_HAS_ERRORCODE;
                ts->ErrorCode = v;
            }
            break;

        case 0xA5:  // [5] clientNonce (OCTET STRING) OPTIONAL
            {
                ASN1octetstring_t os = {0};
                if (!der_read_octet_string_explicit(data + innerOff, fldLen, &os)) {
                    ts_free_request_partial(ts);
                    return FALSE;
                }
                ts->Flags |= TSREQUEST_HAS_CLIENTNONCE;
                ts->ClientNonce = os;
            }
            break;

        default:
            //unknown tag skip
            break;
        }

        off = innerOff + fldLen;
    }

    *ppOut = ts;
    return TRUE;
}


//tscredentials decoding


BOOL DgbTsDecodeCredentials(const uint8_t* data, uint32_t len, TSCredentials** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;
    if (!data || len < 2 || data[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!ts_der_read_len(data + 1, len - 1, &seqLen, &seqHdr)) return FALSE;
    if (1 + seqHdr + seqLen > len) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    TSCredentials* creds = (TSCredentials*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(TSCredentials));
    if (!creds) return FALSE;

    while (off < end) {
        uint8_t tag = data[off++];
        uint32_t fldLen = 0, fldHdr = 0;
        if (!ts_der_read_len(data + off, end - off, &fldLen, &fldHdr)) {
            LocalFree(creds);
            return FALSE;
        }

        uint32_t innerOff = off + fldHdr;
        if (innerOff + fldLen > end) {
            LocalFree(creds);
            return FALSE;
        }

        switch (tag) {
        case 0xA0:  // [0] credType INTEGER
            {
                int32_t v = 0;
                if (!der_read_uint32(data + innerOff, fldLen, &v)) {
                    LocalFree(creds);
                    return FALSE;
                }
                creds->CredType = v;
            }
            break;

        case 0xA1:  // [1] credentials OCTET STRING
            {
                ASN1octetstring_t os = {0};
                if (!der_read_octet_string_explicit(data + innerOff, fldLen, &os)) {
                    LocalFree(creds);
                    return FALSE;
                }
                creds->Credentials = os;
            }
            break;

        default:
            break;
        }

        off = innerOff + fldLen;
    }

    *ppOut = creds;
    return TRUE;
}


//tspasswordcreds decoding


BOOL DgbTsDecodePasswordCreds(const uint8_t* data, uint32_t len, TSPasswordCreds** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;
    if (!data || len < 2 || data[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!ts_der_read_len(data + 1, len - 1, &seqLen, &seqHdr)) return FALSE;
    if (1 + seqHdr + seqLen > len) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    TSPasswordCreds* pwd = (TSPasswordCreds*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(TSPasswordCreds));
    if (!pwd) return FALSE;

    while (off < end) {
        uint8_t tag = data[off++];
        uint32_t fldLen = 0, fldHdr = 0;
        if (!ts_der_read_len(data + off, end - off, &fldLen, &fldHdr)) {
            LocalFree(pwd);
            return FALSE;
        }

        uint32_t innerOff = off + fldHdr;
        if (innerOff + fldLen > end) {
            LocalFree(pwd);
            return FALSE;
        }

        switch (tag) {
        case 0xA0:  // [0] domainName
            if (!der_read_octet_string_explicit(data + innerOff, fldLen, &pwd->DomainName)) {
                LocalFree(pwd);
                return FALSE;
            }
            break;

        case 0xA1:  // [1] userName
            if (!der_read_octet_string_explicit(data + innerOff, fldLen, &pwd->UserName)) {
                LocalFree(pwd);
                return FALSE;
            }
            break;

        case 0xA2:  // [2] password
            if (!der_read_octet_string_explicit(data + innerOff, fldLen, &pwd->Password)) {
                LocalFree(pwd);
                return FALSE;
            }
            break;

        default:
            break;
        }

        off = innerOff + fldLen;
    }

    *ppOut = pwd;
    return TRUE;
}


//tsremoteguardpackagecred decoding (helper)


static BOOL decode_tsremoteguard_packagecred(const uint8_t* buf, uint32_t size,
                                              uint32_t* pOff,
                                              TSRemoteGuardPackageCred* out)
{
    uint32_t off = *pOff;

    if (off >= size || buf[off] != 0x30) return FALSE;  //sequence
    off++;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!ts_der_read_len(buf + off, size - off, &seqLen, &seqHdr)) return FALSE;

    uint32_t content = off + seqHdr;
    uint32_t seqEnd = content + seqLen;
    if (seqEnd > size) return FALSE;

    uint32_t cur = content;

    // [0] packageName
    if (cur >= seqEnd || buf[cur] != 0xA0) return FALSE;
    cur++;

    uint32_t a0Len = 0, a0Hdr = 0;
    if (!ts_der_read_len(buf + cur, seqEnd - cur, &a0Len, &a0Hdr)) return FALSE;

    uint32_t a0Content = cur + a0Hdr;
    uint32_t a0End = a0Content + a0Len;
    if (a0End > seqEnd) return FALSE;

    if (a0Content >= a0End || buf[a0Content] != 0x04) return FALSE;  //octet string

    uint32_t osLen = 0, osHdr = 0;
    if (!ts_der_read_len(buf + a0Content + 1, a0End - (a0Content + 1), &osLen, &osHdr)) return FALSE;

    uint32_t osStart = a0Content + 1 + osHdr;
    if (osStart + osLen > a0End) return FALSE;

    out->PackageName.length = osLen;
    out->PackageName.value = (uint8_t*)(buf + osStart);

    cur = a0End;

    // [1] credBuffer
    if (cur >= seqEnd || buf[cur] != 0xA1) return FALSE;
    cur++;

    uint32_t a1Len = 0, a1Hdr = 0;
    if (!ts_der_read_len(buf + cur, seqEnd - cur, &a1Len, &a1Hdr)) return FALSE;

    uint32_t a1Content = cur + a1Hdr;
    uint32_t a1End = a1Content + a1Len;
    if (a1End > seqEnd) return FALSE;

    if (a1Content >= a1End || buf[a1Content] != 0x04) return FALSE;

    uint32_t os2Len = 0, os2Hdr = 0;
    if (!ts_der_read_len(buf + a1Content + 1, a1End - (a1Content + 1), &os2Len, &os2Hdr)) return FALSE;

    uint32_t os2Start = a1Content + 1 + os2Hdr;
    if (os2Start + os2Len > a1End) return FALSE;

    out->CredBuffer.length = os2Len;
    out->CredBuffer.value = (uint8_t*)(buf + os2Start);

    *pOff = seqEnd;
    return TRUE;
}


//tsremoteguardcreds decoding


BOOL DgbTsDecodeRemoteGuardCreds(const uint8_t* data, uint32_t len, TSRemoteGuardCreds** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;
    if (!data || len < 2) return FALSE;

    uint32_t off = 0;

    //outer sequence
    if (off >= len || data[off] != 0x30) return FALSE;
    off++;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!ts_der_read_len(data + off, len - off, &seqLen, &seqHdr)) return FALSE;

    uint32_t content = off + seqHdr;
    uint32_t seqEnd = content + seqLen;
    if (seqEnd > len) return FALSE;

    uint32_t cur = content;

    TSRemoteGuardCreds* rg = (TSRemoteGuardCreds*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(TSRemoteGuardCreds));
    if (!rg) return FALSE;

    rg->Flags = 0;
    rg->SupplementalCreds = NULL;

    // [0] logonCred
    if (cur >= seqEnd || data[cur] != 0xA0) {
        LocalFree(rg);
        return FALSE;
    }
    cur++;

    uint32_t a0Len = 0, a0Hdr = 0;
    if (!ts_der_read_len(data + cur, seqEnd - cur, &a0Len, &a0Hdr)) {
        LocalFree(rg);
        return FALSE;
    }

    uint32_t a0Content = cur + a0Hdr;
    uint32_t a0End = a0Content + a0Len;
    if (a0End > seqEnd) {
        LocalFree(rg);
        return FALSE;
    }

    uint32_t innerOff = a0Content;
    if (!decode_tsremoteguard_packagecred(data, a0End, &innerOff, &rg->LogonCred)) {
        LocalFree(rg);
        return FALSE;
    }

    cur = a0End;

    //optional [1] supplementalcreds sequence of tsremoteguardpackagecred
    if (cur < seqEnd && data[cur] == 0xA1) {
        cur++;

        uint32_t a1Len = 0, a1Hdr = 0;
        if (!ts_der_read_len(data + cur, seqEnd - cur, &a1Len, &a1Hdr)) {
            LocalFree(rg);
            return FALSE;
        }

        uint32_t a1Content = cur + a1Hdr;
        uint32_t a1End = a1Content + a1Len;
        if (a1End > seqEnd) {
            LocalFree(rg);
            return FALSE;
        }

        if (a1Content >= a1End || data[a1Content] != 0x30) {
            LocalFree(rg);
            return FALSE;
        }
        a1Content++;

        uint32_t seq2Len = 0, seq2Hdr = 0;
        if (!ts_der_read_len(data + a1Content, a1End - a1Content, &seq2Len, &seq2Hdr)) {
            LocalFree(rg);
            return FALSE;
        }

        uint32_t sCur = a1Content + seq2Hdr;
        uint32_t sEnd = sCur + seq2Len;
        if (sEnd > a1End) {
            LocalFree(rg);
            return FALSE;
        }

        TSRemoteGuardCreds_supplementalCreds* head = NULL;
        TSRemoteGuardCreds_supplementalCreds* tail = NULL;

        while (sCur < sEnd) {
            TSRemoteGuardCreds_supplementalCreds* node =
                (TSRemoteGuardCreds_supplementalCreds*)LocalAlloc(
                    LMEM_FIXED | LMEM_ZEROINIT,
                    sizeof(TSRemoteGuardCreds_supplementalCreds));
            if (!node) {
                //free list built so far
                while (head) {
                    TSRemoteGuardCreds_supplementalCreds* next = head->Next;
                    LocalFree(head);
                    head = next;
                }
                LocalFree(rg);
                return FALSE;
            }

            if (!decode_tsremoteguard_packagecred(data, sEnd, &sCur, &node->Value)) {
                LocalFree(node);
                while (head) {
                    TSRemoteGuardCreds_supplementalCreds* next = head->Next;
                    LocalFree(head);
                    head = next;
                }
                LocalFree(rg);
                return FALSE;
            }

            if (!head) head = node; else tail->Next = node;
            tail = node;
        }

        rg->SupplementalCreds = head;
        rg->Flags |= TSREMOTEGUARDCREDS_HAS_SUPPLEMENTAL_CREDS;
    }

    *ppOut = rg;
    return TRUE;
}


//tsremoteguardinnerpacket decoding


BOOL DgbTsDecodeRemoteGuardInnerPacket(const uint8_t* data, uint32_t len, TSRemoteGuardInnerPacket** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;
    if (!data || len < 2) return FALSE;

    uint32_t off = 0;

    //sequence tag
    if (data[off++] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!ts_der_read_len(data + off, len - off, &seqLen, &seqHdr)) return FALSE;

    off += seqHdr;
    if (off + seqLen > len) return FALSE;

    uint32_t end = off + seqLen;

    TSRemoteGuardInnerPacket* pkt = (TSRemoteGuardInnerPacket*)LocalAlloc(
        LMEM_FIXED | LMEM_ZEROINIT, sizeof(TSRemoteGuardInnerPacket));
    if (!pkt) return FALSE;

    pkt->Flags = 0;
    pkt->Version = TsRemoteGuardv1;  //default

    //walk sequence contents
    while (off + 2 <= end) {
        uint8_t tag = data[off++];
        uint32_t fldLen = 0, fldHdr = 0;

        if (!ts_der_read_len(data + off, end - off, &fldLen, &fldHdr)) break;
        if (off + fldHdr + fldLen > end) break;

        const uint8_t* val = data + off + fldHdr;
        uint32_t valLen = fldLen;

        uint8_t cls = tag & 0xE0;  // 0xA0 = context-specific constructed
        uint8_t num = tag & 0x1F;

        if (cls == 0xA0) {
            switch (num) {
            case 0:  // [0] version - optional
                pkt->Flags |= TSREMOTEGUARDINNERPACKET_HAS_VERSION;
                break;

            case 1:  // [1] packageName OCTET STRING
                decode_octetstring_maybe_explicit(val, valLen, &pkt->PackageName);
                break;

            case 2:  // [2] buffer OCTET STRING
                decode_octetstring_maybe_explicit(val, valLen, &pkt->Buffer);
                break;

            case 3:  // [3] extension ANY OPTIONAL - ignore content
                pkt->Flags |= TSREMOTEGUARDINNERPACKET_HAS_EXTENSION;
                break;

            default:
                break;
            }
        }

        off += fldHdr + fldLen;
    }

    //must have buffer field
    if (!pkt->Buffer.value || pkt->Buffer.length == 0) {
        if (pkt->PackageName.value) LocalFree(pkt->PackageName.value);
        LocalFree(pkt);
        return FALSE;
    }

    *ppOut = pkt;
    return TRUE;
}


//memory management


void DgbTsFreeRequest(TSRequest* req)
{
    if (!req) return;

    //free negodata linked list
    NegoData* node = req->NegoTokens;
    while (node) {
        NegoData* next = node->Next;
        LocalFree(node);
        node = next;
    }

    //octet string values point into original buffer no free needed
    LocalFree(req);
}

void DgbTsFreeCredentials(TSCredentials* creds)
{
    if (!creds) return;
    LocalFree(creds);
}

void DgbTsFreePasswordCreds(TSPasswordCreds* pwd)
{
    if (!pwd) return;
    LocalFree(pwd);
}

void DgbTsFreeRemoteGuardCreds(TSRemoteGuardCreds* rg)
{
    if (!rg) return;

    //free supplemental creds list
    TSRemoteGuardCreds_supplementalCreds* node = rg->SupplementalCreds;
    while (node) {
        TSRemoteGuardCreds_supplementalCreds* next = node->Next;
        LocalFree(node);
        node = next;
    }

    LocalFree(rg);
}

void DgbTsFreeRemoteGuardInnerPacket(TSRemoteGuardInnerPacket* pkt)
{
    if (!pkt) return;

    if (pkt->PackageName.value) LocalFree(pkt->PackageName.value);
    if (pkt->Buffer.value) LocalFree(pkt->Buffer.value);
    LocalFree(pkt);
}


//generic api


BOOL DgbTsEncodeData(void* pDataStruct, uint32_t dwPdu, DGB_BUFFER* out)
{
    if (!pDataStruct || !out) return FALSE;

    switch (dwPdu) {
    case TS_PDU_TsRequest:
        return DgbTsEncodeRequest((TSRequest*)pDataStruct, out);

    case TS_PDU_TsRemoteGuardInnerPacket:
        return DgbTsEncodeRemoteGuardInnerPacket((TSRemoteGuardInnerPacket*)pDataStruct, out);

    default:
        return FALSE;
    }
}

BOOL DgbTsDecodeData(const uint8_t* data, uint32_t len, uint32_t dwPdu, void** ppOut)
{
    if (!ppOut || !data || len == 0) return FALSE;
    *ppOut = NULL;

    switch (dwPdu) {
    case TS_PDU_TsRequest:
        return DgbTsDecodeRequest(data, len, (TSRequest**)ppOut);

    case TS_PDU_TsCredentials:
        return DgbTsDecodeCredentials(data, len, (TSCredentials**)ppOut);

    case TS_PDU_TsPasswordCreds:
        return DgbTsDecodePasswordCreds(data, len, (TSPasswordCreds**)ppOut);

    case TS_PDU_TsRemoteGuardCreds:
        return DgbTsDecodeRemoteGuardCreds(data, len, (TSRemoteGuardCreds**)ppOut);

    case TS_PDU_TsRemoteGuardInnerPacket:
        return DgbTsDecodeRemoteGuardInnerPacket(data, len, (TSRemoteGuardInnerPacket**)ppOut);

    default:
        return FALSE;
    }
}

void DgbTsFreeDecoded(void* pDataStruct, uint32_t dwPdu)
{
    if (!pDataStruct) return;

    switch (dwPdu) {
    case TS_PDU_TsRequest:
        DgbTsFreeRequest((TSRequest*)pDataStruct);
        break;

    case TS_PDU_TsCredentials:
        DgbTsFreeCredentials((TSCredentials*)pDataStruct);
        break;

    case TS_PDU_TsPasswordCreds:
        DgbTsFreePasswordCreds((TSPasswordCreds*)pDataStruct);
        break;

    case TS_PDU_TsRemoteGuardCreds:
        DgbTsFreeRemoteGuardCreds((TSRemoteGuardCreds*)pDataStruct);
        break;

    case TS_PDU_TsRemoteGuardInnerPacket:
        DgbTsFreeRemoteGuardInnerPacket((TSRemoteGuardInnerPacket*)pDataStruct);
        break;

    default:
        LocalFree(pDataStruct);
        break;
    }
}
