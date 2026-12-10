//dgb_krb5asn1.h - Kerberos ASN.1 Encoding/Decoding
#ifndef DGB_KRB5ASN1_H
#define DGB_KRB5ASN1_H

#include "dgb_types.h"
#include "dgb_buffer.h"


//kerberos structure encoders

//encode PrincipalName
BOOL DgbKrbEncodePrincipalName(const KERB_PRINCIPAL_NAME* pn, DGB_BUFFER* out);

//encode EncryptedData
BOOL DgbKrbEncodeEncryptedData(const KERB_ENCRYPTED_DATA* ed, DGB_BUFFER* out);

//encode Ticket
BOOL DgbKrbEncodeTicket(const KERB_TICKET* tkt, DGB_BUFFER* out);

//encode PA-DATA
BOOL DgbKrbEncodePaData(const KERB_PA_DATA* pa, DGB_BUFFER* out);

//encode EncryptionKey
BOOL DgbKrbEncodeEncryptionKey(const KERB_ENCRYPTION_KEY_ASN1* key, DGB_BUFFER* out);

// ============================================================
//pDU Encoders
// ============================================================

//encode PA-PAC-REQUEST (PDU 39)
BOOL DgbKrbEncodePaPacRequest(const KERB_PA_PAC_REQUEST* req, DGB_BUFFER* out);

//encode PA-ENC-TS-ENC (PDU 13)
BOOL DgbKrbEncodeEncryptedTimestamp(const KERB_ENCRYPTED_TIMESTAMP* ts, DGB_BUFFER* out);

//encode AS-REQ (PDU 97)
BOOL DgbKrbEncodeAsRequest(const KERB_KDC_REQUEST* req, DGB_BUFFER* out);

//encode a KDC-REQ with a caller-chosen application tag (12=TGS-REQ)
BOOL DgbKrbEncodeKdcRequest(const KERB_KDC_REQUEST* req, uint8_t appTag, DGB_BUFFER* out);

//encode a bare KDC-REQ-BODY SEQUENCE (for ComputeTgsChecksum input)
BOOL DgbKrbEncodeKdcRequestBody(const KERB_KDC_REQUEST_BODY* body, DGB_BUFFER* out);

//encode TGT-REP (PDU 77)
BOOL DgbKrbEncodeTgtReply(const KERB_TGT_REPLY* rep, DGB_BUFFER* out);

//encode EncAPRepPart (PDU 26)
BOOL DgbKrbEncodeEncryptedApReply(const KERB_ENCRYPTED_AP_REPLY* rep, DGB_BUFFER* out);

//encode AP-REP (PDU 25)
BOOL DgbKrbEncodeApReply(const KERB_AP_REPLY* rep, DGB_BUFFER* out);

// ============================================================
//pDU Decoders
// ============================================================

//decode KRB-ERROR (PDU 33)
BOOL DgbKrbDecodeError(const uint8_t* data, uint32_t len, KERB_ERROR** ppOut);

//decode TGT-REQ (PDU 76)
BOOL DgbKrbDecodeTgtRequest(const uint8_t* data, uint32_t len, KERB_TGT_REQUEST** ppOut);

//decode AP-REQ (PDU 23)
BOOL DgbKrbDecodeApRequest(const uint8_t* data, uint32_t len, KERB_AP_REQUEST** ppOut);

//decode AS-REP (PDU 82)
BOOL DgbKrbDecodeAsReply(const uint8_t* data, uint32_t len, KERB_KDC_REPLY** ppOut);

//decode EncASRepPart (PDU 84)
BOOL DgbKrbDecodeEncryptedAsReply(const uint8_t* data, uint32_t len, KERB_ENCRYPTED_KDC_REPLY** ppOut);

//decode EncTicketPart (PDU 79)
BOOL DgbKrbDecodeEncryptedTicket(const uint8_t* data, uint32_t len, KERB_ENCRYPTED_TICKET** ppOut);

//decode Authenticator (PDU 24)
BOOL DgbKrbDecodeAuthenticator(const uint8_t* data, uint32_t len, KERB_AUTHENTICATOR** ppOut);

//memory Management

//free decoded structures
void DgbKrbFreeError(KERB_ERROR* err);
void DgbKrbFreeTgtRequest(KERB_TGT_REQUEST* req);
void DgbKrbFreeApRequest(KERB_AP_REQUEST* req);
void DgbKrbFreeAsReply(KERB_KDC_REPLY* rep);
void DgbKrbFreeEncryptedAsReply(KERB_ENCRYPTED_KDC_REPLY* rep);
void DgbKrbFreeEncryptedTicket(KERB_ENCRYPTED_TICKET* tkt);
void DgbKrbFreeAuthenticator(KERB_AUTHENTICATOR* auth);

//generic API (matches original KerbEncodeData/KerbDecodeData)

BOOL DgbKrbEncodeData(const void* pDataStruct, uint32_t dwPdu, DGB_BUFFER* out);
BOOL DgbKrbDecodeData(const uint8_t* data, uint32_t len, uint32_t dwPdu, void** ppOut);
void DgbKrbFreeDecoded(void* pDataStruct, uint32_t dwPdu);

#endif 
