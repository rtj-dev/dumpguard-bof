//dgb_krb_flow.h - Kerberos AS-REQ/AS-REP flow for BOF
//handles authentication exchange with KDC
#ifndef DGB_KRB_FLOW_H
#define DGB_KRB_FLOW_H

#include "beacon.h"
#include "dgb_types.h"
#include "dgb_buffer.h"


//AS-REQ Result

typedef enum _AS_REQ_RESULT_KIND {
    ASREQ_SUCCESS = 0,
    ASREQ_KERB_ERROR,
    ASREQ_NET_ERROR,
    ASREQ_ENCODE_ERROR
} AS_REQ_RESULT_KIND;

typedef struct _AS_REQ_RESULT {
    AS_REQ_RESULT_KIND kind;
    int kerbErrorCode;
    DGB_BUFFER rawRepDer;      //raw AS-REP DER
    wchar_t saltUsed[256];    //salt used for key derivation
} AS_REQ_RESULT;


//AS-REP Processing Output

typedef struct _AS_REP_OUTPUT {
    int sessionEtype;           //session key encryption type
    DGB_BUFFER sessionKey;       //session key bytes
    DGB_BUFFER ticketDer;        //tGT in DER format
    DGB_BUFFER encPartPlain;     //decrypted enc-part
} AS_REP_OUTPUT;


//KDC Network Communication

//send request to KDC over UDP, fallback to TCP.
//kdcHost = optional explicit override (kdc: keyword); domain is used for
//DsGetDcName-based KDC discovery (works without LOGONSERVER)
BOOL DgbKdcSendRequest(
    const DGB_BUFFER* request,
    const wchar_t* domain,
    const wchar_t* kdcHost,
    DGB_BUFFER* response);

//send request to KDC over TCP only
BOOL DgbKdcSendRequestTcp(
    const DGB_BUFFER* request,
    const wchar_t* domain,
    const wchar_t* kdcHost,
    DGB_BUFFER* response);


//AS-REQ Building

//build and send AS-REQ with PA-ENC-TIMESTAMP
//returns AS-REP on success, error info on failure
BOOL DgbKrbProbeAsReq(
    const wchar_t* realm,
    const wchar_t* username,
    const wchar_t* password,
    const wchar_t* kdcOverride,    //nULL = use LOGONSERVER
    BOOL includePac,
    AS_REQ_RESULT* result);

//build salt string for password-to-key derivation
//returns length of salt (not including null terminator)
uint32_t DgbKrbBuildSalt(
    const wchar_t* realm,
    const wchar_t* username,
    wchar_t* saltOut,           //must be at least 512 chars
    uint32_t saltOutCap);

//AS-REP Processing

//process AS-REP: extract ticket, decrypt enc-part, get session key
BOOL DgbKrbProcessAsRep(
    const DGB_BUFFER* asrepDer,
    const wchar_t* password,
    const wchar_t* salt,
    AS_REP_OUTPUT* output);

//parse AS-REP to extract ticket and enc-part cipher
BOOL DgbKrbPeelAsRep(
    const DGB_BUFFER* asrepDer,
    DGB_BUFFER* ticketDer,
    int* encEtype,
    DGB_BUFFER* encCipher);

//extract session key from decrypted EncASRepPart
BOOL DgbKrbExtractSessionKey(
    const DGB_BUFFER* encPartPlain,
    int* sessEtype,
    DGB_BUFFER* sessKey);

//password-to-Key Derivation (via cryptdll)

//derive key from password using cryptdll HashPassword
BOOL DgbKrbHashPassword(
    int etype,
    const wchar_t* password,
    const wchar_t* salt,
    int iterations,
    DGB_BUFFER* keyOut);

//kerberos encryption/decryption (via cryptdll)

//encrypt plaintext using Kerberos etype
BOOL DgbKrbEncrypt(
    int etype,
    KERB_KEY_USAGE keyUsage,
    const DGB_BUFFER* key,
    const DGB_BUFFER* plain,
    DGB_BUFFER* cipher);

//decrypt ciphertext using Kerberos etype
BOOL DgbKrbDecrypt(
    int etype,
    KERB_KEY_USAGE keyUsage,
    const DGB_BUFFER* key,
    const DGB_BUFFER* cipher,
    DGB_BUFFER* plain);

//cleanup

void DgbKrbFreeAsReqResult(AS_REQ_RESULT* result);
void DgbKrbFreeAsRepOutput(AS_REP_OUTPUT* output);

//when nonzero, build_as_request emits the old minimal tool-shaped AS-REQ
//(single etype, no canonicalize) instead of the native-shaped one.
//set via the 'legacyasreq' keyword for A/B detection testing.
extern int g_dgbLegacyAsreq;

//explicit KDC override (kdc:<host> keyword); empty when unset
extern wchar_t g_dgbKdcOverride[260];

//KDC endpoint line is printed once per run (reset by the caller per run)
extern int g_dgbKdcLinePrinted;

#endif //dG_KRB_FLOW_H
